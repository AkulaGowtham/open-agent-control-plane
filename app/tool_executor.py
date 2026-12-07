"""Dynamic tool registry, JSON Schema validation, SSRF-safe HTTP, and sqlglot SQL validation."""

from __future__ import annotations

import ast
import asyncio
import ipaddress
import operator
import re
import socket
from typing import Any
from urllib.parse import urlparse

import httpx
import jsonschema
import sqlglot
from fastapi import HTTPException, status
from prometheus_client import Histogram
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlglot import exp

from app.models import ToolDefinition

TOOL_EXEC_LATENCY = Histogram(
    "control_plane_tool_execution_seconds",
    "Latency of sandboxed tool execution",
    labelnames=["tool_name"],
)

DEFAULT_TOOLS: list[dict[str, Any]] = [
    {
        "name": "read_metrics",
        "risk_level": "low",
        "description": "Read service latency and error-rate metrics.",
        "input_schema": {
            "type": "object",
            "properties": {"service": {"type": "string", "minLength": 1}},
            "required": ["service"],
            "additionalProperties": False,
        },
        "timeout_seconds": 3,
        "is_enabled": True,
    },
    {
        "name": "math_eval",
        "risk_level": "low",
        "description": "Safely evaluate basic arithmetic expressions via AST.",
        "input_schema": {
            "type": "object",
            "properties": {"expression": {"type": "string", "minLength": 1, "maxLength": 120}},
            "required": ["expression"],
            "additionalProperties": False,
        },
        "timeout_seconds": 2,
        "is_enabled": True,
    },
    {
        "name": "sql_readonly_query",
        "risk_level": "medium",
        "description": "Validate and execute read-only SELECT SQL with enforced LIMIT <= 100.",
        "input_schema": {
            "type": "object",
            "properties": {"sql": {"type": "string", "minLength": 6, "maxLength": 2000}},
            "required": ["sql"],
            "additionalProperties": False,
        },
        "timeout_seconds": 5,
        "is_enabled": True,
    },
    {
        "name": "http_fetch",
        "risk_level": "medium",
        "description": "Fetch public HTTPS/HTTP endpoints with SSRF IP blocking.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "minLength": 8, "maxLength": 1024}},
            "required": ["url"],
            "additionalProperties": False,
        },
        "timeout_seconds": 5,
        "is_enabled": True,
    },
    {
        "name": "deploy_release",
        "risk_level": "high",
        "description": "Trigger production release deployment (requires HITL approval).",
        "input_schema": {
            "type": "object",
            "properties": {"version": {"type": "string", "minLength": 1}},
            "required": ["version"],
            "additionalProperties": False,
        },
        "timeout_seconds": 10,
        "is_enabled": True,
    },
    {
        "name": "webhook_dispatch",
        "risk_level": "high",
        "description": "Dispatch high-risk outbound webhook event (requires HITL approval).",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 8},
                "payload": {"type": "object"},
            },
            "required": ["url", "payload"],
            "additionalProperties": False,
        },
        "timeout_seconds": 5,
        "is_enabled": True,
    },
]

_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def safe_math_eval(expression: str) -> float | int:
    """Evaluate arithmetic expressions strictly using an allow-listed AST."""
    tree = ast.parse(expression, mode="eval")

    def _eval(node: ast.AST) -> float | int:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("Exponent exceeds safe bound")
            return _BINARY_OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](_eval(node.operand))
        raise ValueError(f"Disallowed AST node in arithmetic expression: {type(node).__name__}")

    return _eval(tree)


_FORBIDDEN_SQL_FUNCTIONS = {
    "sleep",
    "benchmark",
    "load_file",
    "set_config",
    "current_setting",
    "query_to_xml",
    "query_to_json",
    "eval",
    "exec",
    "execute",
    "randomblob",
    "zeroblob",
}
_FORBIDDEN_SQL_FUNCTION_PREFIXES = ("pg_", "dblink", "lo_", "sys_")


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP (or its IPv4-mapped address) is private, loopback, link-local, or non-public."""
    targets = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        targets.append(ip.ipv4_mapped)
    return any(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        for addr in targets
    )


def validate_and_cap_readonly_sql(sql: str, max_limit: int = 100) -> str:
    """Parse SQL strictly with sqlglot, block mutations/side-effecting functions/dialect escapes, and cap LIMIT."""
    if "/*!" in sql or re.search(r"\binto\s+(outfile|dumpfile)\b", sql, flags=re.IGNORECASE):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden SQL dialect comment or file output clause detected",
        )

    try:
        statements = sqlglot.parse(sql, read="postgres")
    except sqlglot.errors.ParseError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"Invalid SQL: {exc}") from exc

    if len(statements) != 1 or statements[0] is None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Exactly one SQL statement allowed")

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Only read-only SELECT queries are permitted (got {type(stmt).__name__})",
        )

    if stmt.args.get("into") is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SELECT ... INTO is forbidden")

    forbidden_nodes = (
        exp.Insert,
        exp.Update,
        exp.Delete,
        exp.Drop,
        exp.Alter,
        exp.Create,
        exp.Command,
        exp.Copy,
        exp.LoadData,
        exp.Into,
    )
    for node in stmt.walk():
        if isinstance(node, forbidden_nodes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden SQL operation detected: {type(node).__name__}",
            )
        if isinstance(node, (exp.Func, exp.Anonymous)):
            raw_name = (
                getattr(node, "name", "")
                if isinstance(node, exp.Anonymous)
                else (node.sql_name() if hasattr(node, "sql_name") else getattr(node, "name", ""))
            )
            func_name = str(raw_name or "").strip('"` ').lower().split(".")[-1]
            if func_name in _FORBIDDEN_SQL_FUNCTIONS or func_name.startswith(_FORBIDDEN_SQL_FUNCTION_PREFIXES):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Forbidden SQL function detected: {func_name}",
                )

    limit_expr = stmt.args.get("limit")
    if limit_expr is None:
        stmt = stmt.limit(max_limit)
    else:
        try:
            current_limit = int(limit_expr.expression.this)
            if current_limit > max_limit or current_limit <= 0:
                stmt = stmt.limit(max_limit)
        except (ValueError, TypeError, AttributeError):
            stmt = stmt.limit(max_limit)

    return stmt.sql()


def resolve_and_pin_public_http_url(url: str) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Validate HTTP(S) URL, block non-public IPs, and pin connect URL to the verified public IP."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Invalid HTTP(S) URL")

    hostname = parsed.hostname.lower()
    if hostname in {"localhost", "metadata.google.internal"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SSRF target blocked")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port)
    except socket.gaierror as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"Unresolvable host: {exc}") from exc

    pinned_ip: str | None = None
    for info in addr_infos:
        raw_addr = info[4][0].split("%")[0]
        ip = ipaddress.ip_address(raw_addr)
        if _is_disallowed_ip(ip):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"SSRF private IP blocked: {ip}")
        if pinned_ip is None:
            pinned_ip = str(ip)

    if pinned_ip is None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="No public IP resolved")

    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = parsed._replace(netloc=pinned_netloc).geturl()
    headers = {"Host": parsed.netloc}
    extensions: dict[str, Any] = {"sni_hostname": hostname} if parsed.scheme == "https" else {}
    return pinned_url, headers, extensions


def validate_public_http_url(url: str) -> str:
    """Reject non-HTTP(S) schemes and private/loopback/link-local SSRF targets."""
    resolve_and_pin_public_http_url(url)
    return url


def validate_tool_arguments(tool_def: ToolDefinition | None, arguments: dict[str, Any]) -> None:
    """Validate arguments against the tool's JSON Schema if configured."""
    if tool_def is None or not tool_def.input_schema:
        return
    try:
        jsonschema.validate(instance=arguments, schema=tool_def.input_schema)
    except jsonschema.ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid tool arguments for '{tool_def.name}': {exc.message}",
        ) from exc


async def seed_default_tools(db: AsyncSession) -> None:
    """Idempotently seed default tool definitions if absent."""
    existing_names = set((await db.scalars(select(ToolDefinition.name))).all())
    added = False
    for tool in DEFAULT_TOOLS:
        if tool["name"] not in existing_names:
            db.add(ToolDefinition(**tool))
            added = True
    if added:
        await db.commit()


async def execute_sandboxed_tool(tool_name: str, arguments: dict[str, Any], timeout_seconds: int = 5) -> dict[str, Any]:
    """Execute a permitted tool inside an async timeout boundary."""

    async def _run() -> dict[str, Any]:
        if tool_name == "math_eval":
            try:
                value = safe_math_eval(str(arguments["expression"]))
            except (ValueError, ZeroDivisionError, SyntaxError) as exc:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
            return {"tool": tool_name, "value": value}

        if tool_name == "sql_readonly_query":
            normalized_sql = validate_and_cap_readonly_sql(str(arguments["sql"]))
            return {"tool": tool_name, "validated_sql": normalized_sql, "rows": []}

        if tool_name == "http_fetch":
            original_url = str(arguments["url"])
            pinned_url, pin_headers, pin_extensions = resolve_and_pin_public_http_url(original_url)
            try:
                async with httpx.AsyncClient(
                    timeout=float(timeout_seconds), follow_redirects=False, trust_env=False
                ) as client:
                    resp = await client.get(pinned_url, headers=pin_headers, extensions=pin_extensions)
                    return {
                        "tool": tool_name,
                        "url": original_url,
                        "status_code": resp.status_code,
                        "bytes": len(resp.content),
                    }
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Upstream HTTP request failed: {exc}",
                ) from exc

        if tool_name == "webhook_dispatch":
            safe_url = validate_public_http_url(str(arguments["url"]))
            return {"tool": tool_name, "url": safe_url, "dispatched": True, "payload": arguments["payload"]}

        return {"tool": tool_name, "status": "completed", "arguments": arguments}

    with TOOL_EXEC_LATENCY.labels(tool_name=tool_name).time():
        try:
            return await asyncio.wait_for(_run(), timeout=float(timeout_seconds))
        except TimeoutError as exc:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail=f"Tool '{tool_name}' exceeded {timeout_seconds}s execution timeout",
            ) from exc
