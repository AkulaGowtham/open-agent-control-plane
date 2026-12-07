"""Dynamic tool registry, JSON Schema validation, SSRF-safe HTTP, and sqlglot SQL validation."""

from __future__ import annotations

import ast
import asyncio
import ipaddress
import operator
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


def validate_and_cap_readonly_sql(sql: str, max_limit: int = 100) -> str:
    """Parse SQL with sqlglot, block non-SELECT / mutating statements, and cap LIMIT."""
    try:
        statements = sqlglot.parse(sql)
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

    forbidden_nodes = (exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create, exp.Command)
    for node in stmt.walk():
        if isinstance(node, forbidden_nodes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden SQL operation detected: {type(node).__name__}",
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


def validate_public_http_url(url: str) -> str:
    """Reject non-HTTP(S) schemes and private/loopback/link-local SSRF targets."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Invalid HTTP(S) URL")

    hostname = parsed.hostname.lower()
    if hostname in {"localhost", "metadata.google.internal"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SSRF target blocked")

    try:
        addr_infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"Unresolvable host: {exc}") from exc

    for info in addr_infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"SSRF private IP blocked: {ip}")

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
            safe_url = validate_public_http_url(str(arguments["url"]))
            async with httpx.AsyncClient(timeout=float(timeout_seconds), follow_redirects=False) as client:
                resp = await client.get(safe_url)
                return {"tool": tool_name, "url": safe_url, "status_code": resp.status_code, "bytes": len(resp.content)}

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
