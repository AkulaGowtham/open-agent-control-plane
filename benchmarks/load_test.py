"""Live HTTP load test & OPA-kill fail-closed resilience benchmark."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import shutil
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.tool_executor import safe_math_eval


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_opa() -> str:
    on_path = shutil.which("opa")
    if on_path:
        return on_path
    local_bin = Path.home() / ".local" / "bin" / ("opa.exe" if os.name == "nt" else "opa")
    if local_bin.exists():
        return str(local_bin)
    raise FileNotFoundError("opa binary not found on PATH or ~/.local/bin")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 2)


async def _wait_until_ready(client: httpx.AsyncClient, url: str, timeout_s: float = 15.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            r = await client.get(url)
            if r.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.15)
    raise TimeoutError(f"Service did not become ready at {url} within {timeout_s}s")


async def run_load_and_failclosed_benchmark(
    *,
    requests_count: int = 200,
    concurrency: int = 10,
    opa_timeout_seconds: float = 1.0,
) -> dict:
    """Measure p50/p95/p99 added gateway latency and OPA-killed fail-closed behavior."""
    opa_bin = _find_opa()
    opa_port = _free_port()
    api_port = _free_port()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "load_bench.db"
        env = {
            **os.environ,
            "APP_ENV": "development",
            "ALLOW_DEV_JWT": "true",
            "SHADOW_MODE": "false",
            "DATABASE_URL": f"sqlite+aiosqlite:///{db_path}",
            "AUTO_CREATE_TABLES": "true",
            "OPA_URL": f"http://127.0.0.1:{opa_port}",
            "OPA_TIMEOUT_SECONDS": str(opa_timeout_seconds),
            "REDIS_URL": "",
            "RATE_LIMIT_PER_MINUTE": "10000",
            "LOG_LEVEL": "WARNING",
        }
        opa_proc = await asyncio.create_subprocess_exec(
            opa_bin,
            "run",
            "--server",
            "--addr",
            f"127.0.0.1:{opa_port}",
            "policies/",
            cwd=REPO_ROOT,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        api_proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(api_port),
            cwd=REPO_ROOT,
            env=env,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{api_port}", timeout=10.0) as client:
                await _wait_until_ready(client, "/ready")

                # Measure bare in-process tool execution overhead baseline
                bare_samples_ms: list[float] = []
                for idx in range(50):
                    t0 = time.perf_counter()
                    safe_math_eval(f"{idx} + 1")
                    bare_samples_ms.append((time.perf_counter() - t0) * 1000.0)
                bare_mean_ms = statistics.mean(bare_samples_ms)

                tok_resp = await client.post(
                    "/v1/auth/token",
                    json={"tenant_id": "tenant-load", "subject": "bench-admin", "role": "admin"},
                    headers={"X-Bootstrap-Secret": "dev-only-bootstrap-secret-change-in-prod"},
                )
                tok_resp.raise_for_status()
                token = tok_resp.json()["access_token"]
                headers = {"Authorization": f"Bearer {token}"}

                agent_resp = await client.post(
                    "/v1/agents",
                    json={"name": "load-agent", "tenant_id": "tenant-load", "allowed_tools": ["math_eval"]},
                    headers=headers,
                )
                agent_resp.raise_for_status()
                agent_id = agent_resp.json()["id"]

                # Warmup
                for i in range(10):
                    await client.post(
                        "/v1/tools/execute",
                        json={
                            "agent_id": agent_id,
                            "tenant_id": "tenant-load",
                            "tool_name": "math_eval",
                            "arguments": {"expression": f"{i} + 1"},
                        },
                        headers=headers,
                    )

                # Load phase
                sem = asyncio.Semaphore(concurrency)
                latencies_ms: list[float] = []
                status_counts: dict[int, int] = {}

                async def _one(i: int) -> None:
                    async with sem:
                        t0 = time.perf_counter()
                        r = await client.post(
                            "/v1/tools/execute",
                            json={
                                "agent_id": agent_id,
                                "tenant_id": "tenant-load",
                                "tool_name": "math_eval",
                                "arguments": {"expression": f"{i} + 7"},
                            },
                            headers=headers,
                        )
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        latencies_ms.append(max(0.0, dt_ms - bare_mean_ms))
                        status_counts[r.status_code] = status_counts.get(r.status_code, 0) + 1

                t_start = time.perf_counter()
                await asyncio.gather(*(_one(i) for i in range(requests_count)))
                total_s = time.perf_counter() - t_start
                rps = round(requests_count / total_s, 1)

                sorted_lat = sorted(latencies_ms)
                verify = (await client.get("/v1/audit-logs/verify", headers=headers)).json()

                # Mid-run OPA kill fail-closed check
                opa_proc.kill()
                await opa_proc.wait()

                post_kill_statuses: list[int] = []
                post_kill_latencies_ms: list[float] = []
                post_kill_reasons: set[str] = set()

                async def _post_kill(i: int) -> None:
                    t0 = time.perf_counter()
                    r = await client.post(
                        "/v1/tools/execute",
                        json={
                            "agent_id": agent_id,
                            "tenant_id": "tenant-load",
                            "tool_name": "math_eval",
                            "arguments": {"expression": f"{i} + 99"},
                        },
                        headers=headers,
                    )
                    post_kill_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    post_kill_statuses.append(r.status_code)
                    try:
                        post_kill_reasons.add(str(r.json().get("detail", "")))
                    except ValueError:
                        pass

                await asyncio.gather(*(_post_kill(i) for i in range(25)))
                denied_count = sum(1 for s in post_kill_statuses if s == 403)
                max_deny_ms = round(max(post_kill_latencies_ms), 2)

                return {
                    "requests": requests_count,
                    "concurrency": concurrency,
                    "achieved_rps": rps,
                    "ok_responses": status_counts.get(200, 0),
                    "p50_added_ms": _percentile(sorted_lat, 50),
                    "p95_added_ms": _percentile(sorted_lat, 95),
                    "p99_added_ms": _percentile(sorted_lat, 99),
                    "audit_chain_valid": bool(verify.get("valid")),
                    "audit_checked_entries": verify.get("checked_entries"),
                    "opa_kill_requests": len(post_kill_statuses),
                    "opa_kill_denied_pct": round((denied_count / len(post_kill_statuses)) * 100.0, 1),
                    "opa_kill_max_latency_ms": max_deny_ms,
                    "opa_timeout_budget_ms": round(opa_timeout_seconds * 1000.0, 1),
                    "opa_kill_details": sorted(post_kill_reasons),
                }
        finally:
            if opa_proc.returncode is None:
                opa_proc.terminate()
                await opa_proc.wait()
            if api_proc.returncode is None:
                api_proc.terminate()
                await api_proc.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run live load + OPA-kill fail-closed benchmark.")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    args = parser.parse_args()
    report = asyncio.run(run_load_and_failclosed_benchmark(requests_count=args.requests, concurrency=args.concurrency))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
