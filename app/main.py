"""FastAPI application factory, lifespan DB/Redis initialization, and Prometheus/trace middleware."""

import time
import uuid
from contextlib import asynccontextmanager

import redis.asyncio as aioredis
from fastapi import FastAPI, Request
from prometheus_client import Counter, Histogram
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth import RateLimiter
from app.config import (
    configure_logging,
    enforce_dev_jwt_gate,
    get_settings,
    tenant_id_ctx,
    trace_id_ctx,
)
from app.models import Base
from app.opa_client import OPAClient
from app.routes import router
from app.telemetry import configure_telemetry, get_tracer, shutdown_telemetry
from app.tool_executor import seed_default_tools

HTTP_REQUESTS_TOTAL = Counter(
    "control_plane_http_requests_total",
    "Total HTTP requests handled by the control plane",
    labelnames=["method", "path", "status_code"],
)
HTTP_REQUEST_LATENCY = Histogram(
    "control_plane_http_request_duration_seconds",
    "HTTP request duration in seconds",
    labelnames=["method", "path"],
)


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = get_settings()
    logger = configure_logging(settings.log_level)
    enforce_dev_jwt_gate(settings)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        engine = create_async_engine(settings.database_url, echo=False)
        session_maker = async_sessionmaker(engine, expire_on_commit=False)

        if settings.auto_create_tables:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        async with session_maker() as seed_session:
            await seed_default_tools(seed_session)

        redis_client = (
            aioredis.from_url(settings.redis_url, decode_responses=True) if settings.redis_url else None
        )
        application.state.engine = engine
        application.state.session_maker = session_maker
        application.state.redis_client = redis_client
        application.state.rate_limiter = RateLimiter(
            limit_per_minute=settings.rate_limit_per_minute,
            redis_client=redis_client,
        )
        application.state.opa_client = OPAClient(
            opa_url=settings.opa_url,
            timeout_seconds=settings.opa_timeout_seconds,
        )
        application.state.tracer_provider = configure_telemetry(settings)
        try:
            yield
        finally:
            shutdown_telemetry()
            if redis_client is not None:
                await redis_client.aclose()
            await engine.dispose()

    application = FastAPI(title=settings.app_name, version="2.0.0", lifespan=lifespan)

    @application.middleware("http")
    async def trace_logging_middleware(request: Request, call_next):
        trace_id = request.headers.get("X-Trace-ID") or str(uuid.uuid4())
        trace_token = trace_id_ctx.set(trace_id)
        tenant_token = tenant_id_ctx.set("-")
        start = time.perf_counter()
        status_code = 500
        with get_tracer().start_as_current_span("oacp.http.request") as span:
            span.set_attribute("http.method", request.method)
            span.set_attribute("http.route", request.url.path)
            span.set_attribute("oacp.trace_id", trace_id)
            try:
                response = await call_next(request)
                status_code = response.status_code
            finally:
                span.set_attribute("http.status_code", status_code)
                span.set_attribute("oacp.tenant_id", tenant_id_ctx.get())
                elapsed_sec = time.perf_counter() - start
                HTTP_REQUESTS_TOTAL.labels(
                    method=request.method, path=request.url.path, status_code=str(status_code)
                ).inc()
                HTTP_REQUEST_LATENCY.labels(method=request.method, path=request.url.path).observe(elapsed_sec)
                logger.info(
                    "http_request",
                    extra={
                        "extra_fields": {
                            "method": request.method,
                            "path": request.url.path,
                            "status_code": status_code,
                            "latency_ms": round(elapsed_sec * 1000, 2),
                        }
                    },
                )
                trace_id_ctx.reset(trace_token)
                tenant_id_ctx.reset(tenant_token)
        response.headers["X-Trace-ID"] = trace_id
        return response

    application.include_router(router)
    return application


app = create_app()
