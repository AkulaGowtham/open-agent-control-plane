"""FastAPI application factory, lifespan DB initialization, and trace middleware."""

from contextlib import asynccontextmanager
import time
import uuid

from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.config import configure_logging, get_settings, trace_id_ctx
from app.models import Base
from app.opa_client import OPAClient
from app.routes import router


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = get_settings()
    logger = configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        engine = create_async_engine(settings.database_url, echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        application.state.engine = engine
        application.state.session_maker = async_sessionmaker(engine, expire_on_commit=False)
        application.state.opa_client = OPAClient(
            opa_url=settings.opa_url,
            timeout_seconds=settings.opa_timeout_seconds,
        )
        try:
            yield
        finally:
            await engine.dispose()

    application = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

    @application.middleware("http")
    async def trace_logging_middleware(request: Request, call_next):
        trace_id = request.headers.get("X-Trace-ID") or str(uuid.uuid4())
        token = trace_id_ctx.set(trace_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            trace_id_ctx.reset(token)
        response.headers["X-Trace-ID"] = trace_id
        logger.info(
            "http_request",
            extra={
                "extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "latency_ms": elapsed_ms,
                }
            },
        )
        return response

    application.include_router(router)
    return application


app = create_app()
