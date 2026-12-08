"""OpenTelemetry OTLP tracing setup compatible with Arize Phoenix and Langfuse."""

from __future__ import annotations

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
)

from app.config import Settings

_ACTIVE_PROVIDER: TracerProvider | None = None


def parse_otlp_headers(raw: str) -> dict[str, str]:
    """Parse comma-separated `Key=Value` OTLP header pairs (used for Langfuse/auth collectors)."""
    headers: dict[str, str] = {}
    for item in raw.split(","):
        pair = item.strip()
        if not pair or "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key:
            headers[key] = value
    return headers


def configure_telemetry(
    settings: Settings,
    *,
    span_exporter: SpanExporter | None = None,
) -> TracerProvider | None:
    """Initialize an OTLP TracerProvider when OTEL_ENABLED=true or an explicit exporter is provided."""
    global _ACTIVE_PROVIDER
    if not settings.otel_enabled and span_exporter is None:
        return None

    resource = Resource.create(
        {
            "service.name": settings.otel_service_name,
            "deployment.environment": settings.app_env,
        }
    )
    provider = TracerProvider(resource=resource)
    if span_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    else:
        headers = parse_otlp_headers(settings.otel_exporter_otlp_headers)
        exporter = OTLPSpanExporter(
            endpoint=settings.otel_exporter_otlp_endpoint,
            headers=headers or None,
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))

    _ACTIVE_PROVIDER = provider
    trace.set_tracer_provider(provider)
    return provider


def shutdown_telemetry() -> None:
    """Flush and tear down the active TracerProvider if initialized."""
    global _ACTIVE_PROVIDER
    if _ACTIVE_PROVIDER is not None:
        _ACTIVE_PROVIDER.shutdown()
        _ACTIVE_PROVIDER = None


def get_tracer() -> trace.Tracer:
    """Return a tracer from the active SDK provider, or the global no-op tracer."""
    if _ACTIVE_PROVIDER is not None:
        return _ACTIVE_PROVIDER.get_tracer("open-agent-control-plane")
    return trace.get_tracer("open-agent-control-plane")
