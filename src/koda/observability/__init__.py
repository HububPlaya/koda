"""
koda.observability
───────────────────
OpenTelemetry tracing and Sentry error capture for production deployments.

Environment:
    OTEL_EXPORTER_OTLP_ENDPOINT  e.g. http://localhost:4317 (Jaeger/Collector)
    OTEL_SERVICE_NAME            default: koda
    SENTRY_DSN                   Sentry project DSN
    KODA_TRACING                set to "1" to enable tracing
"""

from __future__ import annotations

import functools
import os
import time
from contextlib import contextmanager
from typing import Any, Callable, Generator

# ── Tracing ───────────────────────────────────────────────────────────────────

_tracer = None
_tracing_enabled = os.environ.get("KODA_TRACING") or os.environ.get("DEVAI_TRACING", "0") == "1"


def init_tracing(
    endpoint: str | None = None,
    service_name: str = "koda",
) -> None:
    """Initialize OpenTelemetry tracing. Call once at startup."""
    global _tracer, _tracing_enabled

    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.resources import Resource
    except ImportError:
        return   # otel not installed, silently skip

    otlp_endpoint = endpoint or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")

    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)

    if otlp_endpoint:
        try:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            exporter = OTLPSpanExporter(endpoint=otlp_endpoint)
            provider.add_span_processor(BatchSpanProcessor(exporter))
        except ImportError:
            try:
                from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
                exporter = OTLPSpanExporter(endpoint=f"{otlp_endpoint}/v1/traces")
                provider.add_span_processor(BatchSpanProcessor(exporter))
            except ImportError:
                pass

    trace.set_tracer_provider(provider)
    _tracer = trace.get_tracer("koda")
    _tracing_enabled = True


def get_tracer():
    global _tracer
    if _tracer is None and _tracing_enabled:
        init_tracing()
    return _tracer


@contextmanager
def span(
    name: str,
    attributes: dict[str, Any] | None = None,
) -> Generator[Any, None, None]:
    """Context manager that creates an OTel span if tracing is enabled."""
    tracer = get_tracer()
    if tracer is None:
        yield None
        return

    try:
        from opentelemetry import trace
        with tracer.start_as_current_span(name) as s:
            if attributes:
                for k, v in attributes.items():
                    s.set_attribute(k, str(v) if not isinstance(v, (bool, int, float, str)) else v)
            yield s
    except Exception:
        yield None


def trace_function(name: str | None = None, **static_attrs: Any) -> Callable:
    """Decorator that wraps a function in an OTel span."""
    def decorator(fn: Callable) -> Callable:
        span_name = name or fn.__qualname__
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            with span(span_name, attributes=static_attrs):
                return fn(*args, **kwargs)
        return wrapper
    return decorator


# ── Sentry ────────────────────────────────────────────────────────────────────

_sentry_initialized = False


def init_sentry(dsn: str | None = None, environment: str = "production") -> None:
    """Initialize Sentry error tracking."""
    global _sentry_initialized
    if _sentry_initialized:
        return

    sentry_dsn = dsn or os.environ.get("SENTRY_DSN")
    if not sentry_dsn:
        return

    try:
        import sentry_sdk
        sentry_sdk.init(
            dsn=sentry_dsn,
            environment=environment,
            traces_sample_rate=0.1,
            attach_stacktrace=True,
            send_default_pii=False,
        )
        _sentry_initialized = True
    except ImportError:
        pass


def capture_exception(exc: Exception, context: dict | None = None) -> None:
    """Capture an exception in Sentry if configured."""
    if not _sentry_initialized:
        return
    try:
        import sentry_sdk
        with sentry_sdk.push_scope() as scope:
            if context:
                for k, v in context.items():
                    scope.set_extra(k, v)
            sentry_sdk.capture_exception(exc)
    except Exception as exc:
        log.debug("%s:147: suppressed", exc)  # was: pass


def capture_message(message: str, level: str = "info") -> None:
    """Capture a message in Sentry."""
    if not _sentry_initialized:
        return
    try:
        import sentry_sdk
        sentry_sdk.capture_message(message, level=level)
    except Exception as exc:
        log.debug("%s:158: suppressed", exc)  # was: pass


# ── Datadog APM ───────────────────────────────────────────────────────────────

def init_datadog(service: str = "koda", env: str = "production") -> None:
    """Initialize Datadog APM tracing via ddtrace."""
    try:
        from ddtrace import patch_all, tracer
        patch_all()
        tracer.configure(hostname=os.environ.get("DD_AGENT_HOST", "localhost"),
                         port=int(os.environ.get("DD_TRACE_AGENT_PORT", "8126")))
    except ImportError:
        pass


# ── Review run metrics ────────────────────────────────────────────────────────

class RunMetrics:
    """Records timing and token metrics for a review run."""

    def __init__(self, run_name: str = "review") -> None:
        self.run_name = run_name
        self.start_ts  = time.perf_counter()
        self.files_reviewed    = 0
        self.files_cached      = 0
        self.files_errored     = 0
        self.total_input_tokens  = 0
        self.total_output_tokens = 0
        self.findings_by_sev: dict[str, int] = {"critical": 0, "warning": 0, "suggestion": 0}

    def record_file(self, cached: bool, errored: bool = False,
                    input_tokens: int = 0, output_tokens: int = 0) -> None:
        if errored:
            self.files_errored += 1
        elif cached:
            self.files_cached += 1
        else:
            self.files_reviewed += 1
        self.total_input_tokens  += input_tokens
        self.total_output_tokens += output_tokens

    def record_findings(self, findings: list) -> None:
        for f in findings:
            sev = f.severity if hasattr(f, "severity") else f.get("severity", "")
            self.findings_by_sev[sev] = self.findings_by_sev.get(sev, 0) + 1

    def finish(self) -> dict:
        elapsed = time.perf_counter() - self.start_ts
        return {
            "run_name":     self.run_name,
            "elapsed_s":    round(elapsed, 3),
            "files_reviewed": self.files_reviewed,
            "files_cached":   self.files_cached,
            "files_errored":  self.files_errored,
            "input_tokens":   self.total_input_tokens,
            "output_tokens":  self.total_output_tokens,
            "findings":       self.findings_by_sev,
        }

    def emit_otel(self) -> None:
        """Emit run metrics as OTel span."""
        metrics = self.finish()
        with span(f"koda.{self.run_name}", attributes=metrics):
            pass

    def emit_sentry_breadcrumb(self) -> None:
        if not _sentry_initialized:
            return
        try:
            import sentry_sdk
            sentry_sdk.add_breadcrumb(
                category="koda",
                message=f"Review run completed: {self.findings_by_sev}",
                level="info",
                data=self.finish(),
            )
        except Exception as exc:
            log.debug("%s:236: suppressed", exc)  # was: pass


# ── Prometheus metrics ────────────────────────────────────────────────────────

def push_prometheus_metrics(
    results: dict,
    gateway_url: str | None = None,
    job: str = "koda",
) -> bool:
    """
    Push review metrics to a Prometheus Pushgateway.

    Install: pip install prometheus-client
    Config:  KODA_PROMETHEUS_GATEWAY=http://prometheus-pushgateway:9091

    Metrics exported:
        koda_findings_total{severity="critical"} N
        koda_findings_total{severity="warning"}  N
        koda_files_scanned_total               N
    """
    import os
    url = gateway_url or os.environ.get("KODA_PROMETHEUS_GATEWAY") or os.environ.get("DEVAI_PROMETHEUS_GATEWAY", "")
    if not url:
        return False

    try:
        from prometheus_client import (  # type: ignore[import]
            CollectorRegistry, Gauge, Counter, push_to_gateway,
        )
    except ImportError:
        import logging as _log
        _log.getLogger(__name__).warning("Prometheus metrics require: pip install prometheus-client")
        return False

    registry = CollectorRegistry()

    all_findings = [f for fs in results.values() for f in fs]
    _sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")

    n_crit = sum(1 for f in all_findings if _sev(f) == "critical")
    n_warn = sum(1 for f in all_findings if _sev(f) == "warning")
    n_sugg = sum(1 for f in all_findings if _sev(f) == "suggestion")
    n_files = len(results)

    g_crit  = Gauge("koda_findings_critical",   "Critical findings", registry=registry)
    g_warn  = Gauge("koda_findings_warning",    "Warning findings",  registry=registry)
    g_sugg  = Gauge("koda_findings_suggestion", "Suggestions",       registry=registry)
    g_files = Gauge("koda_files_scanned",       "Files scanned",     registry=registry)

    g_crit.set(n_crit)
    g_warn.set(n_warn)
    g_sugg.set(n_sugg)
    g_files.set(n_files)

    try:
        push_to_gateway(url, job=job, registry=registry)
        return True
    except Exception as exc:
        import logging as _log
        _log.getLogger(__name__).warning("Prometheus push failed: %s", exc)
        return False


def get_prometheus_registry():
    """Return a Prometheus registry pre-populated with koda metrics."""
    try:
        from prometheus_client import CollectorRegistry, Gauge  # type: ignore[import]
        registry = CollectorRegistry()
        # These are created but not set — caller populates them
        Gauge("koda_findings_critical",   "Critical findings",  registry=registry)
        Gauge("koda_findings_warning",    "Warning findings",   registry=registry)
        Gauge("koda_findings_suggestion", "Suggestions",        registry=registry)
        Gauge("koda_files_scanned",       "Files scanned",      registry=registry)
        Gauge("koda_review_cost_usd",     "Review cost in USD", registry=registry)
        return registry
    except ImportError:
        return None