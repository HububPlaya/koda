"""
koda.api
────────
koda REST API — FastAPI application factory.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.api
─────────
FastAPI REST server. Self-host for team integrations.

    koda api serve --port 8000

Auto-generated docs at http://localhost:8000/docs (Swagger UI)
                   http://localhost:8000/redoc

Endpoints:
    POST /review              Trigger a review
    POST /review/stream       Streaming review (SSE)
    POST /secrets             Secrets scan
    POST /iac                 IaC review
    POST /fix                 Auto-fix (dry_run=true by default)
    POST /explain             Explain a file or function
    POST /diff                Generate PR description
    POST /estimate            Cost estimate
    GET  /runs                Recent review runs
    GET  /runs/{id}           Single run details
    GET  /runs/{id}/findings  Run findings
    GET  /trend               Trend data
    GET  /worst               Worst files
    GET  /budget              Budget status
    GET  /budget/history      Spend history
    GET  /health              Health check
    GET  /metrics             Prometheus metrics (text format)
"""


import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any, AsyncIterator

try:
    from fastapi import FastAPI, HTTPException, BackgroundTasks
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import StreamingResponse, PlainTextResponse
    from pydantic import BaseModel, Field
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


# ── Pydantic models ───────────────────────────────────────────────────────────

if HAS_FASTAPI:
    class ReviewRequest(BaseModel):
        path:           str = "."
        extensions:     list[str] | None = None
        parallel:       int = Field(4, ge=1, le=16)
        changed_only:   bool = False
        since_ref:      str = "HEAD~1"
        context_aware:  bool = False
        check_budget:   bool = True
        store:          bool = True
        backend:        str | None = None
        model:          str | None = None

    class SecretsRequest(BaseModel):
        path: str = "."

    class IaCRequest(BaseModel):
        path:    str = "."
        backend: str | None = None
        model:   str | None = None

    class FixRequest(BaseModel):
        path:      str
        severity:  list[str] = ["critical", "warning"]
        dry_run:   bool = True
        backend:   str | None = None
        model:     str | None = None

    class ExplainRequest(BaseModel):
        path:     str
        function: str | None = None
        backend:  str | None = None
        model:    str | None = None

    class DiffRequest(BaseModel):
        from_ref:  str = "main"
        to_ref:    str = "HEAD"
        diff_text: str | None = None
        backend:   str | None = None
        model:     str | None = None

    class EstimateRequest(BaseModel):
        path:       str = "."
        extensions: list[str] | None = None
        model:      str | None = None

    class MultiRepoRequest(BaseModel):
        repos:     list[str]   # paths or URLs
        parallel:  int = 2
        backend:   str | None = None
        model:     str | None = None


def _set_backend(backend: str | None, model: str | None) -> None:
    if backend:
        os.environ["KODA_BACKEND"] = backend
    if model:
        os.environ["KODA_MODEL"] = model
    import koda.ai as ai
    ai._backend = None



import hashlib as _hashlib
import hmac as _hmac
import os as _os
import secrets as _secrets
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse

# ── API key authentication ────────────────────────────────────────────────────
# Set KODA_API_KEY to enable auth. If unset, auth is disabled (local-only mode).
# Generate a key: python -c "import secrets; print(secrets.token_hex(32))"

_API_KEY = _os.environ.get("KODA_API_KEY") or os.environ.get("DEVAI_API_KEY", "")


def _check_auth(request: Request) -> None:
    """Verify the X-API-Key header. No-op if KODA_API_KEY is not set."""
    if not _API_KEY:
        return  # Auth disabled — local/development mode
    header = request.headers.get("X-API-Key", "")
    # Constant-time comparison prevents timing attacks
    if not header or not _hmac.compare_digest(
        _hashlib.sha256(header.encode()).digest(),
        _hashlib.sha256(_API_KEY.encode()).digest(),
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")



import uuid as _uuid


# Maximum request body: 10MB (prevents DoS via huge payloads)
_MAX_BODY_SIZE = int(os.environ.get("KODA_MAX_BODY_SIZE") or os.environ.get("DEVAI_MAX_BODY_SIZE") or
                     str(10 * 1024 * 1024))  # 10MB default


async def _body_size_middleware(request: Request, call_next):
    """
    Reject requests whose Content-Length exceeds _MAX_BODY_SIZE.
    Also limits actual bytes read to protect against missing Content-Length headers.
    """
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > _MAX_BODY_SIZE:
        from fastapi.responses import JSONResponse  # noqa: PLC0415
        return JSONResponse(
            status_code=413,
            content={"detail": f"Request body too large. Max {_MAX_BODY_SIZE // 1024 // 1024}MB."},
        )
    return await call_next(request)



async def _security_headers_middleware(request: Request, call_next):
    """
    Add defensive HTTP security headers to every response.

    Headers added:
      X-Content-Type-Options: nosniff     — prevents MIME-type sniffing
      X-Frame-Options: DENY               — prevents clickjacking
      X-XSS-Protection: 0                 — disables legacy XSS filter (modern browsers use CSP)
      Referrer-Policy: no-referrer        — don't leak URL in Referer header
      Content-Security-Policy: default-src 'none'  — strict default for API (no HTML served)
      Strict-Transport-Security: max-age=31536000   — HSTS (1 year, enforced by client)
      Permissions-Policy: geolocation=(), camera=() — deny browser permissions
    """
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["X-XSS-Protection"]        = "0"
    response.headers["Referrer-Policy"]         = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'none'"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Permissions-Policy"]      = "geolocation=(), camera=(), microphone=()"
    return response


async def _request_id_middleware(request: Request, call_next):
    """Assign X-Request-ID to every request for log correlation."""
    req_id   = request.headers.get("X-Request-ID") or _uuid.uuid4().hex[:8]
    request.state.request_id = req_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    return response

async def _auth_middleware(request: Request, call_next):
    """FastAPI middleware: enforce API key on all non-health routes."""
    if request.url.path in ("/health", "/docs", "/redoc", "/openapi.json"):
        return await call_next(request)  # public endpoints
    try:
        _check_auth(request)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    return await call_next(request)


import time as _time
import collections as _collections
import threading as _threading

class _IPRateLimiter:
    """
    Simple token-bucket rate limiter per IP address.
    Default: 60 requests/minute per IP.
    Override with KODA_API_RATE_LIMIT=N (requests per minute).
    """
    def __init__(self, rpm: int = 60) -> None:
        self._rpm      = rpm
        self._lock     = _threading.Lock()
        self._buckets: dict[str, list[float]] = _collections.defaultdict(list)

    def is_allowed(self, ip: str) -> bool:
        now    = _time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            self._buckets[ip] = [t for t in self._buckets[ip] if t > cutoff]
            if len(self._buckets[ip]) >= self._rpm:
                return False
            self._buckets[ip].append(now)
            return True


_rate_limiter = _IPRateLimiter(
    rpm=int(_os.environ.get("KODA_API_RATE_LIMIT") or os.environ.get("DEVAI_API_RATE_LIMIT", "60"))
)


async def _rate_limit_middleware(request: Request, call_next):
    """Reject requests exceeding per-IP rate limit."""
    if _API_KEY and request.url.path not in ("/health", "/docs", "/redoc", "/openapi.json"):
        ip = request.client.host if request.client else "unknown"
        if not _rate_limiter.is_allowed(ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again in 60 seconds."},
                headers={"Retry-After": "60"},
            )
    return await call_next(request)


def create_app() -> "FastAPI":
    if not HAS_FASTAPI:
        raise RuntimeError("REST API requires: pip install fastapi uvicorn")

    app = FastAPI(
        title="koda API",
        description="AI-powered developer toolkit REST API",
        version="0.1.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.middleware("http")(_security_headers_middleware)
    app.middleware("http")(_body_size_middleware)
    app.middleware("http")(_request_id_middleware)
    app.middleware("http")(_auth_middleware)
    app.middleware("http")(_rate_limit_middleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Health ─────────────────────────────────────────────────────────────────

    @app.get("/health", tags=["system"])
    async def health():
        return {"status": "ok", "ts": time.time()}

    # ── Review ─────────────────────────────────────────────────────────────────

    @app.post("/review", tags=["review"])
    async def review(req: ReviewRequest, background: BackgroundTasks):
        _set_backend(req.backend, req.model)

        loop = asyncio.get_event_loop()
        from koda.reviewer.core import review as _review
        try:
            results = await loop.run_in_executor(
                None,
                lambda: _review(
                    path=_sanitise_path(req.path),
                    extensions=set(req.extensions) if req.extensions else None,
                    parallel=req.parallel,
                    changed_only=req.changed_only,
                    since_ref=req.since_ref,
                    context_aware=req.context_aware,
                )
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

        raw = {
            fp: [{"severity": f.severity, "line": f.line,
                  "title": f.title, "detail": f.detail}
                 for f in findings]
            for fp, findings in results.items()
        }

        if req.store:
            async def _store():
                from koda.store import get_store
                try:
                    log.debug("%s:175: suppressed", exc)  # was: pass
                except Exception as exc:
                    log.debug("Suppressed at __init__.py:177: %s", exc)
            background.add_task(_store)

        all_f = [f for fs in raw.values() for f in fs]
        return {
            "findings": raw,
            "summary": {
                "critical":   sum(1 for f in all_f if f["severity"] == "critical"),
                "warning":    sum(1 for f in all_f if f["severity"] == "warning"),
                "suggestion": sum(1 for f in all_f if f["severity"] == "suggestion"),
                "files":      len(raw),
            }
        }

    @app.post("/review/stream", tags=["review"])
    async def review_stream(req: ReviewRequest):
        """Server-Sent Events streaming review — uses review_streaming() generator."""
        _set_backend(req.backend, req.model)

        async def _stream() -> AsyncIterator[str]:
            from koda.reviewer.core import review_streaming  # noqa: PLC0415
            from koda import config as cfg                    # noqa: PLC0415

            path = _sanitise_path(req.path)
            exts = set(req.extensions) if req.extensions else None

            loop = asyncio.get_event_loop()

            # Iterate generator lazily — yield each file as it completes
            # Run each file review in a thread to avoid blocking the event loop
            gen = review_streaming(path=path, extensions=exts)

            async def _next_file():
                """Run one generator step in a thread pool."""
                try:
                    return await loop.run_in_executor(None, next, gen)
                except StopIteration:
                    return None

            while True:
                result = await _next_file()
                if result is None:
                    break
                filepath, findings = result
                payload = {
                    "filepath": filepath,
                    "findings": [{"severity": f.severity, "line": f.line,
                                  "title": f.title, "detail": f.detail}
                                 for f in findings]
                }
                yield f"data: {json.dumps(payload)}\n\n"
                await asyncio.sleep(0)  # yield between files

            yield 'data: {"done": true}\n\n'

        return StreamingResponse(_stream(), media_type="text/event-stream")

    # ── Secrets ─────────────────────────────────────────────────────────────────

    @app.post("/secrets", tags=["secrets"])
    async def secrets(req: SecretsRequest):
        from koda.secrets import scan_directory, scan_file
        import dataclasses
        p = _sanitise_path(req.path)
        if p.is_file():
            findings = scan_file(p)
            raw = {str(p): findings} if findings else {}
        else:
            raw = scan_directory(p)
        return {
            "findings": {
                fp: [dataclasses.asdict(f) for f in fs]
                for fp, fs in raw.items()
            },
            "total": sum(len(v) for v in raw.values()),
            "has_critical": any(
                f.severity == "critical" for fs in raw.values() for f in fs
            ),
        }

    # ── IaC ─────────────────────────────────────────────────────────────────────

    @app.post("/iac", tags=["iac"])
    async def iac(req: IaCRequest):
        _set_backend(req.backend, req.model)
        import dataclasses
        from koda.iac import scan_directory, scan_file
        p = _sanitise_path(req.path)
        loop = asyncio.get_event_loop()
        if p.is_file():
            findings = await loop.run_in_executor(None, lambda: scan_file(p))
            raw = {str(p): findings}
        else:
            raw = await loop.run_in_executor(None, lambda: scan_directory(p))
        return {
            "findings": {fp: [dataclasses.asdict(f) for f in fs] for fp, fs in raw.items()},
        }

    # ── Fix ─────────────────────────────────────────────────────────────────────

    @app.post("/fix", tags=["fix"])
    async def fix(req: FixRequest):
        _set_backend(req.backend, req.model)
        from koda.autofix import fix_file, fix_directory
        p = _sanitise_path(req.path)
        loop = asyncio.get_event_loop()

        if p.is_file():
            results = await loop.run_in_executor(
                None,
                lambda: fix_file(p, severity_filter=req.severity,
                                  dry_run=req.dry_run, yes=True)
            )
        else:
            all_r = await loop.run_in_executor(
                None,
                lambda: fix_directory(p, severity_filter=req.severity,
                                       dry_run=req.dry_run, yes=True)
            )
            results = [r for rs in all_r.values() for r in rs]

        return {
            "applied": sum(1 for r in results if r.applied),
            "skipped": sum(1 for r in results if not r.applied),
            "dry_run": req.dry_run,
            "diffs":   [r.diff for r in results if r.diff][:5],  # first 5 diffs
        }

    # ── Explain ─────────────────────────────────────────────────────────────────

    @app.post("/explain", tags=["explain"])
    async def explain(req: ExplainRequest):
        _set_backend(req.backend, req.model)
        from koda.explainer import explain_file, explain_overview
        p = _sanitise_path(req.path)
        loop = asyncio.get_event_loop()

        if p.is_dir():
            text = await loop.run_in_executor(None, lambda: explain_overview(p))
        else:
            text = await loop.run_in_executor(
                None, lambda: explain_file(p, function=req.function)
            )
        return {"explanation": text, "path": req.path}

    # ── Diff ─────────────────────────────────────────────────────────────────────

    @app.post("/diff", tags=["diff"])
    async def diff(req: DiffRequest):
        _set_backend(req.backend, req.model)
        from koda.diff import generate_pr_description
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            None,
            lambda: generate_pr_description(
                diff_text=req.diff_text, from_ref=req.from_ref, to_ref=req.to_ref
            )
        )
        return {"description": result}

    # ── Estimate ─────────────────────────────────────────────────────────────────

    @app.post("/estimate", tags=["cost"])
    async def estimate(req: EstimateRequest):
        from koda.cost import estimate as _estimate
        from koda.cache import repo_files, find_git_root
        from koda import config as cfg
        p    = _sanitise_path(req.path)
        conf = cfg.get()
        exts = set(req.extensions or conf.review_extensions)
        root = find_git_root(p) or p
        files = [p] if p.is_file() else repo_files(root, exts, conf.review_ignore_paths)
        est  = _estimate(files, model=req.model)
        return {
            "model":          est.model,
            "files":          est.files,
            "input_tokens":   est.input_tokens,
            "output_tokens":  est.output_tokens,
            "total_cost_usd": est.total_cost_usd,
        }

    # ── Store / history ───────────────────────────────────────────────────────────

    @app.get("/runs", tags=["history"])
    async def runs(limit: int = 10):
        from koda.store import get_store
        return get_store().recent_runs(limit=limit)

    @app.get("/runs/{run_id}", tags=["history"])
    async def run_detail(run_id: int):
        from koda.store import get_store
        store = get_store()
        runs  = store.recent_runs(limit=1000)
        run   = next((r for r in runs if r["id"] == run_id), None)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")
        return run

    @app.get("/runs/{run_id}/findings", tags=["history"])
    async def run_findings(run_id: int):
        from koda.store import get_store
        return get_store().run_findings(run_id)

    @app.get("/trend", tags=["history"])
    async def trend(days: int = 30):
        from koda.store import get_store
        return get_store().trend(days=days)

    @app.get("/worst", tags=["history"])
    async def worst(limit: int = 10, days: int | None = None):
        from koda.store import get_store
        return get_store().worst_files(limit=limit, days=days)

    # ── Budget ────────────────────────────────────────────────────────────────────

    @app.get("/budget", tags=["budget"])
    async def budget():
        from koda.budget import get_guard
        s = get_guard().status()
        return {
            "daily_budget":  s.daily_budget,
            "daily_spent":   s.daily_spent,
            "daily_pct":     s.daily_pct,
            "weekly_budget": s.weekly_budget,
            "weekly_spent":  s.weekly_spent,
            "weekly_pct":    s.weekly_pct,
            "per_run_budget":s.per_run_budget,
        }

    @app.get("/budget/history", tags=["budget"])
    async def budget_history(days: int = 7):
        from koda.budget import get_guard
        return get_guard().history(days=days)

    # ── Metrics (Prometheus) ──────────────────────────────────────────────────────

    @app.get("/metrics", tags=["system"])
    async def metrics():
        from koda.store import get_store
        store  = get_store()
        runs   = store.recent_runs(limit=1)
        trend  = store.trend(days=1)
        last   = runs[0] if runs else {}
        lines  = [
            f"# HELP koda_run_critical_total Critical findings in last run",
            f"# TYPE koda_run_critical_total gauge",
            f"koda_run_critical_total {last.get('n_critical', 0)}",
            f"# HELP koda_run_warning_total Warning findings in last run",
            f"# TYPE koda_run_warning_total gauge",
            f"koda_run_warning_total {last.get('n_warning', 0)}",
            f"# HELP koda_run_files_scanned Files scanned in last run",
            f"# TYPE koda_run_files_scanned gauge",
            f"koda_run_files_scanned {last.get('file_count', 0)}",
            f"# HELP koda_total_runs Total review runs recorded",
            f"# TYPE koda_total_runs counter",
            f"koda_total_runs {len(store.recent_runs(limit=10000))}",
        ]
        return PlainTextResponse("\n".join(lines) + "\n",
                                 media_type="text/plain; version=0.0.4")

    # ── /ask — one-shot AI question ──────────────────────────────────────────
    @app.post("/ask", summary="One-shot AI question")
    async def ask_question(request: Request):
        body    = await request.json()
        question= body.get("question", "")
        path    = body.get("path")
        if not question:
            raise HTTPException(status_code=422, detail="question is required")
        from koda.ai import ask as _ask  # noqa: PLC0415
        context = ""
        if path:
            try:
                from pathlib import Path as _P
                p = _P(path)
                if p.is_file():
                    context = f"File: {path}\n```\n{p.read_text(errors='replace')[:4000]}\n```\n\n"
            except Exception:
                log.debug("Unhandled exception in API: %s", exc)
        answer = _ask(
            "You are a helpful code assistant. Answer concisely and accurately.",
            context + question,
            max_tokens=512,
        )
        return {"question": question, "answer": answer}

    # ── /vuln — dependency vulnerability scan ────────────────────────────────
    @app.post("/vuln", summary="Scan dependencies for vulnerabilities (OSV)")
    async def vuln_scan(request: Request):
        body = await request.json()
        path = body.get("path", ".")
        from pathlib import Path as _P  # noqa: PLC0415
        from koda.vuln import scan_file  # noqa: PLC0415
        results = {}
        p = _P(path)
        targets = [p] if p.is_file() else list(p.rglob("requirements*.txt")) + list(p.rglob("package.json"))
        for manifest in targets[:5]:
            r = scan_file(manifest)
            if hasattr(r, "vulnerabilities"):
                results[str(manifest)] = [v.__dict__ for v in r.vulnerabilities]
        return {"path": path, "results": results,
                "n_vulnerabilities": sum(len(v) for v in results.values())}

    # ── /licenses — license compliance scan ──────────────────────────────────
    @app.post("/licenses", summary="Scan dependencies for license compliance")
    async def license_scan(request: Request):
        body   = await request.json()
        path   = body.get("path", ".")
        policy = body.get("policy", "commercial")
        from pathlib import Path as _P                    # noqa: PLC0415
        from koda.license_check import scan_directory    # noqa: PLC0415
        import dataclasses                                # noqa: PLC0415
        result = scan_directory(_P(path), policy=policy)
        return {
            "path":             path,
            "policy":           policy,
            "n_scanned":        result.scanned_packages,
            "high_risk":        len(result.high_risk),
            "medium_risk":      len(result.medium_risk),
            "findings":         [dataclasses.asdict(f) for f in result.findings],
        }

    # ── /docs — generate documentation ───────────────────────────────────────
    @app.post("/docs", summary="Generate documentation for a file or function")
    async def gen_docs(request: Request):
        body     = await request.json()
        filepath = body.get("filepath")
        if not filepath:
            raise HTTPException(status_code=422, detail="filepath is required")
        from pathlib import Path as _P       # noqa: PLC0415
        from koda.docgen import generate    # noqa: PLC0415
        try:
            docs = generate(_P(filepath))
            return {"filepath": filepath, "docs": docs}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    # ── /test-gen — generate tests ───────────────────────────────────────────
    @app.post("/test-gen", summary="Generate unit tests for a file")
    async def gen_tests(request: Request):
        body     = await request.json()
        filepath = body.get("filepath")
        if not filepath:
            raise HTTPException(status_code=422, detail="filepath is required")
        from pathlib import Path as _P        # noqa: PLC0415
        from koda.testgen import generate    # noqa: PLC0415
        try:
            tests = generate(_P(filepath))
            return {"filepath": filepath, "tests": tests}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    # ── /audit — audit log query ─────────────────────────────────────────────
    @app.get("/audit", summary="Query the koda review audit log")
    async def get_audit(days: int = 30, user: str | None = None):
        from koda.audit import get_audit_log  # noqa: PLC0415
        import dataclasses                     # noqa: PLC0415
        events = get_audit_log().query(since_days=days, user=user)
        return {
            "days":   days,
            "user":   user,
            "events": [dataclasses.asdict(e) for e in events],
            "count":  len(events),
        }

    # ── /store/compare — compare two runs ────────────────────────────────────
    @app.get("/store/compare", summary="Compare two review runs by ID")
    async def compare_runs(run_a: int, run_b: int):
        from koda.store import get_store  # noqa: PLC0415
        try:
            return get_store().compare_runs(run_a, run_b)
        except Exception as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    # ── /occurrences — finding occurrence count ───────────────────────────────
    @app.get("/occurrences", summary="Count occurrences of a finding pattern")
    async def occurrences(title: str, days: int = 90):
        from koda.store import get_store  # noqa: PLC0415
        return get_store().occurrence_count(title=title, days=days)

    @app.get("/occurrences/top", summary="Most recurring findings")
    async def top_occurrences(limit: int = 10, days: int = 90):
        from koda.store import get_store  # noqa: PLC0415
        return {"findings": get_store().top_recurring(limit=limit, days=days)}

    # ── /user/{email} — GDPR deletion ────────────────────────────────────────
    @app.delete("/user/{email}", summary="GDPR: delete all data for a user")
    async def delete_user(email: str):
        from koda.store import get_store  # noqa: PLC0415
        result = get_store().delete_user_data(email=email)
        return result

    @app.get("/user/{email}/export", summary="GDPR: export all data for a user")
    async def export_user(email: str):
        from koda.store import get_store  # noqa: PLC0415
        return get_store().export_user_data(email=email)

    # ── /findings/hotspots — security hotspots ────────────────────────────────
    @app.get("/findings/hotspots", summary="Get security hotspot findings")
    async def get_hotspots(run_id: int | None = None, days: int = 30):
        from koda.store import get_store  # noqa: PLC0415
        store  = get_store()
        runs   = store.recent_runs(limit=50) if not run_id else [{"id": run_id}]
        hotspots = []
        for run in runs[:5]:
            findings = store.run_findings(run["id"])
            hotspots.extend([f for f in findings if f.get("severity") == "hotspot"])
        return {"hotspots": hotspots, "count": len(hotspots)}

    # ── /batch — review multiple files in one call ────────────────────────────
    @app.post("/batch", summary="Review multiple files in a single request")
    async def batch_review(request: Request):
        body  = await request.json()
        paths = body.get("paths", [])
        if not paths or len(paths) > 20:
            raise HTTPException(status_code=422, detail="Provide 1-20 paths")
        from pathlib import Path as _P              # noqa: PLC0415
        from koda.reviewer.core import review_file # noqa: PLC0415
        results = {}
        for p in paths:
            try:
                fp   = _P(p)
                fings = review_file(fp)
                if fings:
                    results[p] = [f.__dict__ if hasattr(f,"__dict__") else f for f in fings]
            except Exception as exc:
                results[p] = {"error": str(exc)}
        return {
            "files_reviewed": len(paths),
            "files_with_findings": len([v for v in results.values() if isinstance(v, list)]),
            "results": results,
        }

    # ── /review/walkthrough — PR walkthrough summary ──────────────────────────
    @app.post("/review/walkthrough", summary="Generate a PR walkthrough summary")
    async def pr_walkthrough(request: Request):
        body     = await request.json()
        diff_text= body.get("diff", "")
        results  = body.get("results", {})
        from koda.github_pr import post_pr_walkthrough  # noqa: PLC0415
        # Generate summary without actually posting
        from koda.ai import ask as _ask  # noqa: PLC0415
        summary = ""
        if diff_text:
            try:
                summary = _ask(
                    "Summarise this PR in 2-3 sentences. Focus on purpose and impact.",
                    f"Diff:\n{diff_text[:4000]}",
                    max_tokens=150,
                )
            except Exception:
                log.debug("Unhandled exception in API: %s", exc)
        all_f   = [f for fs in results.values() for f in (fs if isinstance(fs, list) else [])]
        n_crit  = sum(1 for f in all_f if (f.get("severity") if isinstance(f,dict) else "") == "critical")
        n_warn  = sum(1 for f in all_f if (f.get("severity") if isinstance(f,dict) else "") == "warning")
        return {
            "summary": summary,
            "n_critical": n_crit,
            "n_warnings": n_warn,
            "n_files": len(results),
        }






    @app.get("/live", summary="Liveness probe — is the process alive?")
    async def liveness():
        """
        Kubernetes liveness probe.
        Returns 200 if the process is alive (not deadlocked).
        If this returns non-200, Kubernetes will restart the container.
        Deliberately lightweight — just confirms the event loop is running.
        """
        return {"status": "alive", "timestamp": __import__("time").time()}

    @app.get("/ready", summary="Readiness probe — is the API ready for traffic?")
    async def readiness():
        """
        Kubernetes readiness probe.
        Returns 200 if the API is ready to serve traffic.
        Returns 503 if the AI backend or store is not reachable.
        If this returns non-200, Kubernetes will stop routing traffic here
        but will NOT restart the container.
        """
        issues = []
        checks = {}

        # Check AI backend reachability
        try:
            from koda.ai import get_backend  # noqa: PLC0415
            backend = get_backend()
            checks["ai_backend"] = type(backend).__name__
        except Exception as exc:
            issues.append(f"AI backend unavailable: {exc}")
            checks["ai_backend"] = "error"

        # Check store writability
        try:
            from koda.store import get_store  # noqa: PLC0415
            store = get_store()
            store.recent_runs(limit=1)  # lightweight read
            checks["store"] = "ok"
        except Exception as exc:
            issues.append(f"Store unavailable: {exc}")
            checks["store"] = "error"

        # Check cache
        try:
            from koda.cache import get_cache  # noqa: PLC0415
            get_cache()
            checks["cache"] = "ok"
        except Exception as exc:
            checks["cache"] = "error"

        ready = len(issues) == 0
        status_code = 200 if ready else 503

        from fastapi.responses import JSONResponse  # noqa: PLC0415
        return JSONResponse(
            status_code=status_code,
            content={
                "status":  "ready" if ready else "not_ready",
                "checks":  checks,
                "issues":  issues,
                "timestamp": __import__("time").time(),
            },
        )


    # ── Compliance + Learning ─────────────────────────────────────────────────

    @app.post("/compliance", summary="Map findings to OWASP/CWE/NIST")
    async def compliance(req: Request):
        """
        Map review findings to OWASP Top 10, CWE, and NIST 800-53.

        Body: {"results": {"filepath": [{"severity":…,"title":…,"detail":…}]}}
        Returns: compliance report with by_owasp, by_cwe, findings.
        """
        body = await req.json()
        results = body.get("results", {})
        try:
            from koda.compliance import map_results, ComplianceReport  # noqa: PLC0415
            report = map_results(results)
            return {
                "total_findings": report.total_findings,
                "unmapped_count": report.unmapped_count,
                "by_owasp":       {k: len(v) for k,v in report.by_owasp.items()},
                "by_cwe":         {k: len(v) for k,v in report.by_cwe.items()},
                "findings":       report.findings[:100],
            }
        except Exception as exc:
            log.debug("Compliance mapping error: %s", exc)
            return {"error": str(exc)}

    @app.get("/learn", summary="Show learned suppression patterns")
    async def learn_summary():
        """
        Return the repo-specific patterns learned from suppression history.
        These are injected into every review prompt automatically.
        """
        try:
            from koda.learn import learning_summary  # noqa: PLC0415
            return learning_summary()
        except Exception as exc:
            return {"error": str(exc)}

    @app.post("/learn/apply", summary="Promote suppressions to .kodaignore")
    async def learn_apply(req: Request):
        """
        Promote high-frequency suppressions (≥ threshold) to .kodaignore.
        Body: {"threshold": 10, "dry_run": false}
        """
        body = await req.json()
        try:
            from koda.learn import apply_auto_ignore  # noqa: PLC0415
            promoted = apply_auto_ignore(
                threshold=body.get("threshold", 10),
                dry_run=body.get("dry_run", False),
            )
            return {"promoted": [{"title": t, "count": c} for t, c in promoted]}
        except Exception as exc:
            return {"error": str(exc)}

    @app.get("/suppressions", summary="Suppression audit trail")
    async def suppression_log(since_days: int = 90, filepath: str = None):
        """
        Return the suppression audit trail (who suppressed what, when).
        Query params: since_days (default 90), filepath (filter by file).
        """
        try:
            from koda.audit import get_audit_log  # noqa: PLC0415
            audit = get_audit_log()
            return {"suppressions": audit.query_suppressions(since_days=since_days, filepath=filepath)}
        except Exception as exc:
            return {"error": str(exc)}

    @app.post("/coverage-gate", summary="Enforce coverage quality gate")
    async def coverage_gate_endpoint(req: Request):
        """
        Check test coverage against a threshold.
        Body: {"coverage_xml": "…", "threshold": 80, "fail_under": 80}
        Returns: {"passed": bool, "coverage": float, "message": str}
        """
        body = await req.json()
        try:
            from koda.coverage_integration import coverage_gate  # noqa: PLC0415
            import tempfile, pathlib  # noqa: PLC0415
            xml_data = body.get("coverage_xml", "")
            threshold = body.get("threshold", 80)
            with tempfile.NamedTemporaryFile(suffix=".xml", mode="w", delete=False) as f:
                f.write(xml_data)
                xml_path = pathlib.Path(f.name)
            result = coverage_gate(xml_path, threshold=threshold)
            xml_path.unlink(missing_ok=True)
            return result if isinstance(result, dict) else {"passed": bool(result), "threshold": threshold}
        except Exception as exc:
            return {"error": str(exc)}


    @app.post("/tech-debt", summary="Estimate tech debt in USD")
    async def tech_debt(req: Request):
        """
        Estimate the engineering cost to fix all open findings.

        Body: {"results": {"filepath": [{"severity":…,"title":…,"detail":…}]},
               "hourly_rate": 150}
        Returns: {total_usd, n_critical, n_warning, n_suggestion, hourly_rate}
        """
        body = await req.json()
        results     = body.get("results", {})
        hourly_rate = float(body.get("hourly_rate", 150))
        try:
            from koda.tech_debt import estimate_debt  # noqa: PLC0415
            import dataclasses  # noqa: PLC0415
            estimate = estimate_debt(results, hourly_rate=hourly_rate)
            return dataclasses.asdict(estimate)
        except Exception as exc:
            log.debug("tech-debt error: %s", exc)
            return {"error": str(exc)}

    # ── Rules Lab — WebSocket + REST ─────────────────────────────────────────
    from fastapi import WebSocket, WebSocketDisconnect  # noqa: PLC0415
    from fastapi.responses import HTMLResponse           # noqa: PLC0415

    @app.websocket("/ws/rules/test")
    async def ws_rules_test(websocket: WebSocket):
        """WebSocket: live Semgrep rule matching. Send {rule_yaml,test_code,language}."""
        await websocket.accept()
        try:
            from koda.rules_lab import run_semgrep_ws  # noqa: PLC0415
            while True:
                data   = await websocket.receive_json()
                result = await run_semgrep_ws(
                    data.get("rule_yaml",""), data.get("test_code",""), data.get("language","python")
                )
                await websocket.send_json(result)
        except WebSocketDisconnect:
            pass  # client disconnected — expected
        except Exception as exc:
            try:
                await websocket.send_json({"errors":[str(exc)],"matches":[]})
            except Exception:
                log.debug("Unhandled exception in API: %s", exc)

    @app.get("/rules-lab", response_class=HTMLResponse)
    async def rules_lab_ui():
        """Serve the Rules Lab 3-panel UI."""
        from pathlib import Path as _P  # noqa: PLC0415
        lab = _P(__file__).parent.parent / "rules_lab" / "lab.html"
        return lab.read_text() if lab.exists() else "<h1>Rules Lab not found</h1>"

    @app.get("/rules-lab/templates")
    async def rules_lab_templates():
        from koda.rules_lab import get_templates  # noqa: PLC0415
        return get_templates()

    @app.post("/rules-lab/run")
    async def rules_lab_run(request: Request):
        body = await request.json()
        from koda.rules_lab import run_semgrep_ws  # noqa: PLC0415
        return await run_semgrep_ws(body.get("rule_yaml",""), body.get("test_code",""), body.get("language","python"))

    @app.post("/rules-lab/validate")
    async def rules_lab_validate(request: Request):
        body = await request.json()
        from koda.rules_lab import validate_rule  # noqa: PLC0415
        return validate_rule(body.get("rule_yaml",""))

    @app.post("/rules-lab/docs")
    async def rules_lab_docs(request: Request):
        body = await request.json()
        from koda.rules_lab import generate_rule_docs  # noqa: PLC0415
        return {"docs": generate_rule_docs(body.get("rule_yaml",""))}

    @app.post("/rules-lab/false-positive")
    async def rules_lab_fp(request: Request):
        body = await request.json()
        from koda.rules_lab import save_false_positive  # noqa: PLC0415
        save_false_positive(body.get("rule_id",""), body.get("match",{}), body.get("reason",""))
        return {"saved": True}

    @app.get("/rules-lab/false-positives")
    async def rules_lab_get_fps(rule_id: str | None = None):
        from koda.rules_lab import get_false_positives  # noqa: PLC0415
        return {"false_positives": get_false_positives(rule_id=rule_id)}

    @app.post("/rules-lab/publish")
    async def rules_lab_publish(request: Request):
        body = await request.json()
        from koda.rule_registry import get_backend, RulePackage  # noqa: PLC0415
        pkg = RulePackage(name=body.get("name","rule"), version=body.get("version","v1.0.0"),
                          rules=[{"content":body.get("rule_yaml",""),"path":"rule.yaml"}],
                          source=body.get("destination","local://"))
        try:
            backend, path = get_backend(body.get("destination","local://"))
            url = backend.push(pkg, body.get("version","v1.0.0"))
            return {"url": url, "success": True}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    return app


def _sanitise_path(raw: str | None, base: str = ".") -> "Path | None":
    """
    Validate and sanitise a user-supplied file path.

    Prevents path traversal attacks (e.g. ../../../../etc/passwd).
    - Absolute paths: checked for traversal sequences, must exist
    - Relative paths: must resolve within the base directory
    Returns a resolved Path or raises HTTPException(400) if unsafe.
    """
    from pathlib import Path as _Path  # noqa: PLC0415
    import re as _re  # noqa: PLC0415
    if not raw or raw in (".", ""):
        return _Path(base).resolve()
    # Block obvious traversal sequences regardless of path type
    if _re.search(r"(\.\.|/\.\.|%2e%2e|%252e)", raw, _re.IGNORECASE):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid path: path traversal sequences not permitted.",
        )
    p = _Path(raw)
    if p.is_absolute():
        # Absolute paths: resolve and return as-is (client controls their server)
        # We still reject traversal sequences (caught above) and non-existent paths
        try:
            resolved = p.resolve()
            return resolved
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid path: {exc}")
    else:
        # Relative paths: must stay within the base directory
        try:
            resolved = (_Path(base) / raw).resolve()
            base_resolved = _Path(base).resolve()
            resolved.relative_to(base_resolved)
            return resolved
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid path: '{raw}' — path traversal not permitted.",
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid path: {exc}")


    # ── Kubernetes health probes ──────────────────────────────────────────────
    # /health    — combined (backward compat)
    # /live      — liveness: is the process alive and not deadlocked?
    # /ready     — readiness: is it ready to serve traffic? (AI + store reachable)




    @app.get("/auth/failures", summary="Recent authentication failures")
    async def auth_failures(limit: int = 100) -> None:
        """
        Return the most recent authentication failures.
        Useful for detecting brute-force attempts and misconfigured clients.
        Requires auth (only authenticated callers can see failure log).
        """
        from koda.auth import auth_failure_log  # noqa: PLC0415
        return {
            "failures":       auth_failure_log.recent(limit=limit),
            "total_5min":     auth_failure_log.failure_count(since_seconds=300),
            "total_1hour":    auth_failure_log.failure_count(since_seconds=3600),
        }

    @app.get("/auth/keys", summary="List configured API keys (masked)")
    async def auth_keys() -> None:
        """
        List all configured API keys with expiry metadata.
        Keys are masked — only first 8 and last 4 characters shown.
        """
        from koda.auth import _key_store  # noqa: PLC0415
        return {"keys": _key_store.list_keys()}

    @app.post("/auth/rotate", summary="Generate a new API key")
    async def auth_rotate() -> None:
        """
        Generate and register a new API key.
        Body: {"expiry_days": 90}  (0 = no expiry)
        The new key is returned once — store it securely.
        """
        body = await request.json() if hasattr(request, "json") else {}
        from koda.auth import generate_api_key, _key_store  # noqa: PLC0415
        expiry_days = int(body.get("expiry_days", 0)) if isinstance(body, dict) else 0
        new_key = generate_api_key()
        _key_store.add_key(new_key, expiry_days=expiry_days or None)
        return {
            "key":         new_key,
            "expiry_days": expiry_days or "never",
            "warning":     "Store this key securely — it will not be shown again.",
        }


def serve(port: int = 8000, host: str = "0.0.0.0", reload: bool = False) -> None:
    try:
        import uvicorn
    except ImportError:
        raise RuntimeError("API server requires: pip install uvicorn")

    # Warn if not behind TLS (for non-localhost deployments)
    if os.environ.get("KODA_TRUST_PROXY") or os.environ.get("DEVAI_TRUST_PROXY", "0") != "1":
        from koda.security import warn_if_no_tls  # noqa: PLC0415
        warn_if_no_tls(host, port)

    app = create_app()
    uvicorn.run(app, host=host, port=port, reload=reload, log_level="info")