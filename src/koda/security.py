"""
koda.security
──────────────
Security utilities used across koda:
- Cache file schema validation (prevents cache poisoning)
- TLS startup check (warns when API not behind TLS)
- API key scrubbing from exception messages (prevents Sentry leaks)
- Webhook secret rotation support
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel

log = logging.getLogger(__name__)

# ── Cache poisoning prevention ────────────────────────────────────────────────

_FINDING_REQUIRED_FIELDS = {"severity", "title", "detail"}
_VALID_SEVERITIES         = {"critical", "warning", "suggestion"}

_SUSPICIOUS_PATTERNS = [
    re.compile(r"(?i)ignore.{0,30}previous"),
    re.compile(r"(?i)system\s*:"),
    re.compile(r"(?i)you\s+are\s+now"),
]


def validate_cached_findings(data: Any) -> bool:
    """
    Validate cached findings before trusting them.
    Returns False if data looks malformed or poisoned.
    Prevents cache poisoning attacks.
    """
    if not isinstance(data, list):
        log.warning("Cache: expected list, got %s — rejecting", type(data).__name__)
        return False

    for i, item in enumerate(data):
        if not isinstance(item, dict):
            log.warning("Cache: item %d is not a dict — rejecting", i)
            return False

        # Must have required fields
        if not _FINDING_REQUIRED_FIELDS.issubset(item.keys()):
            missing = _FINDING_REQUIRED_FIELDS - item.keys()
            log.warning("Cache: item %d missing fields %s — rejecting", i, missing)
            return False

        # Severity must be valid
        sev = item.get("severity", "")
        if sev not in _VALID_SEVERITIES:
            log.warning("Cache: item %d has invalid severity %r — rejecting", i, sev)
            return False

        # Check for injection attempts in cached content
        title  = str(item.get("title", ""))
        detail = str(item.get("detail", ""))
        for content in (title, detail):
            for pattern in _SUSPICIOUS_PATTERNS:
                if pattern.search(content):
                    log.warning("Cache: suspicious content detected — rejecting cache")
                    return False

    return True


# ── API key scrubbing for Sentry ──────────────────────────────────────────────

_KEY_PATTERNS = [
    re.compile(r"(sk-ant-[A-Za-z0-9\-]{20,})", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9]{20,})", re.IGNORECASE),
    re.compile(r"(AKIA[0-9A-Z]{16})", re.IGNORECASE),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})", re.IGNORECASE),
    re.compile(r"(xox[baprs]-[A-Za-z0-9\-]{10,})", re.IGNORECASE),
    re.compile(r"(AIza[A-Za-z0-9\-_]{35})", re.IGNORECASE),
    re.compile(r"Bearer\s+([A-Za-z0-9\-_\.]{20,})", re.IGNORECASE),
]


def scrub_secrets(text: str) -> str:
    """
    Replace API keys and tokens in text with redacted placeholders.
    Used before sending exception messages to Sentry.
    """
    for pattern in _KEY_PATTERNS:
        text = pattern.sub(lambda m: m.group(0)[:6] + "***REDACTED***", text)
    return text


def scrub_exception(exc: Exception) -> Exception:
    """Scrub secrets from exception message before sending to Sentry."""
    try:
        original_msg = str(exc)
        scrubbed_msg = scrub_secrets(original_msg)
        if scrubbed_msg != original_msg:
            # Wrap in a new exception with scrubbed message
            return type(exc)(scrubbed_msg)
    except Exception as exc:
        log.debug("Suppressed at security.py:108: %s", exc)
    return exc


def capture_exception_scrubbed(exc: Exception, context: dict | None = None) -> None:
    """Capture exception in Sentry with API keys scrubbed."""
    try:
        import sentry_sdk  # type: ignore[import]
        clean_exc = scrub_exception(exc)
        with sentry_sdk.push_scope() as scope:
            if context:
                # Scrub context values too
                for k, v in context.items():
                    scope.set_extra(k, scrub_secrets(str(v)))
            sentry_sdk.capture_exception(clean_exc)
    except Exception as exc:
        log.debug("Suppressed at security.py:124: %s", exc)


# ── TLS startup warning ───────────────────────────────────────────────────────

def warn_if_no_tls(host: str, port: int) -> None:
    """
    Print a startup warning when the API server is not behind TLS.
    The koda API server does NOT handle TLS itself — it must be deployed
    behind a TLS-terminating reverse proxy (nginx, Caddy, Cloudflare, etc.)
    for any non-localhost deployment.
    """
    if host in ("127.0.0.1", "localhost", "::1"):
        return   # Localhost is fine without TLS

    # Non-localhost: warn
    Console().print(Panel(
        f"[bold yellow]⚠ TLS WARNING[/bold yellow]\n\n"
        f"The koda API server is listening on [bold]{host}:{port}[/bold] without TLS.\n"
        f"API keys and findings will be transmitted in plaintext.\n\n"
        f"[bold]Deploy behind a TLS-terminating proxy:[/bold]\n"
        f"  • nginx:      proxy_pass http://localhost:{port}\n"
        f"  • Caddy:      reverse_proxy localhost:{port}\n"
        f"  • Cloudflare: tunnel to localhost:{port}\n\n"
        f"Set [bold]KODA_TRUST_PROXY=1[/bold] to suppress this warning.",
        border_style="yellow",
    ))


# ── Webhook secret rotation ───────────────────────────────────────────────────

def verify_webhook_signature(
    payload: bytes,
    signature: str,
    secret: str | None = None,
    legacy_secret: str | None = None,
) -> bool:
    """
    Verify webhook HMAC-SHA256 signature with rotation support.

    Checks against both current secret (KODA_WEBHOOK_SECRET) and
    legacy secret (KODA_WEBHOOK_SECRET_V1) to allow zero-downtime rotation.

    Rotation procedure:
    1. Set KODA_WEBHOOK_SECRET_V1 = old_secret
    2. Set KODA_WEBHOOK_SECRET    = new_secret
    3. Rotate webhook receivers to new_secret
    4. Remove KODA_WEBHOOK_SECRET_V1
    """
    if not signature:
        return False

    active_secret = secret or os.environ.get("KODA_WEBHOOK_SECRET") or os.environ.get("DEVAI_WEBHOOK_SECRET", "")
    legacy        = legacy_secret or os.environ.get("KODA_WEBHOOK_SECRET_V1") or os.environ.get("DEVAI_WEBHOOK_SECRET_V1", "")

    def _check(s: str) -> bool:
        if not s:
            return False
        expected = "sha256=" + hmac.new(s.encode(), payload, hashlib.sha256).hexdigest()
        try:
            return hmac.compare_digest(expected.encode(), signature.encode())
        except Exception:
            return False

    return _check(active_secret) or _check(legacy)


# ── `__version__` ─────────────────────────────────────────────────────────────
# This is imported by koda/__init__.py
VERSION = "0.1.0"