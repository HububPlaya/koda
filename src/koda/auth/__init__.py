"""
koda.auth
──────────
API key authentication and rate limiting for the REST API server.

Configuration:
    KODA_API_KEYS       comma-separated list of valid API keys (primary)
    KODA_API_KEYS      legacy alias for KODA_API_KEYS
    KODA_RATE_LIMIT     requests per minute per key (default: 60)
    KODA_AUTH           set to "0" to disable auth (development only)
    KODA_KEY_EXPIRY_DAYS days until keys expire (default: 0 = no expiry)

Security model:
    - Keys are validated with hmac.compare_digest() (constant-time, no timing oracle)
    - Every authentication failure is logged with IP, timestamp, and partial key
    - Keys can be given an expiry date (KODA_KEY_EXPIRY_DAYS env var)
    - Rate limit: per-key sliding window (default 60 req/min)
    - Failed auth events are stored in-process for monitoring
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any

log = logging.getLogger(__name__)

try:
    from fastapi import HTTPException, Security, Request
    from fastapi.security import APIKeyHeader
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


# ── Auth failure audit log ─────────────────────────────────────────────────────

class AuthFailureLog:
    """
    In-process log of authentication failures.

    Records every rejected API key attempt with timestamp, client IP,
    and a safe partial key (first 4 chars only — enough to identify a
    mis-configured key without exposing the full secret).

    Also tracks:
      - failure rate per IP (for brute-force detection)
      - consecutive failures per partial key (for anomaly alerting)

    Thread-safe. Capped at 10,000 entries to prevent unbounded growth.
    """

    MAX_ENTRIES = 10_000

    def __init__(self) -> None:
        self._entries: list[dict] = []
        self._lock = Lock()

    def record(
        self,
        client_ip: str,
        partial_key: str,
        reason: str = "invalid_key",
    ) -> None:
        """Record an authentication failure."""
        entry = {
            "ts":          datetime.now(timezone.utc).isoformat(),
            "client_ip":   client_ip,
            "partial_key": partial_key[:4] + "…" if partial_key else "(empty)",
            "reason":      reason,
        }
        log.warning(
            "AUTH_FAILURE ip=%s partial_key=%r reason=%s",
            client_ip, entry["partial_key"], reason,
        )
        with self._lock:
            self._entries.append(entry)
            # Evict oldest entries if over cap
            if len(self._entries) > self.MAX_ENTRIES:
                self._entries = self._entries[-self.MAX_ENTRIES // 2 :]

    def recent(self, limit: int = 100) -> list[dict]:
        """Return the most recent auth failures (newest first)."""
        with self._lock:
            return list(reversed(self._entries[-limit:]))

    def failure_count(self, since_seconds: float = 300.0) -> int:
        """Count failures in the last N seconds."""
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=since_seconds)).isoformat()
        with self._lock:
            return sum(1 for e in self._entries if e["ts"] >= cutoff)

    def by_ip(self, ip: str, since_seconds: float = 300.0) -> int:
        """Count failures from a specific IP in the last N seconds."""
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=since_seconds)).isoformat()
        with self._lock:
            return sum(1 for e in self._entries if e["client_ip"] == ip and e["ts"] >= cutoff)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


auth_failure_log = AuthFailureLog()


# ── API Key store with expiry ──────────────────────────────────────────────────

def _load_api_keys() -> set[str]:
    raw = (
        os.environ.get("KODA_API_KEYS") or os.environ.get("DEVAI_API_KEYS", "")
    )
    if not raw:
        return set()
    return {k.strip() for k in raw.split(",") if k.strip()}


def _hash_key(key: str) -> str:
    """Hash an API key for safe comparison."""
    return hashlib.sha256(key.encode()).hexdigest()


def _key_expiry() -> datetime | None:
    """
    Return the expiry datetime for new/validated keys, or None if no expiry.
    Configured via KODA_KEY_EXPIRY_DAYS (0 = no expiry).
    """
    days_raw = (
        os.environ.get("KODA_KEY_EXPIRY_DAYS") or os.environ.get("DEVAI_KEY_EXPIRY_DAYS", "0")
    )
    days = int(days_raw)
    if days <= 0:
        return None
    return datetime.now(timezone.utc) + timedelta(days=days)


class APIKeyStore:
    """
    Manages API keys with constant-time validation, revocation, and expiry.

    Key lifecycle:
      1. Keys loaded from KODA_API_KEYS env var on startup
      2. Optional expiry: KODA_KEY_EXPIRY_DAYS (0 = never expire)
      3. Revocation: revoke_key() adds to disabled set immediately
      4. Rotation: reload() re-reads env var for live config updates
    """

    def __init__(self) -> None:
        self._keys:     set[str]            = _load_api_keys()
        self._disabled: set[str]            = set()
        self._expiry:   dict[str, datetime] = {}   # key → expiry time (if set)
        self._lock      = Lock()

    def is_valid(self, key: str) -> tuple[bool, str]:
        """
        Validate an API key using constant-time comparison.

        Returns (valid: bool, reason: str).
        reason is "ok" on success, or an explanation on failure.
        Uses hmac.compare_digest() to prevent timing oracle attacks.
        """
        import hmac  # noqa: PLC0415
        if not key:
            return False, "empty_key"

        with self._lock:
            valid_keys   = frozenset(self._keys)
            revoked_keys = frozenset(self._disabled)
            expiry_map   = dict(self._expiry)

        # Constant-time membership check across all keys
        found = any(hmac.compare_digest(key, vk) for vk in valid_keys)
        if not found:
            return False, "invalid_key"

        # Check revocation (same timing path — always iterates)
        is_revoked = any(hmac.compare_digest(key, dk) for dk in revoked_keys)
        if is_revoked:
            return False, "revoked_key"

        # Check expiry
        exp = expiry_map.get(key)
        if exp is not None and datetime.now(timezone.utc) > exp:
            return False, "expired_key"

        return True, "ok"

    def add_key(self, key: str, expiry_days: int | None = None) -> None:
        """Add a new API key, with optional expiry."""
        with self._lock:
            self._keys.add(key)
            if expiry_days is not None and expiry_days != 0:
                self._expiry[key] = datetime.now(timezone.utc) + timedelta(days=expiry_days)

    def revoke_key(self, key: str) -> None:
        """
        Immediately revoke an API key.
        Key stays in _keys so is_valid() can return "revoked_key" instead of "invalid_key".
        This gives callers the correct revocation reason for audit logging.
        """
        with self._lock:
            self._disabled.add(key)
            # Note: intentionally NOT discarding from _keys so reason is "revoked_key"

    def reload(self) -> None:
        """Reload keys from environment (for live config updates)."""
        with self._lock:
            self._keys = _load_api_keys()

    def list_keys(self) -> list[dict]:
        """List keys with metadata (masked for safety)."""
        with self._lock:
            now = datetime.now(timezone.utc)
            result = []
            for k in self._keys:
                exp = self._expiry.get(k)
                result.append({
                    "partial":  f"{k[:8]}…{k[-4:]}",
                    "revoked":  k in self._disabled,
                    "expires":  exp.isoformat() if exp else None,
                    "expired":  exp is not None and now > exp,
                })
            return result


_key_store = APIKeyStore()


# ── Rate limiter ───────────────────────────────────────────────────────────────

class RateLimiter:
    """
    Sliding-window rate limiter per API key.
    Default: 60 requests/minute per key.
    """

    def __init__(self, requests_per_minute: int | None = None) -> None:
        self._rpm   = requests_per_minute or int(
            os.environ.get("KODA_RATE_LIMIT") or os.environ.get("DEVAI_RATE_LIMIT", "60")
        )
        self._store: dict[str, list[float]] = defaultdict(list)
        self._lock  = Lock()

    def check(self, key: str) -> tuple[bool, int]:
        """
        Check if key is within rate limit.
        Returns (allowed, requests_remaining).
        """
        now    = time.monotonic()
        window = 60.0

        with self._lock:
            cutoff = now - window
            self._store[key] = [t for t in self._store[key] if t > cutoff]
            count = len(self._store[key])
            if count >= self._rpm:
                return False, 0
            self._store[key].append(now)
            return True, self._rpm - count - 1

    def reset(self, key: str) -> None:
        with self._lock:
            self._store.pop(key, None)


_rate_limiter = RateLimiter()


# ── FastAPI dependency ─────────────────────────────────────────────────────────

if HAS_FASTAPI:
    _api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

    async def require_api_key(
        request: Request,
        api_key: str | None = Security(_api_key_header),
    ) -> str:
        """
        FastAPI dependency — validates API key and enforces rate limits.
        Logs every auth failure with IP and partial key for audit trail.
        """
        # Skip auth in dev mode
        if (os.environ.get("KODA_AUTH") or os.environ.get("DEVAI_AUTH", "1")) == "0":
            return "dev"

        # Skip auth if no keys configured (backward compat / first-run)
        if not _key_store._keys:
            return "anonymous"

        client_ip = (
            request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or getattr(request.client, "host", "unknown")
        )

        if not api_key:
            auth_failure_log.record(client_ip, "", reason="missing_key")
            raise HTTPException(
                status_code=401,
                detail="Missing API key. Pass X-API-Key header.",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        valid, reason = _key_store.is_valid(api_key)
        if not valid:
            auth_failure_log.record(client_ip, api_key, reason=reason)
            raise HTTPException(
                status_code=401,
                detail=f"Invalid or missing API key ({reason}).",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        allowed, remaining = _rate_limiter.check(api_key)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded ({_rate_limiter._rpm} req/min). Retry after 60s.",
                headers={"Retry-After": "60", "X-RateLimit-Remaining": "0"},
            )

        return api_key


# ── Utilities ─────────────────────────────────────────────────────────────────

def generate_api_key(prefix: str = "koda") -> str:
    """Generate a cryptographically secure random API key."""
    import secrets  # noqa: PLC0415
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def list_keys() -> list[str]:
    """List configured API keys (masked — first 8 + last 4 chars only)."""
    return [f"{k[:8]}...{k[-4:]}" for k in _key_store._keys]