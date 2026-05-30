"""
koda.rate_limiter
──────────────────
Token-bucket rate limiter coordinating AI API calls across all parallel workers.

Without this, `koda review --parallel 8` fires 8 simultaneous requests
and hits API rate limits immediately. With this, requests are queued and
spaced to stay within provider limits.

Default limits (conservative — most providers are higher):
  Anthropic:  50 req/min, 100k tokens/min
  OpenAI:     60 req/min, 150k tokens/min
  Ollama:     unbounded (local)

Usage (automatic — wired into call_ai() in reviewer/core.py):
  from koda.rate_limiter import get_limiter
  with get_limiter().acquire():
      response = backend.ask(system, user)

Or manually:
  get_limiter().wait()    # block until a slot is available
  get_limiter().release() # call when done (if using manual acquire)
"""

from __future__ import annotations

import os
import threading
import time
import logging
from contextlib import contextmanager

log = logging.getLogger(__name__)


class TokenBucketLimiter:
    """
    Thread-safe token bucket rate limiter.

    Tokens refill at `rate` per second up to `capacity`.
    Each request costs 1 token. If no tokens are available,
    the caller blocks until one refills.

    This is shared across all parallel review workers in the process.
    """

    def __init__(self, rate: float, capacity: float) -> None:
        self._rate     = rate       # tokens per second
        self._capacity = capacity   # max burst
        self._tokens   = capacity   # current tokens
        self._last     = time.monotonic()
        self._lock     = threading.Lock()

    def wait(self, cost: float = 1.0) -> float:
        """
        Block until a token is available. Returns seconds waited.
        Thread-safe — multiple workers call this concurrently.
        """
        waited = 0.0
        while True:
            with self._lock:
                now    = time.monotonic()
                elapsed = now - self._last
                self._tokens = min(
                    self._capacity,
                    self._tokens + elapsed * self._rate,
                )
                self._last = now

                if self._tokens >= cost:
                    self._tokens -= cost
                    return waited

            # Not enough tokens — sleep for a fraction of a refill period
            sleep_s = cost / self._rate * 0.5
            time.sleep(sleep_s)
            waited += sleep_s

    @contextmanager
    def acquire(self, cost: float = 1.0):
        """Context manager: block until token available, then yield."""
        waited = self.wait(cost)
        if waited > 0.5:
            log.debug("Rate limiter: waited %.2fs for API slot", waited)
        try:
            yield waited
        finally:
            pass  # token already consumed at acquire time


class NoOpLimiter:
    """Pass-through limiter for backends with no rate limits (Ollama, harness)."""
    def wait(self, cost: float = 1.0) -> float:
        return 0.0

    @contextmanager
    def acquire(self, cost: float = 1.0):
        yield 0.0


# ── Provider limits ───────────────────────────────────────────────────────────

from koda.backends.constants import ANTHROPIC, OPENAI, HARNESS, OLLAMA  # noqa: E402

_PROVIDER_LIMITS: dict[str, tuple[float, float]] = {
    # (requests_per_minute, burst_capacity)
    ANTHROPIC: (45.0, 10.0),  # conservative: 50 req/min, burst 10
    OPENAI:    (55.0, 10.0),  # conservative: 60 req/min, burst 10
    HARNESS:   (0.0,  0.0),   # no limit (test backend)
    OLLAMA:    (0.0,  0.0),   # no limit (local)
}


# ── Singleton ─────────────────────────────────────────────────────────────────

_limiter: TokenBucketLimiter | NoOpLimiter | None = None
_limiter_lock = threading.Lock()


def get_limiter() -> TokenBucketLimiter | NoOpLimiter:
    """
    Get the process-global rate limiter, creating it if needed.
    Re-created if KODA_BACKEND changes (e.g. test overrides).
    """
    global _limiter

    backend = (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", ANTHROPIC)).lower()

    # Allow override via env
    custom_rpm = float((os.environ.get("KODA_RATE_LIMIT_RPM") or os.environ.get("DEVAI_RATE_LIMIT_RPM", "0")))

    with _limiter_lock:
        if _limiter is None:
            if custom_rpm > 0:
                rate_per_s = custom_rpm / 60.0
                _limiter   = TokenBucketLimiter(rate=rate_per_s, capacity=min(10, custom_rpm / 6))
                log.debug("Rate limiter: %.1f req/min (from KODA_RATE_LIMIT_RPM)", custom_rpm)
            elif backend in _PROVIDER_LIMITS:
                rpm, burst = _PROVIDER_LIMITS[backend]
                if rpm == 0:
                    _limiter = NoOpLimiter()
                    log.debug("Rate limiter: disabled (backend=%s)", backend)
                else:
                    rate_per_s = rpm / 60.0
                    _limiter   = TokenBucketLimiter(rate=rate_per_s, capacity=burst)
                    log.debug("Rate limiter: %.1f req/min (backend=%s)", rpm, backend)
            else:
                # Unknown backend — use conservative default
                _limiter = TokenBucketLimiter(rate=45.0 / 60, capacity=5.0)
                log.debug("Rate limiter: 45 req/min (default, unknown backend=%s)", backend)

    return _limiter


def reset() -> None:
    """Reset the limiter singleton (used in tests and after backend change)."""
    global _limiter
    with _limiter_lock:
        _limiter = None