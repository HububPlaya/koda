"""
koda.config — Configuration loading with schema validation.
Delegates to config_v2 for validated loading.
Use: from koda import config as cfg; cfg.get()
"""
from __future__ import annotations

import logging
log = logging.getLogger(__name__)
import os
from pathlib import Path
from typing import Any

# Try validated loader first
try:
    from koda.config_v2 import (  # noqa: F401
        load as _load_v2, Config, ConfigError, reset as _reset_v2,
        get as _get_v2,
    )
    _USE_V2 = True
except ImportError:
    _USE_V2 = False

_config: Any = None


def get() -> Any:
    """Get current config. Loads and validates on first call."""
    global _config
    if _config is None:
        _config = load()
    return _config


def load(path: Path | None = None, validate: bool = True) -> Any:
    """Load koda.toml with schema validation."""
    global _config
    if _USE_V2:
        _config = _load_v2(path=path, validate=validate)
        return _config
    # Fallback: bare minimum for environments without config_v2
    _config = _BareConfig(path)
    return _config


def reset() -> None:
    """Reset the config singleton."""
    global _config
    _config = None
    if _USE_V2:
        try:
            _reset_v2()
        except Exception as exc:
            log.debug("Suppressed at __init__.py:52: %s", exc)


# ── Minimal fallback config (used only if config_v2 unavailable) ─────────────

class _BareConfig:
    """Minimal config used when config_v2 is unavailable."""
    def __init__(self, path: Path | None = None) -> None:
        raw: dict = {}
        cfg_path = path or _find_toml()
        if cfg_path and cfg_path.exists():
            try:
                import tomllib  # type: ignore
            except ImportError:
                try:
                    import tomli as tomllib  # type: ignore[no-redef]
                except ImportError:
                    tomllib = None
            if tomllib:
                with open(cfg_path, "rb") as f:
                    raw = tomllib.load(f)
        self._data = raw
        d   = raw.get("koda",  {})
        rev = raw.get("review", {})
        bud = raw.get("budget", {})
        cac = raw.get("cache",  {})

        self.backend             = (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND")) or d.get("backend", "anthropic")
        self.model               = (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL"))   or d.get("model", "")
        self.max_tokens          = int(d.get("max_tokens", 2048))
        self.review_extensions   = list(rev.get("extensions", [".py"]))
        self.review_ignore_paths = list(rev.get("ignore_paths", []))
        self.severity_threshold  = str(rev.get("severity_threshold", "suggestion"))
        self.ignore_rules        = dict(rev.get("ignore_rules", {}))
        self.cache_dir           = str(cac.get("dir", ".koda_cache"))
        self.cache_ttl_hours     = int(cac.get("ttl_hours", 24))
        self.cache_enabled       = bool(cac.get("enabled", True))
        self.profile_top_n       = 15
        self.slow_threshold_ms   = 100.0

        class _Bud:
            daily_usd   = float(bud.get("daily_usd",   0))
            weekly_usd  = float(bud.get("weekly_usd",  0))
            per_run_usd = float(bud.get("per_run_usd", 0))
        self.budget = _Bud()

    def get(self, *keys: str, default: Any = None) -> Any:
        result: Any = self._data
        for k in keys:
            if isinstance(result, dict):
                result = result.get(k, default)
            else:
                return default
        return result


def _find_toml() -> Path | None:
    for p in [Path.cwd(), *Path.cwd().parents]:
        c = p / "koda.toml"
        if c.exists():
            return c
    return None