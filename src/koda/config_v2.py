"""
koda.config
─────────────────
Configuration loading with schema validation.
Invalid koda.toml gives a clear, actionable error message,
not a cryptic crash deep in BudgetGuard or RateLimiter.

Schema is defined as a typed dataclass — every field has a type,
valid values, and a default. Validation runs at load time.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ── Schema dataclasses ────────────────────────────────────────────────────────

@dataclass
class KodaConfig:
    backend:    str   = "anthropic"
    model:      str   = ""
    max_tokens: int   = 2048


@dataclass
class ReviewConfig:
    extensions:         list[str] = field(default_factory=lambda: [".py"])
    ignore_paths:       list[str] = field(default_factory=list)
    severity_threshold: str       = "suggestion"
    ignore_rules:       dict[str, str] = field(default_factory=dict)


@dataclass
class ModelsConfig:
    default:     str = ""
    review:      str = ""
    profile:     str = ""
    docgen:      str = ""
    path_rules:  list[dict] = field(default_factory=list)
    complexity:  dict = field(default_factory=dict)


@dataclass
class BudgetConfig:
    daily_usd:    float = 0.0
    weekly_usd:   float = 0.0
    per_run_usd:  float = 0.0
    warn_at_pct:  int   = 80
    track_actual: bool  = True


@dataclass
class CacheConfig:
    enabled:   bool  = True
    dir:       str   = ".koda_cache"
    ttl_hours: int   = 24


@dataclass
class SLAConfig:
    critical_hours:  int  = 24
    warning_hours:   int  = 168
    suggestion_days: int  = 30
    alert_on_breach: bool = True


@dataclass
class DashboardConfig:
    output:    str  = "koda_report.html"
    auto_open: bool = False


@dataclass
class ProfileConfig:
    top_n: int = 15


@dataclass
class QueriesConfig:
    slow_threshold_ms: float = 100.0


@dataclass
class SeverityMapConfig:
    mappings: dict[str, str] = field(default_factory=dict)


@dataclass
class Config:
    koda:        KodaConfig      = field(default_factory=KodaConfig)
    review:       ReviewConfig    = field(default_factory=ReviewConfig)
    models:       ModelsConfig    = field(default_factory=ModelsConfig)
    budget:       BudgetConfig    = field(default_factory=BudgetConfig)
    cache:        CacheConfig     = field(default_factory=CacheConfig)
    sla:          SLAConfig       = field(default_factory=SLAConfig)
    dashboard:    DashboardConfig = field(default_factory=DashboardConfig)
    profile:      ProfileConfig   = field(default_factory=ProfileConfig)
    queries:      QueriesConfig   = field(default_factory=QueriesConfig)
    severity_map: SeverityMapConfig = field(default_factory=SeverityMapConfig)
    aliases:      dict[str, str]  = field(default_factory=dict)
    rules_static: list[dict]      = field(default_factory=list)
    rules_ai:     list[dict]      = field(default_factory=list)
    rules_disabled: list[str]     = field(default_factory=list)

    # ── Convenience accessors (env-var aware) ─────────────────────────────────

    @property
    def backend(self) -> str:
        return os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND") or self.koda.backend or "anthropic"

    @property
    def model(self) -> str:
        return os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL") or self.koda.model or ""

    @property
    def max_tokens(self) -> int:
        return self.koda.max_tokens

    @property
    def review_extensions(self) -> list[str]:
        return self.review.extensions

    @property
    def review_ignore_paths(self) -> list[str]:
        return self.review.ignore_paths

    @property
    def severity_threshold(self) -> str:
        return self.review.severity_threshold

    @property
    def ignore_rules(self) -> dict[str, str]:
        return self.review.ignore_rules

    @property
    def profile_top_n(self) -> int:
        return self.profile.top_n

    @property
    def slow_threshold_ms(self) -> float:
        return self.queries.slow_threshold_ms

    @property
    def cache_enabled(self) -> bool:
        return self.cache.enabled

    @property
    def cache_dir(self) -> str:
        return self.cache.dir

    @property
    def cache_ttl_hours(self) -> int:
        return self.cache.ttl_hours

    # ── Generic get (backward compat with old config.get()) ───────────────────

    def get(self, *keys: str, default: Any = None) -> Any:
        """
        Backward-compatible dict-style access.
        config.get("budget", "daily_usd", default=0)
        """
        section_map = {
            "koda":    self.koda,
            "review":   self.review,
            "models":   self.models,
            "budget":   self.budget,
            "cache":    self.cache,
            "sla":      self.sla,
            "dashboard":self.dashboard,
            "profile":  self.profile,
            "queries":  self.queries,
            "aliases":  self.aliases,
        }
        if not keys:
            return default
        section = section_map.get(keys[0])
        if section is None:
            return default
        if len(keys) == 1:
            return section
        if hasattr(section, keys[1]):
            return getattr(section, keys[1])
        if isinstance(section, dict):
            return section.get(keys[1], default)
        return default


# ── Validation ────────────────────────────────────────────────────────────────

class ConfigError(ValueError):
    """Raised when koda.toml has an invalid value."""
    pass


VALID_BACKENDS   = {"anthropic", "claude", "openai", "chatgpt", "ollama", "local", "harness"}
VALID_SEVERITIES = {"critical", "warning", "suggestion"}
VALID_RULE_TYPES = {"max_function_lines", "max_file_lines", "forbidden_import",
                    "regex", "max_complexity"}


def _validate(config: Config) -> list[str]:
    """Run all validation checks. Returns list of error messages."""
    errors: list[str] = []

    # Backend
    b = config.koda.backend.lower()
    if b and b not in VALID_BACKENDS:
        errors.append(
            f"[koda] backend = {config.koda.backend!r} is not valid. "
            f"Valid options: {', '.join(sorted(VALID_BACKENDS))}"
        )

    # Max tokens
    if config.koda.max_tokens < 100 or config.koda.max_tokens > 100000:
        errors.append(
            f"[koda] max_tokens = {config.koda.max_tokens} is out of range. "
            f"Must be between 100 and 100000."
        )

    # Severity threshold
    if config.review.severity_threshold not in VALID_SEVERITIES:
        errors.append(
            f"[review] severity_threshold = {config.review.severity_threshold!r} is not valid. "
            f"Must be one of: {', '.join(VALID_SEVERITIES)}"
        )

    # Extensions must start with '.'
    for ext in config.review.extensions:
        if ext and not ext.startswith("."):
            errors.append(
                f"[review] extensions: {ext!r} should start with '.', e.g. '.py'"
            )

    # Budget must be non-negative numbers
    for field_name, value in [
        ("daily_usd",   config.budget.daily_usd),
        ("weekly_usd",  config.budget.weekly_usd),
        ("per_run_usd", config.budget.per_run_usd),
    ]:
        if value < 0:
            errors.append(f"[budget] {field_name} = {value} cannot be negative.")

    # warn_at_pct must be 0-100
    if not 0 <= config.budget.warn_at_pct <= 100:
        errors.append(
            f"[budget] warn_at_pct = {config.budget.warn_at_pct} must be between 0 and 100."
        )

    # Cache TTL
    if config.cache.ttl_hours < 1:
        errors.append(f"[cache] ttl_hours = {config.cache.ttl_hours} must be at least 1.")

    # SLA hours
    if config.sla.critical_hours < 1:
        errors.append(f"[sla] critical_hours must be at least 1.")

    # Static rules
    for i, rule in enumerate(config.rules_static):
        if "type" in rule and rule["type"] not in VALID_RULE_TYPES:
            errors.append(
                f"[[rules.static]][{i}] type = {rule['type']!r} is not valid. "
                f"Valid: {', '.join(sorted(VALID_RULE_TYPES))}"
            )
        if "severity" in rule and rule["severity"] not in VALID_SEVERITIES:
            errors.append(
                f"[[rules.static]][{i}] severity = {rule['severity']!r} is not valid. "
                f"Must be: {', '.join(VALID_SEVERITIES)}"
            )

    # Severity map
    for title, sev in config.severity_map.mappings.items():
        if sev not in VALID_SEVERITIES:
            errors.append(
                f"[severity_map] {title!r} = {sev!r} is not valid. "
                f"Must be: {', '.join(VALID_SEVERITIES)}"
            )

    return errors


# ── Loader ────────────────────────────────────────────────────────────────────

def _parse_raw(raw: dict) -> Config:
    """Convert raw TOML dict into a validated Config."""
    d     = raw.get("koda", {})
    rev   = raw.get("review", {})
    mod   = raw.get("models", {})
    bud   = raw.get("budget", {})
    cac   = raw.get("cache", {})
    sla_  = raw.get("sla", {})
    dash  = raw.get("dashboard", {})
    prof  = raw.get("profile", {})
    qry   = raw.get("queries", {})
    sev_m = raw.get("severity_map", {})
    rules = raw.get("rules", {})

    def _float(v: Any, default: float) -> float:
        try:
            return float(v)
        except (TypeError, ValueError):
            return default

    def _int(v: Any, default: int) -> int:
        try:
            return int(v)
        except (TypeError, ValueError):
            return default

    def _bool(v: Any, default: bool) -> bool:
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.lower() in ("true", "1", "yes")
        return default

    return Config(
        koda=KodaConfig(
            backend=str(d.get("backend", "anthropic")),
            model=str(d.get("model", "")),
            max_tokens=_int(d.get("max_tokens"), 2048),
        ),
        review=ReviewConfig(
            extensions=list(rev.get("extensions", [".py"])),
            ignore_paths=list(rev.get("ignore_paths", [])),
            severity_threshold=str(rev.get("severity_threshold", "suggestion")),
            ignore_rules=dict(rev.get("ignore_rules", {})),
        ),
        models=ModelsConfig(
            default=str(mod.get("default", "")),
            review=str(mod.get("review", "")),
            profile=str(mod.get("profile", "")),
            docgen=str(mod.get("docgen", "")),
            path_rules=list(mod.get("path_rules", [])),
            complexity=dict(mod.get("complexity", {})),
        ),
        budget=BudgetConfig(
            daily_usd=_float(bud.get("daily_usd"), 0.0),
            weekly_usd=_float(bud.get("weekly_usd"), 0.0),
            per_run_usd=_float(bud.get("per_run_usd"), 0.0),
            warn_at_pct=_int(bud.get("warn_at_pct"), 80),
            track_actual=_bool(bud.get("track_actual"), True),
        ),
        cache=CacheConfig(
            enabled=_bool(cac.get("enabled"), True),
            dir=str(cac.get("dir", ".koda_cache")),
            ttl_hours=_int(cac.get("ttl_hours"), 24),
        ),
        sla=SLAConfig(
            critical_hours=_int(sla_.get("critical_hours"), 24),
            warning_hours=_int(sla_.get("warning_hours"), 168),
            suggestion_days=_int(sla_.get("suggestion_days"), 30),
            alert_on_breach=_bool(sla_.get("alert_on_breach"), True),
        ),
        dashboard=DashboardConfig(
            output=str(dash.get("output", "koda_report.html")),
            auto_open=_bool(dash.get("auto_open"), False),
        ),
        profile=ProfileConfig(top_n=_int(prof.get("top_n"), 15)),
        queries=QueriesConfig(slow_threshold_ms=_float(qry.get("slow_threshold_ms"), 100.0)),
        severity_map=SeverityMapConfig(mappings=dict(sev_m)),
        aliases=dict(raw.get("aliases", {})),
        rules_static=list(rules.get("static", [])),
        rules_ai=list(rules.get("ai", [])),
        rules_disabled=list(rules.get("disabled", [])),
    )


def load(path: Path | None = None, validate: bool = True) -> Config:
    """
    Load koda.toml, validate schema, return Config.
    Raises ConfigError with a clear message on validation failure.
    """
    raw: dict = {}

    config_path = path or _find_config()
    if config_path and config_path.exists():
        try:
            import tomllib  # type: ignore[import]
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore[import,no-redef]
            except ImportError:
                tomllib = None

        if tomllib is not None:
            with open(config_path, "rb") as f:
                raw = tomllib.load(f)

    config = _parse_raw(raw)

    if validate:
        errors = _validate(config)
        if errors:
            msg = "koda.toml has validation errors:\n" + "\n".join(f"  • {e}" for e in errors)
            raise ConfigError(msg)

    return config


def _find_config() -> Path | None:
    current = Path.cwd().resolve()
    for parent in [current, *current.parents]:
        c = parent / "koda.toml"
        if c.exists():
            return c
    return None


# ── Module-level singleton ────────────────────────────────────────────────────

_config: Config | None = None


def get() -> Config:
    global _config
    if _config is None:
        _config = load()
    return _config


def reset() -> None:
    global _config
    _config = None