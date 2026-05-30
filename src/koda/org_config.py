"""
koda.org_config
───────────────
Organization-level configuration management.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.org_config
────────────────
Org-level configuration inheritance.
Like .editorconfig — configs cascade from parent directories.

Resolution order (later overrides earlier):
    /etc/koda/koda.toml          (system-wide, set by IT)
    ~/.config/koda/koda.toml     (user-level default)
    ~/projects/koda.toml          (org/team level)
    ~/projects/myrepo/koda.toml   (project level — current behavior)

Each level only needs to specify what it overrides.
Unspecified keys fall through to the parent level.

Example org-level config at ~/projects/koda.toml:
    # All repos in this org use Anthropic with a shared budget cap
    [koda]
    backend = "anthropic"

    [budget]
    daily_usd   = 20.00
    weekly_usd  = 80.00

    # Shared ignore rules for all repos
    [review.ignore_rules]
    "Missing type annotation" = "Team uses runtime type checking"

    # All repos use the security-focused model for auth/ paths
    [[models.path_rules]]
    pattern = "**/auth/**"
    model   = "claude-opus-4-6"
    reason  = "Security-critical — org policy"
"""


from pathlib import Path
from typing import Any


def _find_config_chain(start: Path | None = None) -> list[Path]:
    """
    Return all koda.toml files from system → user → org → project.
    Ordered from most general to most specific (project overrides org).
    """
    chain: list[Path] = []

    # System-wide
    system = Path("/etc/koda/koda.toml")
    if system.exists():
        chain.append(system)

    # User-level
    user = Path.home() / ".config" / "koda" / "koda.toml"
    if user.exists():
        chain.append(user)

    # Walk from start up to home, collecting all koda.toml files
    current = (start or Path.cwd()).resolve()
    home    = Path.home().resolve()
    parents = []

    for parent in [current, *current.parents]:
        candidate = parent / "koda.toml"
        if candidate.exists():
            parents.append(candidate)
        if parent == home:
            break

    # parents is [project, org, ...home] — we want [home, org, project]
    chain.extend(reversed(parents))

    # Deduplicate while preserving order
    seen: set[Path] = set()
    return [p for p in chain if not (p in seen or seen.add(p))]  # type: ignore[func-returns-value]


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override into base. Override wins on conflicts."""
    result = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        elif isinstance(v, list) and isinstance(result.get(k), list):
            # Lists are replaced, not merged (override wins)
            result[k] = v
        else:
            result[k] = v
    return result


def load_merged_config(start: Path | None = None) -> dict[str, Any]:
    """
    Load and merge all koda.toml files in the inheritance chain.
    Returns a merged raw dict that can be passed to config._parse_raw().
    """
    try:
        import tomllib  # type: ignore[import]
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore[import,no-redef]
        except ImportError:
            return {}

    chain  = _find_config_chain(start)
    merged: dict[str, Any] = {}

    for config_path in chain:
        try:
            with open(config_path, "rb") as f:
                layer = tomllib.load(f)
            merged = _deep_merge(merged, layer)
        except Exception as exc:
            log.debug("Could not load %s: %s", config_path, exc)

    return merged


def describe_chain(start: Path | None = None) -> list[str]:
    """Return the config inheritance chain as a list of paths (for --debug)."""
    return [str(p) for p in _find_config_chain(start)]