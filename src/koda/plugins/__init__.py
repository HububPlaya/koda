"""
koda.plugins
─────────────
Lightweight plugin system. Third-party packages can register new koda
CLI commands without touching the koda source.

How to write a plugin
─────────────────────
1. Create a package, e.g. `koda-security`:

    # koda_security/plugin.py
    import click
    from koda.plugins import register

    @register("security")
    @click.argument("path")
    def security_scan(path):
        \"\"\"Run an AI-powered security scan.\"\"\"
        ...

2. Declare the entry point in your pyproject.toml:

    [project.entry-points."koda.plugins"]
    security = "koda_security.plugin"

3. After `pip install koda-security`, the command appears automatically:

    koda security ./src

Built-in plugins
────────────────
None — the core tools (review, profile, etc.) live in the main CLI.
This system is purely for third-party extension.
"""

from __future__ import annotations

import importlib
import importlib.metadata
from typing import Callable

import click

_registry: dict[str, click.BaseCommand] = {}


def register(name: str) -> Callable:
    """
    Decorator to register a Click command as a koda plugin.

        @register("mytool")
        @click.argument("path")
        def mytool(path):
            \"\"\"My tool description.\"\"\"
            ...
    """
    def decorator(fn: Callable) -> Callable:
        cmd = fn if isinstance(fn, click.BaseCommand) else click.command(name)(fn)
        _registry[name] = cmd
        return fn
    return decorator


SUPPORTED_PLUGIN_API = "1.0"


def _check_plugin_version(module: object, name: str) -> bool:
    """
    Check plugin declares a compatible API version.
    Plugins must set KODA_PLUGIN_API = "1.0" (or compatible).
    Returns True if compatible, False if incompatible or undeclared.
    """
    api_version = getattr(module, "KODA_PLUGIN_API", None)
    if api_version is None:
        click.echo(
            f"[koda] Warning: plugin '{name}' does not declare KODA_PLUGIN_API. "
            f"Add KODA_PLUGIN_API = '{SUPPORTED_PLUGIN_API}' to ensure compatibility.",
            err=True,
        )
        return True   # Allow undeclared (backward compat) with warning

    # Simple major version check
    try:
        plugin_major  = int(str(api_version).split(".")[0])
        current_major = int(SUPPORTED_PLUGIN_API.split(".")[0])
        if plugin_major != current_major:
            click.echo(
                f"[koda] Error: plugin '{name}' requires API {api_version} "
                f"but koda supports {SUPPORTED_PLUGIN_API}. "
                f"Update the plugin or pin your koda version.",
                err=True,
            )
            return False
    except (ValueError, IndexError):
        pass

    return True


def load_entry_points() -> None:
    """
    Discover and load all installed koda plugins via entry points.
    Checks plugin API version compatibility before loading.
    Called once at CLI startup.
    """
    try:
        eps = importlib.metadata.entry_points(group="koda.plugins")
    except Exception:
        return

    for ep in eps:
        try:
            module = ep.load()
            if not _check_plugin_version(module, ep.name):
                continue  # skip incompatible plugin
        except Exception as exc:
            click.echo(f"[koda] Warning: could not load plugin '{ep.name}': {exc}", err=True)


def get_commands() -> dict[str, click.BaseCommand]:
    """Return all registered plugin commands."""
    return dict(_registry)


def available() -> list[str]:
    """List installed plugin names."""
    return sorted(_registry)