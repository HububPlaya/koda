"""koda.cli.main — Root Click group and global options."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click
from rich.console import Console

console = Console()


def _configure_backend(backend: str | None, model: str | None) -> None:
    if backend:
        os.environ["KODA_BACKEND"] = backend
    if model:
        os.environ["KODA_MODEL"] = model
    import koda.ai as ai  # noqa: PLC0415
    ai._backend = None


@click.group()
@click.option("--backend", "-b", default=None,
              type=click.Choice(["anthropic","openai","ollama","harness"], case_sensitive=False),
              help="AI backend override.")
@click.option("--model", "-m", default=None, help="Model name override.")
@click.option("--debug", is_flag=True, default=False, help="Enable debug logging.")
@click.version_option(version="1.0.0", prog_name="koda")
@click.pass_context
def main(ctx: click.Context, backend: str | None, model: str | None, debug: bool) -> None:
    """koda — AI-powered developer toolkit."""
    ctx.ensure_object(dict)
    ctx.obj["backend"] = backend
    ctx.obj["model"]   = model
    ctx.obj["debug"]   = debug

    if debug:
        import logging
        logging.basicConfig(level=logging.DEBUG)

    _configure_backend(backend, model)


# Register all sub-command groups
def _register_commands() -> None:
    from koda.cli import review       as _r  # noqa: F401
    from koda.cli import rules        as _ru  # noqa: F401
    from koda.cli import store        as _s  # noqa: F401
    from koda.cli import integrations as _i  # noqa: F401
    from koda.cli import analysis     as _a  # noqa: F401
    from koda.cli import fix          as _f  # noqa: F401
    from koda.cli import server       as _sv # noqa: F401
    from koda.cli import workflow     as _w  # noqa: F401
    from koda.cli import config_cmds  as _c  # noqa: F401
    from koda.cli import system       as _sy # noqa: F401


_register_commands()