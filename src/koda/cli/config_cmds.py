"""koda.cli.config_cmds — Config, init, ignore commands."""

from __future__ import annotations

from pathlib import Path
import click
from koda.cli.main import main, console


@main.command("init")
def cmd_init() -> None:
    """Interactive setup wizard — generates koda.toml."""
    from koda.wizard import run_wizard
    run_wizard()


@main.group("config")
def cmd_config() -> None:
    """Configuration management."""


@cmd_config.command("chain")
def config_chain():
    """Show the config inheritance chain (org → project)."""
    from koda.org_config import describe_chain
    chain = describe_chain()
    if not chain:
        console.print("[dim]No koda.toml found. Run 'koda init' to create one.[/dim]")
        return
    console.print("[bold]Config inheritance chain:[/bold]")
    for i, p in enumerate(chain):
        marker = "★" if i == len(chain) - 1 else "→"
        label  = " (project)" if i == len(chain)-1 else " (org/user)" if i > 0 else " (system)"
        console.print(f"  {marker} {p}{label}")
    console.print("\n[dim]Project overrides org on conflict.[/dim]")


@cmd_config.command("validate")
def config_validate():
    """Validate koda.toml schema."""
    from koda import config as cfg
    try:
        cfg.reset()
        c = cfg.load()
        console.print(f"[green]✓[/green] koda.toml is valid")
        console.print(f"  backend:   {c.backend}")
        console.print(f"  threshold: {c.severity_threshold}")
    except Exception as exc:
        console.print(f"[red]✗[/red] {exc}")
        raise SystemExit(1)


@cmd_config.command("show")
def config_show():
    """Show effective merged config."""
    from koda import config as cfg
    cfg.reset()
    c = cfg.get()
    console.print("[bold]Effective config:[/bold]")
    console.print(f"  backend:    {c.backend}")
    console.print(f"  model:      {c.model or '(provider default)'}")
    console.print(f"  threshold:  {c.severity_threshold}")
    console.print(f"  extensions: {', '.join(c.review_extensions)}")
    console.print(f"  cache:      {c.cache_dir}")
    if c.budget.daily_usd:
        console.print(f"  budget:     ${c.budget.daily_usd:.2f}/day")


@main.command("ignore")
@click.argument("filepath")
@click.option("--title", "-t", default=None)
@click.option("--show",  is_flag=True, default=False)
def cmd_ignore(filepath, title, show) -> None:
    """Add a suppression rule to .kodaignore."""
    from koda.cache import find_git_root
    ignore_path = (find_git_root() or Path.cwd()) / ".kodaignore"
    if show:
        if ignore_path.exists():
            console.print(ignore_path.read_text())
        else:
            console.print("[dim].kodaignore not found.[/dim]")
        return
    rule = f"{filepath}:{title}" if title else filepath
    with open(ignore_path, "a") as f:
        f.write(f"\n{rule}\n")
    console.print(f"[green]✓[/green] Added to .kodaignore: {rule}")