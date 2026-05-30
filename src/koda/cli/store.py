"""koda.cli.store — Store, cache, metrics commands."""
from koda.cli.main import main, console
import click


@main.group("store")
def cmd_store() -> None:
    """Review history and storage commands."""


@cmd_store.command("trend")
@click.option("--days", default=30)
def store_trend(days):
    from koda.store import get_store
    from rich.table import Table; from rich import box
    rows = get_store().trend(days=days)
    t = Table(box=box.SIMPLE)
    t.add_column("Day"); t.add_column("Critical", justify="right"); t.add_column("Warning", justify="right")
    for r in rows:
        t.add_row(r.get("day",""), str(r.get("critical",0)), str(r.get("warning",0)))
    console.print(t)


@cmd_store.command("worst")
@click.option("--limit", default=10)
@click.option("--days", default=None, type=int)
def store_worst(limit, days):
    from koda.store import get_store
    from rich.table import Table; from rich import box
    rows = get_store().worst_files(limit=limit, days=days)
    t = Table(box=box.SIMPLE)
    t.add_column("File"); t.add_column("Critical", justify="right"); t.add_column("Warning", justify="right")
    for r in rows:
        t.add_row(r.get("filepath","")[-50:], str(r.get("n_critical",0)), str(r.get("n_warning",0)))
    console.print(t)


@cmd_store.command("runs")
@click.option("--limit", default=10)
def store_runs(limit):
    from koda.store import get_store
    from rich.table import Table; from rich import box
    rows = get_store().recent_runs(limit=limit)
    t = Table(box=box.SIMPLE)
    t.add_column("ID"); t.add_column("Time"); t.add_column("Critical"); t.add_column("Files")
    for r in rows:
        t.add_row(str(r.get("id","")), r.get("ts","")[:16], str(r.get("n_critical",0)), str(r.get("file_count",0)))
    console.print(t)


@main.group("cache")
def cmd_cache() -> None:
    """Cache management."""


@cmd_cache.command("clear")
def cache_clear():
    from koda.cache import reset
    reset()
    console.print("[green]✓[/green] Cache cleared.")


@cmd_cache.command("stats")
def cache_stats():
    from koda import config as cfg
    from pathlib import Path
    cache_dir = Path(cfg.get().cache_dir)
    if cache_dir.exists():
        files = list(cache_dir.rglob("*.json"))
        size  = sum(f.stat().st_size for f in files)
        console.print(f"{len(files)} cached files, {size//1024} KB")
    else:
        console.print("[dim]Cache directory not found.[/dim]")


from koda.cli.main import main as _main, console as _console
import click as _click


@_main.command("backends")
def cmd_backends() -> None:
    """List configured AI backends."""
    from koda.backends.registry import list_backends
    for name in list_backends():
        _console.print(f"  {name}")


@_main.command("plugins")
def cmd_plugins() -> None:
    """List installed koda plugins."""
    from koda.plugins import list_plugins
    try:
        plugins = list_plugins()
        for p in plugins:
            _console.print(f"  {p}")
    except Exception:
        _console.print("[dim]No plugins installed.[/dim]")


@_main.command("sinks")
def cmd_sinks() -> None:
    """List configured output sinks."""
    from koda.sinks import list_sinks
    try:
        for s in list_sinks():
            _console.print(f"  {s}")
    except Exception:
        _console.print("[dim]No sinks configured.[/dim]")


@_main.command("metrics")
@_click.option("--push", default=None, help="Push metrics to Prometheus gateway URL.")
def cmd_metrics(push) -> None:
    """Show or push Prometheus metrics."""
    from koda.store import get_store
    store = get_store()
    runs  = store.recent_runs(limit=1)
    last  = runs[0] if runs else {}
    _console.print(f"koda_run_critical_total {last.get('n_critical', 0)}")
    _console.print(f"koda_run_warning_total {last.get('n_warning', 0)}")
    _console.print(f"koda_run_files_scanned {last.get('file_count', 0)}")


@_main.command("lsp")
@_click.argument("path", type=_click.Path(path_type=__import__("pathlib").Path), required=False)
@_click.option("--output", "-o", type=_click.Path(path_type=__import__("pathlib").Path), default=None)
@_click.option("--serve", "serve_mode", is_flag=True, default=False)
def cmd_lsp(path, output, serve_mode) -> None:
    """Output findings in LSP diagnostic format or start LSP server."""
    if serve_mode:
        from koda.lsp import serve_lsp
        serve_lsp()
        return
    if path:
        from koda.reviewer.core import review_file
        from pathlib import Path as P
        findings = review_file(P(path))
        import json
        _console.print(json.dumps([f.to_lsp() for f in findings], indent=2))


@_main.command("watch")
@_click.argument("path", type=_click.Path(path_type=__import__("pathlib").Path), default=".")
@_click.pass_context
def cmd_watch(ctx, path) -> None:
    """Watch files for changes and review automatically."""
    from koda.cli.main import _configure_backend
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.watch import watch
    from pathlib import Path
    watch(Path(path))


# ── Commands present in legacy CLI but not yet in new CLI ─────────────────────

from koda.cli.main import main as _main2, console as _console2
import click as _click2


@_main2.command("compare")
@_click2.argument("run_a", type=int)
@_click2.argument("run_b", type=int)
def cmd_compare(run_a, run_b) -> None:
    """Compare two review runs by fingerprint."""
    from koda.store import get_store
    from rich.table import Table; from rich import box
    diff = get_store().compare_runs(run_a, run_b)
    for category, items in diff.items():
        if items:
            t = Table(title=f"[bold]{category}[/bold]", box=box.SIMPLE)
            t.add_column("File"); t.add_column("Title")
            for fp, title in items:
                t.add_row(fp[-50:], title[:60])
            _console2.print(t)


@_main2.command("persistent")
@_click2.option("--days", default=90)
def cmd_persistent(days) -> None:
    """Show findings that have persisted across multiple runs."""
    from koda.store import get_store
    from rich.table import Table; from rich import box
    rows = get_store().persistent_findings(days=days)
    if not rows:
        _console2.print("[dim]No persistent findings.[/dim]"); return
    t = Table(box=box.SIMPLE, title=f"Persistent findings (>{days} days)")
    t.add_column("File"); t.add_column("Finding"); t.add_column("Age", justify="right")
    for r in rows[:20]:
        t.add_row(r.get("filepath","")[-40:], r.get("title","")[:50], f"{r.get('age_days',0)}d")
    _console2.print(t)


@_main2.command("worst-files")
@_click2.option("--limit", default=10)
@_click2.option("--days", default=None, type=int)
def cmd_worst_files(limit, days) -> None:
    """Show files with the most critical findings."""
    from koda.store import get_store
    from rich.table import Table; from rich import box
    rows = get_store().worst_files(limit=limit, days=days)
    t = Table(box=box.SIMPLE)
    t.add_column("File"); t.add_column("Critical", justify="right"); t.add_column("Warning", justify="right")
    for r in rows:
        t.add_row(r.get("filepath","")[-60:], str(r.get("n_critical",0)), str(r.get("n_warning",0)))
    _console2.print(t)


# ── GDPR commands ─────────────────────────────────────────────────────────────

@main.command("delete-user")
@click.option("--email", default=None, help="User email to erase.")
@click.option("--username", default=None, help="Username to erase.")
@click.option("--confirm", is_flag=True, default=False,
              help="Confirm deletion (required, prevents accidental erasure).")
def cmd_delete_user(email, username, confirm) -> None:
    """GDPR right to erasure: delete all findings for a user.

    \b
    Example:
      koda delete-user --email alice@company.com --confirm
    """
    if not email and not username:
        console.print("[red]Provide --email or --username[/red]")
        raise SystemExit(1)
    if not confirm:
        console.print(
            f"[yellow]This will permanently delete all data for '{email or username}'.[/yellow]\n"
            "Add --confirm to proceed."
        )
        raise SystemExit(1)
    from koda.store import get_store
    result = get_store().delete_user_data(email=email, username=username)
    console.print(
        f"[green]✓[/green] Erased: {result['deleted_audit_events']} audit events, "
        f"{result['deleted_runs']} runs, {result['deleted_findings']} findings "
        f"for [bold]{result['user']}[/bold]"
    )


@main.command("export-user")
@click.option("--email", default=None)
@click.option("--username", default=None)
@click.option("--out", "outfile", type=click.Path(), default=None,
              help="Output JSON file. Defaults to stdout.")
def cmd_export_user(email, username, outfile) -> None:
    """GDPR right to access: export all findings data for a user."""
    if not email and not username:
        console.print("[red]Provide --email or --username[/red]")
        raise SystemExit(1)
    import json as _json
    from koda.store import get_store
    data = get_store().export_user_data(email=email, username=username)
    payload = _json.dumps(data, indent=2, default=str)
    if outfile:
        open(outfile,"w").write(payload)
        console.print(f"[green]✓[/green] Exported to {outfile}")
    else:
        console.print(payload)


@main.command("store-clear")
@click.option("--confirm", is_flag=True, default=False,
              help="Required: confirm you want to delete ALL findings.")
def cmd_store_clear(confirm) -> None:
    """Delete ALL findings and runs from the store. This cannot be undone.

    \b
    Use this to start fresh, reset a test environment, or recover from
    a bad rule that created thousands of false-positive findings.

    \b
    Examples:
      koda store-clear --confirm
    """
    if not confirm:
        from koda.store import get_store
        store = get_store()
        runs  = store.recent_runs(limit=1)
        console.print("[yellow]This will permanently delete ALL findings from the store.[/yellow]")
        console.print("  Add [bold]--confirm[/bold] to proceed.")
        console.print("  Tip: Run [cyan]koda store[/cyan] to see what will be deleted.")
        return
    from koda.store import get_store
    result = get_store().clear(confirm=True)
    console.print(
        f"[green]✓[/green] Store cleared: "
        f"{result['deleted_runs']} runs, "
        f"{result['deleted_findings']} findings deleted."
    )