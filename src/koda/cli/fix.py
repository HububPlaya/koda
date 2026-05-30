"""koda.cli.fix — Fix, rollback, appeal commands."""
from koda.cli.main import main, _configure_backend, console
from pathlib import Path
import click


@main.command("fix")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--severity", "-s", multiple=True, default=["critical","warning"])
@click.option("--dry-run", is_flag=True, default=False)
@click.option("--yes", is_flag=True, default=False)
@click.option("--open-pr", "open_pr", is_flag=True, default=False,
              help="Open a GitHub PR with the fix applied.")
@click.pass_context
def cmd_fix(ctx, path, severity, dry_run, yes) -> None:
    """Auto-apply AI fixes to source files."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.autofix import fix_file, fix_directory
    p = Path(path)
    if p.is_file():
        fix_file(p, severity_filter=list(severity), dry_run=dry_run, yes=yes)
    else:
        fix_directory(p, severity_filter=list(severity), dry_run=dry_run, yes=yes)


@main.command("rollback")
@click.argument("filepath", type=click.Path(exists=True, path_type=Path), required=False)
@click.option("--list", "list_backups", is_flag=True, default=False)
def cmd_rollback(filepath, list_backups) -> None:
    """Roll back auto-fix changes."""
    from koda.autofix import rollback_file, list_backups as _list
    if list_backups:
        for b in _list():
            console.print(f"  {b['timestamp']}  {b['original']}")
        return
    if filepath:
        rollback_file(Path(filepath))
    else:
        console.print("[yellow]Specify a filepath or --list[/yellow]")


@main.group("appeal")
def cmd_appeal() -> None:
    """Finding severity appeals."""


@cmd_appeal.command("add")
@click.argument("filepath")
@click.option("--title", "-t", required=True)
@click.option("--severity", "-s", required=True,
              type=click.Choice(["critical","warning","suggestion"]))
@click.option("--reason", "-r", default="")
def appeal_add(filepath, title, severity, reason):
    from koda.finding import Finding
    from koda.appeals import get_appeals_store
    f = Finding(severity="warning", line=None, title=title, detail="", filepath=filepath)
    store = get_appeals_store()
    appeal = store.add(f, severity, reason=reason)
    console.print(f"[green]✓[/green] Appeal: {title!r} → {severity}")
    console.print(f"[dim]  fp: {appeal.fingerprint}[/dim]")


@cmd_appeal.command("list")
def appeal_list():
    from koda.appeals import get_appeals_store
    from rich.table import Table; from rich import box
    appeals = get_appeals_store().all()
    if not appeals: console.print("[dim]No appeals.[/dim]"); return
    t = Table(box=box.SIMPLE)
    t.add_column("File"); t.add_column("Title"); t.add_column("Original"); t.add_column("Appealed"); t.add_column("Reason")
    for a in appeals:
        t.add_row(a.filepath[-30:], a.title[:30], a.original_severity, a.appealed_severity, a.reason[:40])
    console.print(t)


@cmd_appeal.command("undo")
@click.argument("fingerprint")
def appeal_undo(fingerprint):
    from koda.appeals import get_appeals_store
    ok = get_appeals_store().remove(fingerprint)
    console.print("[green]✓[/green] Removed" if ok else "[red]Not found[/red]")