"""koda.cli.workflow — Chat, schedule, multirepo, watch, rule, prune, export."""
from koda.cli.main import main, _configure_backend, console
from pathlib import Path
import click


@main.command("chat")
@click.argument("path", type=click.Path(path_type=Path), required=False, default=None)
@click.option("--resume", "-r", default=None, help="Resume session by ID, or 'last'.")
@click.option("--list-sessions", is_flag=True, default=False)
@click.pass_context
def cmd_chat(ctx, path, resume, list_sessions) -> None:
    """Interactive conversational codebase assistant."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.chat import chat, _list_sessions
    if list_sessions:
        for s in _list_sessions():
            console.print(f"  [bold]{s['id']}[/bold]  {s['ts']}  {s['preview'][:50]}")
        return
    chat(path=Path(path) if path else None, resume=resume)


@main.group("multirepo")
def cmd_multirepo() -> None:
    """Multi-repository review."""


@cmd_multirepo.command("scan")
@click.argument("paths", nargs=-1, required=True)
@click.option("--parallel", default=2)
@click.pass_context
def multirepo_scan(ctx, paths, parallel):
    """Review multiple repositories."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.multirepo import scan
    scan(list(paths), parallel_repos=parallel,
         backend=ctx.obj["backend"], model=ctx.obj["model"])


@main.command("schedule")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.option("--daily", default=None)
@click.option("--weekly", default=None)
@click.pass_context
def cmd_schedule(ctx, path, daily, weekly) -> None:
    """Run scheduled reviews."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.multirepo import Scheduler
    s = Scheduler()
    if daily:  s.add_daily(str(path), at=daily)
    if weekly:
        parts = weekly.split(); day = parts[0] if len(parts) > 1 else "sunday"
        t = parts[1] if len(parts) > 1 else parts[0]
        s.add_weekly(str(path), day=day, at=t)
    if not daily and not weekly:
        console.print("[yellow]Specify --daily HH:MM or --weekly 'day HH:MM'[/yellow]"); return
    s.run_forever()


@main.command("watch")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.pass_context
def cmd_watch(ctx, path) -> None:
    """Watch for file changes and review automatically."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.watch import watch
    watch(Path(path))


@main.command("rule")
@click.argument("description")
@click.option("--add", is_flag=True, default=False)
def cmd_rule(description) -> None:
    """Convert plain English to a koda rule."""
    import asyncio, json as _j
    from koda.ab_testing import nl_to_rule
    rule = asyncio.run(nl_to_rule(description))
    console.print(_j.dumps(rule, indent=2))


@main.command("prune")
@click.option("--days", default=90)
@click.option("--yes", is_flag=True, default=False)
def cmd_prune(days, yes) -> None:
    """Delete store records older than N days."""
    if not yes and not click.confirm(f"Delete findings older than {days} days?", default=False):
        return
    from koda.ab_testing import prune_store
    n = prune_store(retain_days=days)
    console.print(f"[green]✓[/green] Deleted {n} old findings.")


@main.command("export")
@click.option("--format", "fmt", type=click.Choice(["excel","csv","json"]), default="excel")
@click.option("--output", "-o", type=click.Path(path_type=Path), required=True)
def cmd_export(fmt, output) -> None:
    """Export findings to Excel, CSV, or JSON."""
    from koda.store import get_store
    from koda.finding import Finding
    store = get_store(); runs = store.recent_runs(limit=1)
    if not runs: console.print("[yellow]No runs.[/yellow]"); return
    raw = store.run_findings(runs[0]["id"])
    results = {}
    for f in raw:
        fp = f["filepath"]
        results.setdefault(fp, []).append(
            Finding(severity=f["severity"], line=f.get("line"),
                    title=f.get("title",""), detail=f.get("detail","")))
    if fmt == "excel":
        from koda.ab_testing import export_excel
        export_excel(results, Path(output))
        console.print(f"[green]✓[/green] Excel → {output}")
    elif fmt == "json":
        import json as _j
        Path(output).write_text(_j.dumps({k: [f.to_dict() for f in v] for k,v in results.items()}, indent=2))
        console.print(f"[green]✓[/green] JSON → {output}")


@main.command("ask")
@click.argument("question", nargs=-1, required=True)
@click.option("--path", "-p", type=click.Path(path_type=__import__("pathlib").Path),
              default=None, help="Codebase path to give as context.")
@click.option("--file", "-f", "target_file",
              type=click.Path(exists=True, path_type=__import__("pathlib").Path),
              default=None, help="Specific file to ask about.")
@click.pass_context
def cmd_ask(ctx, question, path, target_file) -> None:
    """One-shot AI question about your code (no interactive session).

    \b
    Examples:
      koda ask "what does the auth module do"
      koda ask "how is rate limiting implemented" --path src/
      koda ask "explain this function" --file src/auth/oauth.py
      koda ask "what are the security risks here" --file src/payments/charge.py
    """
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.ai import ask as _ask  # noqa: PLC0415

    question_text = " ".join(question)

    # Build context
    context_parts = []
    if target_file:
        try:
            src = __import__("pathlib").Path(target_file).read_text(errors="replace")
            context_parts.append(f"File: {target_file}\n```\n{src[:6000]}\n```")
        except OSError:
            console.print(f"[yellow]Could not read {target_file}[/yellow]")
    elif path:
        p = __import__("pathlib").Path(path)
        if p.is_file():
            try:
                src = p.read_text(errors="replace")
                context_parts.append(f"File: {path}\n```\n{src[:6000]}\n```")
            except OSError:
                pass
        else:
            # Summarize directory structure
            py_files = list(p.rglob("*.py"))[:20]
            if py_files:
                context_parts.append(
                    "Codebase files (sample):\n" +
                    "\n".join(f"  {f.relative_to(p)}" for f in py_files)
                )

    system = (
        "You are a helpful code assistant. Answer the developer's question "
        "concisely and accurately. If looking at code, be specific about line "
        "numbers and function names. If no code is provided, answer from general knowledge."
    )

    user = question_text
    if context_parts:
        user = "\n\n".join(context_parts) + "\n\n" + question_text

    try:
        answer = _ask(system, user, max_tokens=1024)
        console.print(answer)
    except Exception as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise SystemExit(1)