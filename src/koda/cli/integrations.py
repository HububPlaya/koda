"""koda.cli.integrations — Secrets, IaC, issue, notify commands."""
from __future__ import annotations
from pathlib import Path
import click
from koda.cli.main import main, _configure_backend, console


@main.command("secrets")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None)
@click.option("--stdin",  is_flag=True, default=False)
def cmd_secrets(path, output, stdin) -> None:
    """Scan for hardcoded secrets."""
    import sys as _sys, json as _json, dataclasses
    from koda.secrets import scan_directory, scan_diff, render_findings
    if stdin:
        diff_text = _sys.stdin.read()
        from koda.secrets import scan_diff
        findings = scan_diff(diff_text)
        results = {}
        for f in findings:
            results.setdefault(f.filepath, []).append(f)
    else:
        results = scan_directory(Path(path))
    render_findings(results)
    if output:
        output.write_text(_json.dumps({k: [dataclasses.asdict(f) for f in v]
                                        for k, v in results.items()}, indent=2))
    if sum(len(v) for v in results.values()) > 0:
        raise SystemExit(1)


@main.command("iac")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.option("--json-out", type=click.Path(path_type=Path), default=None)
@click.option("--sarif",    type=click.Path(path_type=Path), default=None)
@click.pass_context
def cmd_iac(ctx, path, json_out, sarif) -> None:
    """Review Infrastructure-as-Code files."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    import dataclasses, json as _json
    from koda.iac import scan_directory, scan_file
    p = Path(path)
    if p.is_file():
        findings = scan_file(p)
        results  = {str(p): findings} if findings else {}
    else:
        results = scan_directory(p)
    if json_out:
        json_out.write_text(_json.dumps({k: [dataclasses.asdict(f) for f in v]
                                          for k, v in results.items()}, indent=2))
    if sarif:
        from koda.sinks.sarif import write_sarif
        write_sarif(results, sarif)


@main.command("issue")
@click.option("--jira",   is_flag=True)
@click.option("--linear", is_flag=True)
@click.option("--github", is_flag=True)
@click.option("--severity", "-s", multiple=True, default=["critical"])
def cmd_issue(jira, linear, github, severity) -> None:
    """Create issues in Jira, Linear, or GitHub."""
    from koda.store import get_store
    from koda.finding import Finding
    from koda.integrations import create_jira_issues, create_linear_issues, create_github_issues
    store = get_store(); runs = store.recent_runs(limit=1)
    if not runs: console.print("[yellow]No runs found.[/yellow]"); return
    raw = store.run_findings(runs[0]["id"])
    results = {}
    for f in raw:
        fp = f["filepath"]
        results.setdefault(fp, []).append(
            Finding(severity=f["severity"], line=f.get("line"),
                    title=f.get("title",""), detail=f.get("detail","")))
    sevs = list(severity)
    if jira:   console.print(f"[green]✓[/green] Jira: {len(create_jira_issues(results, severity_filter=sevs))} issues")
    if linear: console.print(f"[green]✓[/green] Linear: {len(create_linear_issues(results, severity_filter=sevs))} issues")
    if github: console.print(f"[green]✓[/green] GitHub: {len(create_github_issues(results, severity_filter=sevs))} issues")


@main.command("notify")
@click.option("--teams", is_flag=True)
@click.option("--discord", is_flag=True)
@click.option("--email", is_flag=True)
@click.option("--sms",     is_flag=True)
def cmd_notify(teams, discord, email, sms) -> None:
    """Send findings notifications."""
    from koda.store import get_store
    from koda.finding import Finding
    from koda.notifications import send_teams, send_discord, send_email, send_sms
    store = get_store(); runs = store.recent_runs(limit=1)
    if not runs: console.print("[yellow]No runs found.[/yellow]"); return
    raw = store.run_findings(runs[0]["id"])
    results = {}
    for f in raw:
        fp = f["filepath"]
        results.setdefault(fp, []).append(
            Finding(severity=f["severity"], line=f.get("line"),
                    title=f.get("title",""), detail=f.get("detail","")))
    if teams:   console.print("[green]✓[/green] Teams"   if send_teams(results)   else "[yellow]⚠ Teams failed[/yellow]")
    if discord: console.print("[green]✓[/green] Discord" if send_discord(results) else "[yellow]⚠ Discord failed[/yellow]")
    if email:   console.print("[green]✓[/green] Email"   if send_email(results)   else "[yellow]⚠ Email failed[/yellow]")
    if sms:     console.print("[green]✓[/green] SMS"     if send_sms(results)     else "[yellow]⚠ SMS failed[/yellow]")