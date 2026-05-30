"""koda.cli.system — System commands: doctor, upgrade, budget, vuln, sla, completion."""

from __future__ import annotations

from pathlib import Path
import click
from koda.cli.main import main, console


@main.command("doctor")
def cmd_doctor() -> None:
    """Diagnose your koda setup."""
    from koda.doctor import run_doctor
    raise SystemExit(run_doctor())


@main.command("upgrade")
@click.option("--check", is_flag=True, default=False, help="Check without installing.")
def cmd_upgrade(check) -> None:
    """Check for and install koda updates."""
    import json as _json, subprocess, sys, urllib.request
    try:
        with urllib.request.urlopen("https://pypi.org/pypi/koda/json", timeout=10) as r:
            data = _json.loads(r.read())
        latest = data["info"]["version"]
        import importlib.metadata
        current = importlib.metadata.version("koda")
        if latest == current:
            console.print(f"[green]✓[/green] koda {current} is up to date.")
            return
        console.print(f"[bold]Update available:[/bold] {current} → {latest}")
        if check:
            console.print("[dim]Run 'koda upgrade' to install.[/dim]")
            return
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", f"koda=={latest}"],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            console.print(f"[green]✓[/green] Updated to koda {latest}.")
        else:
            console.print(f"[red]✗[/red] {result.stderr[:200]}")
    except Exception as exc:
        console.print(f"[yellow]⚠ Could not check: {exc}[/yellow]")
        console.print("[dim]Update manually: pip install --upgrade koda[/dim]")


@main.group("budget")
def cmd_budget() -> None:
    """Manage spending budgets."""


@cmd_budget.command("status")
def budget_status():
    from koda.budget import get_guard
    get_guard().render_status()


@cmd_budget.command("history")
@click.option("--days", default=7, show_default=True)
def budget_history(days):
    from koda.budget import get_guard
    from rich.table import Table; from rich import box
    rows = get_guard().history(days=days)
    if not rows:
        console.print("[dim]No spend recorded.[/dim]"); return
    t = Table(box=box.SIMPLE)
    t.add_column("Day"); t.add_column("Cost (USD)", justify="right")
    t.add_column("Input tok", justify="right"); t.add_column("Output tok", justify="right")
    for r in rows:
        t.add_row(r["day"], f"${r['cost_usd']:.4f}", str(r["input_tokens"]), str(r["output_tokens"]))
    console.print(t)


@cmd_budget.command("by-model")
@click.option("--days", default=30, show_default=True)
def budget_by_model(days):
    from koda.budget import get_guard
    from rich.table import Table; from rich import box
    rows = get_guard().by_model(days=days)
    if not rows:
        console.print("[dim]No spend recorded.[/dim]"); return
    t = Table(box=box.SIMPLE)
    t.add_column("Model"); t.add_column("Cost (USD)", justify="right"); t.add_column("Calls", justify="right")
    for r in rows:
        t.add_row(r["model"], f"${r['cost_usd']:.4f}", str(r["calls"]))
    console.print(t)


@main.command("vuln")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.option("--json-out", type=click.Path(path_type=Path), default=None)
def cmd_vuln(path, json_out) -> None:
    """Scan dependencies for known vulnerabilities (OSV, free)."""
    from koda.vuln import scan_directory, scan_file, render_results, VulnResults
    import dataclasses, json as _json
    p = Path(path)
    if p.is_file():
        findings = scan_file(p)
        results  = VulnResults(findings=findings, scanned_packages=1, manifest_files=[str(p)])
    else:
        results = scan_directory(p)
    render_results(results)
    if json_out:
        json_out.write_text(_json.dumps([dataclasses.asdict(v) for v in results.findings], indent=2))
    if results.critical:
        raise SystemExit(1)


@main.group("sla")
def cmd_sla() -> None:
    """SLA tracking commands."""


@cmd_sla.command("status")
def sla_status():
    from koda.sla import get_sla_manager
    get_sla_manager().render_status()


@cmd_sla.command("acknowledge")
@click.argument("fingerprint")
@click.option("--by", default="user")
def sla_acknowledge(fingerprint, by):
    from koda.sla import get_sla_manager
    ok = get_sla_manager()._store.acknowledge(fingerprint, by=by)
    console.print(f"[green]✓[/green] Acknowledged" if ok else "[red]Not found[/red]")


@cmd_sla.command("resolve")
@click.argument("fingerprint")
def sla_resolve(fingerprint):
    from koda.sla import get_sla_manager
    ok = get_sla_manager()._store.resolve(fingerprint)
    console.print(f"[green]✓[/green] Resolved" if ok else "[red]Not found[/red]")


@main.command("completion")
@click.argument("shell", type=click.Choice(["bash","zsh","fish"]))
def cmd_completion(shell) -> None:
    """Print shell completion script."""
    from koda.ab_testing import get_completion_script, install_completion
    click.echo(get_completion_script(shell), nl=False)
    click.echo(f"\n# Add to profile: {install_completion(shell)}", err=True)


@main.command("cost")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.pass_context
def cmd_cost(ctx, path) -> None:
    """Estimate review cost without reviewing."""
    from koda.cost import estimate
    from koda.cache import find_git_root, repo_files
    from koda import config as cfg
    conf  = cfg.get()
    exts  = set(conf.review_extensions)
    root  = find_git_root(Path(path)) or Path(path)
    files = [Path(path)] if Path(path).is_file() else repo_files(root, exts, conf.review_ignore_paths)
    est   = estimate(files, model=ctx.obj.get("model"))
    console.print(f"[bold]Cost estimate:[/bold] ${est.total_cost_usd:.4f} USD")
    console.print(f"  {est.files} files, {est.input_tokens:,} input tokens, "
                  f"{est.output_tokens:,} output tokens")
    console.print(f"  {est.cached_files} cache hits (not charged)")


@main.command("tech-debt")
@click.option("--rate", default=150.0, show_default=True, help="Developer hourly rate (USD).")
@click.option("--since-run", default=1, show_default=True, type=int, help="Use results from Nth most recent run.")
def cmd_tech_debt(rate, since_run) -> None:
    """Estimate tech debt cost from review findings."""
    from koda.store import get_store
    from koda.tech_debt import estimate_debt, render_debt_report
    from koda.finding import Finding
    store = get_store()
    runs  = store.recent_runs(limit=since_run)
    if not runs:
        console.print("[yellow]No review runs found. Run koda review first.[/yellow]")
        return
    raw     = store.run_findings(runs[-1]["id"])
    results = {}
    for f in raw:
        fp = f["filepath"]
        results.setdefault(fp, []).append(
            Finding(severity=f["severity"], line=f.get("line"),
                    title=f.get("title",""), detail=f.get("detail","")))
    est = estimate_debt(results, hourly_rate=rate)
    render_debt_report(est)


@main.command("audit")
@click.option("--days", default=30, show_default=True)
@click.option("--user", default=None)
def cmd_audit(days, user) -> None:
    """Show audit log of koda review runs."""
    from koda.audit import get_audit_log
    from rich.table import Table; from rich import box
    events = get_audit_log().query(since_days=days, user=user)
    if not events:
        console.print(f"[dim]No audit events in last {days} days.[/dim]")
        return
    t = Table(box=box.SIMPLE, title=f"Audit log (last {days} days)")
    t.add_column("Time"); t.add_column("User"); t.add_column("Branch")
    t.add_column("Commit"); t.add_column("Critical", justify="right")
    t.add_column("Warning", justify="right"); t.add_column("Files", justify="right")
    for e in events:
        t.add_row(e.ts[:16], e.user, e.branch[:20], e.commit_sha[:8],
                  str(e.n_critical), str(e.n_warning), str(e.n_files))
    console.print(t)
    summary = get_audit_log().summary(since_days=days)
    console.print(f"[dim]{summary['total_runs']} runs by {summary['unique_users']} user(s)[/dim]")


@main.command("licenses")
@click.argument("path", type=click.Path(exists=True, path_type=__import__("pathlib").Path), default=".")
@click.option("--policy", type=click.Choice(["commercial","permissive"]),
              default="commercial", show_default=True,
              help="commercial: flag GPL/AGPL. permissive: flag anything non-MIT/Apache/BSD.")
@click.option("--json-out", type=click.Path(path_type=__import__("pathlib").Path), default=None)
def cmd_licenses(path, policy, json_out) -> None:
    """Scan dependencies for license compliance (GPL, AGPL, SSPL detection)."""
    import dataclasses, json as _json
    from koda.license_check import scan_directory, render_results
    result = scan_directory(__import__("pathlib").Path(path), policy=policy)
    render_results(result)
    if json_out:
        json_out.write_text(_json.dumps(
            [dataclasses.asdict(f) for f in result.findings], indent=2
        ))
    if result.high_risk:
        raise SystemExit(1)


@main.command("metrics")
@click.argument("path", type=click.Path(exists=True, path_type=__import__("pathlib").Path), default=".")
@click.option("--top", default=20, show_default=True, help="Show top N files by risk score.")
@click.option("--days", default=30, show_default=True, help="Lookback window for git churn.")
@click.option("--ext", multiple=True, help="File extensions to include (e.g. .py .js).")
@click.option("--json-out", type=click.Path(), default=None, help="Write JSON output to file.")
def cmd_metrics(path, top, days, ext, json_out) -> None:
    """Code quality metrics: complexity, duplication, git churn.

    \b
    Equivalent to Sourcery's quality dashboard.
    Identifies high-risk files (high complexity × high churn).
    Requires: radon  (pip install radon)  for accurate complexity.
    Falls back to AST-based estimate if radon is not installed.

    \b
    Examples:
      koda metrics src/
      koda metrics src/ --top 10 --days 14
      koda metrics . --ext .py --ext .js
    """
    import json as _json
    from koda.metrics_analysis import compute_metrics, render_metrics
    exts    = set(ext) if ext else None
    metrics = compute_metrics(
        __import__("pathlib").Path(path),
        extensions=exts,
        churn_days=days,
        max_files=200,
    )
    render_metrics(metrics, top_n=top)
    if json_out:
        import dataclasses
        data = [dataclasses.asdict(m) for m in metrics]
        open(json_out,"w").write(_json.dumps(data, indent=2))
        console.print(f"[dim]JSON written to {json_out}[/dim]")


@main.command("coverage-gate")
@click.argument("coverage_file", type=click.Path(exists=True))
@click.option("--threshold", default=80.0, show_default=True,
              help="Minimum coverage % (fail below this).")
@click.option("--max-drop", "max_drop", default=None, type=float,
              help="Max allowed coverage drop in percentage points.")
@click.option("--previous", "previous_file", default=None, type=click.Path(),
              help="Previous coverage file to compare against.")
def cmd_coverage_gate(coverage_file, threshold, max_drop, previous_file) -> None:
    """Coverage quality gate: fail if coverage is below threshold or dropped.

    \b
    Examples:
      koda coverage-gate coverage.xml --threshold 80
      koda coverage-gate coverage.xml --threshold 80 --max-drop 5 --previous prev.xml

    Use in CI after running your test suite:
      pytest --cov=src --cov-report=xml
      koda coverage-gate coverage.xml --threshold 80 --max-drop 5
    """
    from koda.coverage_integration import coverage_gate
    result = coverage_gate(
        coverage_file=coverage_file,
        threshold=threshold,
        max_drop=max_drop,
        previous_file=previous_file,
    )
    icon = "[green]✅[/green]" if result["passed"] else "[red]❌[/red]"
    console.print(f"{icon} {result['reason']}")
    if not result["passed"]:
        raise SystemExit(1)


@main.command("fix-prs")
@click.option("--repo", default=None, help="GitHub repo (owner/repo). Default: GITHUB_REPOSITORY env.")
@click.option("--base", "base_branch", default="main", show_default=True)
@click.option("--max", "max_prs", default=5, show_default=True, help="Max PRs to open at once.")
@click.option("--severity", "sevs", multiple=True, default=("critical",),
              show_default=True, help="Severities to fix.")
@click.option("--dry-run", is_flag=True, default=False)
def cmd_fix_prs(repo, base_branch, max_prs, sevs, dry_run) -> None:
    """Open fix PRs for all critical findings from the last review run.

    \b
    Example:
      koda fix-prs --repo myorg/myrepo --max 3 --dry-run
      koda fix-prs --repo myorg/myrepo
    """
    from koda.store import get_store
    from koda.finding import Finding
    from koda.fix_pr import open_fix_prs_for_results
    store = get_store()
    runs  = store.recent_runs(limit=1)
    if not runs:
        console.print("[yellow]No review runs found. Run koda review first.[/yellow]")
        return
    raw     = store.run_findings(runs[0]["id"])
    results = {}
    for f in raw:
        fp = f.get("filepath","unknown")
        results.setdefault(fp,[]).append(Finding.from_dict(f))
    if dry_run:
        console.print("[dim]Dry run — no PRs will be created[/dim]")
    urls = open_fix_prs_for_results(
        results=results, repo=repo, base_branch=base_branch,
        token=None, severity_filter=list(sevs), max_prs=max_prs, dry_run=dry_run,
    )
    if urls:
        console.print(f"[green]✓[/green] Opened {len(urls)} fix PR(s):")
        for url in urls:
            console.print(f"  {url}")
    else:
        console.print("[yellow]No fixable findings found.[/yellow]")


@main.command("compliance")
@click.argument("path", type=click.Path(exists=True, path_type=__import__("pathlib").Path), default=".")
@click.option("--format", "-f", "fmt", type=click.Choice(["table","json","html"]), default="table")
@click.option("--output", "-o", type=click.Path(), default=None)
@click.option("--last-run", "from_store", is_flag=True, default=False,
              help="Use findings from the last stored review run instead of running a new review.")
def cmd_compliance(path, fmt, output, from_store) -> None:
    """Map findings to OWASP Top 10, CWE, and NIST 800-53 compliance frameworks.

    \b
    Examples:
      koda compliance src/                          # review + compliance map
      koda compliance --last-run                    # map last stored run
      koda compliance src/ -f html -o report.html   # HTML report
      koda compliance src/ -f json -o findings.json # JSON export
    """
    import json as _json
    from koda.compliance import map_results, render_compliance_report, generate_compliance_html
    from koda.finding import Finding

    if from_store:
        from koda.store import get_store
        store = get_store()
        runs  = store.recent_runs(limit=1)
        if not runs:
            console.print("[yellow]No review runs found. Run koda review first.[/yellow]")
            return
        raw     = store.run_findings(runs[0]["id"])
        results = {}
        for f in raw:
            fp = f.get("filepath","unknown")
            results.setdefault(fp,[]).append(Finding.from_dict(f))
    else:
        import os as _os
        _os.environ["KODA_NO_AI"] = "1"
        try:
            from koda.reviewer.core import review
            results = review(path=__import__("pathlib").Path(path), quiet=True)
        finally:
            _os.environ.pop("KODA_NO_AI", None)

    report = map_results(results)

    if fmt == "html":
        html = generate_compliance_html(report)
        if output:
            open(output,"w").write(html)
            console.print(f"[green]✓[/green] HTML compliance report: {output}")
        else:
            console.print(html[:300] + "...")
    elif fmt == "json":
        data = {
            "total": report.total_findings,
            "unmapped": report.unmapped_count,
            "by_owasp": {k: len(v) for k,v in report.by_owasp.items()},
            "by_cwe":   {k: len(v) for k,v in report.by_cwe.items()},
            "findings": report.findings[:100],
        }
        payload = _json.dumps(data, indent=2)
        if output:
            open(output,"w").write(payload)
            console.print(f"[green]✓[/green] JSON compliance data: {output}")
        else:
            console.print(payload)
    else:
        render_compliance_report(report)


@main.command("suppression-log")
@click.option("--days",     default=90,   show_default=True)
@click.option("--filepath", default=None, help="Filter by file path.")
@click.option("--user",     default=None, help="Filter by git user.")
@click.option("--json-out", is_flag=True, default=False)
def cmd_suppression_log(days, filepath, user, json_out) -> None:
    """Show the suppression audit trail — who suppressed what and when.

    \b
    Compliance feature: records every time a developer uses
    # koda: ignore, # noqa, or # koda-ignore on a finding.

    \b
    Examples:
      koda suppression-log
      koda suppression-log --user alice@company.com
      koda suppression-log --filepath src/auth.py
      koda suppression-log --json-out | jq .
    """
    import json as _json
    from koda.audit import get_audit_log
    from rich.table import Table
    from rich import box

    log_obj = get_audit_log()
    suppressions = log_obj.query_suppressions(since_days=days, filepath=filepath, user=user)

    if json_out:
        console.print(_json.dumps(suppressions, indent=2))
        return

    if not suppressions:
        console.print(f"[dim]No suppressions recorded in the last {days} days.[/dim]")
        return

    t = Table(box=box.SIMPLE, title=f"Suppression Audit Trail ({len(suppressions)} events)")
    t.add_column("Date",     width=12)
    t.add_column("User",     width=16)
    t.add_column("File",     min_width=20)
    t.add_column("Line",     width=5, justify="right")
    t.add_column("Severity", width=10)
    t.add_column("Finding",  min_width=25)
    t.add_column("Marker",   width=18)

    sev_color = {"critical":"bold red","hotspot":"magenta","warning":"yellow","suggestion":"cyan"}
    for s in suppressions:
        sev   = s.get("severity","")
        color = sev_color.get(sev, "white")
        t.add_row(
            s["ts"][:10],
            (s.get("user") or "unknown")[:16],
            (s.get("filepath") or "")[-25:],
            str(s.get("line") or ""),
            f"[{color}]{sev}[/{color}]",
            (s.get("title") or "")[:35],
            s.get("marker",""),
        )
    console.print(t)


@main.command("learn")
@click.option("--days",      default=90,  show_default=True)
@click.option("--threshold", default=3,   show_default=True,
              help="Min suppressions to inject into prompts.")
@click.option("--apply",     is_flag=True, default=False,
              help="Promote high-frequency suppressions into .kodaignore.")
@click.option("--auto-threshold", "auto_thresh", default=10, show_default=True)
@click.option("--dry-run",   is_flag=True, default=False)
@click.option("--reset",     is_flag=True, default=False,
              help="Clear the in-process learned pattern cache.")
@click.option("--json-out",  is_flag=True, default=False)
def cmd_learn(days, threshold, apply, auto_thresh, dry_run, reset, json_out) -> None:
    """Show what koda has learned from your suppression history.

    \b
    koda learns from two signals:
      1. Inline suppressions  (# koda: ignore, # noqa)
      2. Appeals              (koda appeal)

    Patterns suppressed >= THRESHOLD times get injected into every AI
    review prompt so the model stops flagging them in this repo.

    Patterns suppressed >= AUTO-THRESHOLD can be permanently added to
    .kodaignore with --apply.

    \b
    Examples:
      koda learn                    # show learned patterns
      koda learn --apply            # promote to .kodaignore
      koda learn --apply --dry-run  # preview without writing
      koda learn --reset            # clear prompt injection cache
    """
    import json as _json
    from koda.learn import (
        learning_summary, apply_auto_ignore, get_learned_ignores, reset_cache,
    )
    from rich.table import Table
    from rich import box

    if reset:
        reset_cache()
        console.print("[dim]Learned pattern cache cleared.[/dim]")
        return

    summary = learning_summary(since_days=days)

    if json_out:
        console.print(_json.dumps(summary, indent=2, default=str))
        return

    console.print()
    console.print("[bold]koda Learning Summary[/bold]")
    console.print(f"  Lookback:               {days} days")
    console.print(f"  Total suppressions:     {summary['total_suppressions']}")
    console.print(f"  Total appeals:          {summary['total_appeals']}")
    console.print(f"  Injected into prompts:  {summary['prompt_injected']} patterns "
                  f"(threshold \u2265{threshold})")
    console.print(f"  Ready for .kodaignore: {summary['auto_ignore_ready']} patterns "
                  f"(threshold \u2265{auto_thresh})")

    if not summary["top_patterns"]:
        console.print(
            "\n[dim]No suppression history yet. "
            "Use # koda: ignore on noisy findings to teach koda.[/dim]"
        )
        return

    console.print()
    t = Table(box=box.SIMPLE, title="Suppression History — top patterns")
    t.add_column("Finding Pattern",    min_width=35)
    t.add_column("Suppressions",       justify="right", width=13)
    t.add_column("In Prompt",          width=10)
    t.add_column("Auto-ignore Ready",  width=16)

    injected = {title for title, _ in get_learned_ignores(threshold=threshold)}

    for title, count in summary["top_patterns"]:
        in_prompt  = "[green]Yes[/green]" if title in injected else f"need {max(0, threshold-count)} more"
        auto_ready = "[green]Yes[/green]" if count >= auto_thresh else f"need {auto_thresh-count} more"
        t.add_row(title[:40], str(count), in_prompt, auto_ready)
    console.print(t)

    if summary["prompt_injected"] > 0:
        console.print(
            f"[green]\u2713[/green] {summary['prompt_injected']} pattern(s) injected "
            "into every review — AI will not re-flag these."
        )
    else:
        console.print(f"[dim]Suppress {threshold} instances of a finding to enable prompt injection.[/dim]")

    if apply:
        console.print()
        candidates = apply_auto_ignore(
            threshold=auto_thresh, since_days=days, dry_run=dry_run,
        )
        if not candidates:
            console.print("[dim]No patterns meet the auto-ignore threshold.[/dim]")
        elif dry_run:
            console.print(f"[dim][dry-run] Would add {len(candidates)} pattern(s) to .kodaignore[/dim]")
            for title, count in candidates:
                console.print(f"  {title}  ({count}\xd7 suppressed)")
        else:
            console.print(f"[green]\u2713[/green] Added {len(candidates)} pattern(s) to .kodaignore:")
            for title, count in candidates:
                console.print(f"  {title}  ({count}\xd7 suppressed)")