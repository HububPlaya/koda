"""koda.cli.review — Review commands."""

from __future__ import annotations

import os
from pathlib import Path

import click

from koda.cli.main import main, _configure_backend, console


@main.command("review")
@click.argument("path", type=click.Path(path_type=Path), required=False, default=None)
@click.option("--ext",          "-e", multiple=True, help="File extensions to review.")
@click.option("--json-out",           type=click.Path(path_type=Path), default=None)
@click.option("--html-out",     "-o", type=click.Path(path_type=Path), default=None)
@click.option("--sarif-out",          type=click.Path(path_type=Path), default=None)
@click.option("--no-cache",           is_flag=True, default=False)
@click.option("--changed-only",       is_flag=True, default=False)
@click.option("--since-ref",          default="HEAD~1", show_default=True)
@click.option("--parallel",    "-p",  default=4, show_default=True, type=int)
@click.option("--context-aware",      is_flag=True, default=False)
@click.option("--diff-only",          is_flag=True, default=False)
@click.option("--staged",             is_flag=True, default=False)
@click.option("--github-pr",          is_flag=True, default=False)
@click.option("--dry-run",            is_flag=True, default=False,
              help="Show what would be reviewed without reviewing.")
@click.option("--debug-prompt",       is_flag=True, default=False,
              help="Print AI prompts for each file.")
@click.option("--store",              is_flag=True, default=False)
@click.option("--gates", "use_gates", is_flag=True, default=False,
              help="Evaluate review gates from koda.toml — block merge on path-specific criticals.")
@click.option("--compliance", "show_compliance", is_flag=True, default=False,
              help="Show OWASP/CWE/NIST compliance mapping after review.")
@click.option("--compliance-html", "compliance_html", type=click.Path(), default=None,
              help="Write HTML compliance report to file.")
@click.option("--no-ai", "no_ai", is_flag=True, default=False,
              help="Offline mode: run only static analysis, no AI calls. "
                   "Uses cached results, semgrep, and linter rules only. "
                   "Set KODA_NO_AI=1 to enable persistently.")
@click.option("--quiet", "-q", is_flag=True, default=False,
              help="Suppress progress bars and per-file output. "
                   "Only print summary. Useful in CI logs.")
@click.option("--fail-on-warnings",     "fail_warnings", is_flag=True, default=False,
              help="Exit 1 if any warnings found (in addition to criticals).")
@click.option("--fail-on-new-criticals", "fail_new", is_flag=True, default=False,
              help="Exit 1 only for NEW critical findings (not pre-existing). "
                   "Compares against last stored run — ideal for CI.")
@click.option("--sink",               multiple=True)
@click.option("--webhook",            default=None)
@click.pass_context
def cmd_review(
    ctx, path, ext, json_out, html_out, sarif_out,
    no_cache, changed_only, since_ref, parallel, context_aware,
    diff_only, staged, github_pr, dry_run, debug_prompt,
    store, sink, webhook, fail_new, use_gates, fail_warnings, quiet, no_ai, show_compliance, compliance_html,
) -> None:
    """AI code review."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda import config as cfg
    from koda.reviewer.core import review, review_streaming
    import dataclasses, json as _json

    if no_cache:
        cfg.get()._data.setdefault("cache", {})["enabled"] = False

    # Diff-only mode
    if diff_only:
        from koda.diff_review import get_file_diffs, review_diff
        diffs   = get_file_diffs(ref=since_ref, staged=staged)
        results = {}
        for fd in diffs:
            findings = review_diff(fd)
            if findings:
                results[str(fd.filepath)] = findings
        if not results:
            console.print("[green]✓ No issues in changed lines.[/green]")
    else:
        if no_ai:
            import os as _os
            _os.environ['KODA_NO_AI'] = '1'
        results = review(
            path=path,
            extensions=set(ext) if ext else None,
            changed_only=changed_only,
            since_ref=since_ref,
            parallel=parallel,
            context_aware=context_aware,
            dry_run=dry_run,
            debug_prompt=debug_prompt,
            quiet=quiet,
        )

    if dry_run:
        return

    # Convert to serializable form
    raw = {k: [f.to_dict() if hasattr(f,"to_dict") else vars(f) for f in v]
           for k, v in results.items()}

    # Outputs
    if json_out:
        json_out.write_text(_json.dumps(raw, indent=2))
        console.print(f"[dim]JSON → {json_out}[/dim]")

    if html_out:
        try:
            from koda.dashboard import generate
            generate(raw, output=html_out, auto_open=False)
            console.print(f"[green]✓[/green] HTML → {html_out}")
        except Exception as exc:
            console.print(f"[yellow]⚠ HTML output failed: {exc}[/yellow]")

    if sarif_out:
        try:
            from koda.sinks.sarif import write_sarif
            write_sarif(results, sarif_out)
            console.print(f"[green]✓[/green] SARIF → {sarif_out}")
        except Exception as exc:
            console.print(f"[yellow]⚠ SARIF failed: {exc}[/yellow]")

    if store:
        try:
            from koda.store import get_store
            run_id = get_store().record_run(results)
            console.print(f"[dim]Stored run #{run_id}[/dim]")
        except Exception as exc:
            console.print(f"[dim]Store warning: {exc}[/dim]")

    if github_pr:
        try:
            from koda.github_pr import post_pr_comments, post_pr_summary
            n = post_pr_comments(results)
            post_pr_summary(results)
            console.print(f"[green]✓[/green] Posted {n} GitHub PR comments")
        except Exception as exc:
            console.print(f"[yellow]⚠ GitHub PR: {exc}[/yellow]")

    if webhook:
        try:
            from koda.sinks.webhook import send
            send(results, url=webhook)
        except Exception as exc:
            console.print(f"[yellow]⚠ Webhook: {exc}[/yellow]")

    # Exit code: 1 if any criticals
    all_findings = [f for fs in results.values() for f in fs]
    n_crit = sum(1 for f in all_findings
                 if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "critical")
    # --fail-on-warnings: exit 1 if any warnings (strict CI mode)
    n_warn = sum(1 for f in all_findings
                 if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "warning")
    if show_compliance or compliance_html:
        try:
            from koda.compliance import map_results, render_compliance_report, generate_compliance_html
            comp_report = map_results(results)
            if show_compliance:
                render_compliance_report(comp_report)
            if compliance_html:
                html = generate_compliance_html(comp_report)
                open(compliance_html,"w").write(html)
                console.print(f"[green]✓[/green] Compliance report: {compliance_html}")
        except Exception as exc:
            console.print(f"[yellow]Compliance mapping failed: {exc}[/yellow]")

    if fail_warnings and (n_crit > 0 or n_warn > 0):
        console.print(
            f"[bold red]✗ {n_crit} critical, {n_warn} warning(s) — failing (--fail-on-warnings)[/bold red]"
        )
        raise SystemExit(1)

    if use_gates:
        try:
            from koda.gates import evaluate_gates, render_gate_result
            from koda.finding import Finding
            gate_results_map = {}
            for fp, fs in results.items():
                gate_results_map[fp] = [
                    f if isinstance(f, Finding)
                    else Finding.from_dict(f) for f in fs
                ]
            gate_result = evaluate_gates(gate_results_map)
            render_gate_result(gate_result)
            if gate_result.blocked:
                raise SystemExit(1)
        except ImportError:
            console.print("[yellow]⚠ Gates config not available.[/yellow]")

    if fail_new and n_crit > 0:
        # Only fail on NEW criticals vs last stored run
        try:
            from koda.store import get_store
            st   = get_store()
            runs = st.recent_runs(limit=2)
            if len(runs) >= 2:
                diff = st.compare_runs(runs[1]["id"], runs[0]["id"])
                new_crits = [f for fp, title in diff.get("new",[])
                             for findings in results.values()
                             for f in findings
                             if f.severity == "critical" and f.title == title]
                if new_crits:
                    console.print(f"[bold red]✗ {len(new_crits)} NEW critical findings[/bold red]")
                    raise SystemExit(1)
                else:
                    console.print(f"[yellow]⚠ {n_crit} critical (all pre-existing, not failing)[/yellow]")
            else:
                raise SystemExit(1)  # No previous run to compare — fail safe
        except (ImportError, Exception):
            raise SystemExit(1)  # Fallback: fail on any critical
    elif n_crit > 0:
        raise SystemExit(1)