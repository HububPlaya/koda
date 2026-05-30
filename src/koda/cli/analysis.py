"""koda.cli.analysis — Profile, queries, explain, diff, test-gen, docs."""
from koda.cli.main import main, _configure_backend, console
from pathlib import Path
import click


@main.command("profile")
@click.argument("script", type=click.Path(exists=True, path_type=Path))
@click.option("--top", default=15, show_default=True)
@click.option("--memory", is_flag=True, default=False)
@click.option("--flamegraph", type=click.Path(path_type=Path), default=None)
@click.pass_context
def cmd_profile(ctx, script, top, memory, flamegraph) -> None:
    """Profile a Python script and get AI optimisation suggestions."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.profiler.core import profile_script
    profile_script(script, top_n=top, memory=memory, flamegraph=flamegraph)


@main.command("queries")
@click.argument("script", type=click.Path(exists=True, path_type=Path))
@click.pass_context
def cmd_queries(ctx, script) -> None:
    """Analyze database queries for N+1 and slow patterns."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.query_analyzer.core import analyze_script
    analyze_script(script)


@main.command("explain")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--function", "-f", default=None)
@click.pass_context
def cmd_explain(ctx, path, function) -> None:
    """Explain a file or function in plain English."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.explainer import explain_file, explain_overview
    p = Path(path)
    result = explain_overview(p) if p.is_dir() else explain_file(p, function=function)
    console.print(result)


@main.command("diff")
@click.option("--from-ref",  default="main")
@click.option("--to-ref",    default="HEAD")
@click.option("--stdin", "from_stdin", is_flag=True, default=False,
              help="Read diff from stdin: git diff | koda diff --stdin")
@click.option("--review",    is_flag=True, default=False,
              help="Review the diff for issues instead of generating PR description.")
@click.pass_context
def cmd_diff(ctx, from_ref, to_ref, from_stdin, review) -> None:
    """Generate a PR description from git diff, or review changed lines.

    \b
    Examples:
      koda diff                          # PR description from HEAD vs main
      git diff | koda diff --stdin       # PR description from piped diff
      koda diff --review --stdin         # Review piped diff for issues
      koda diff --from-ref v1.0          # Compare against a tag
    """
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])

    if from_stdin:
        import sys
        diff_text = sys.stdin.read()
        if not diff_text.strip():
            console.print("[yellow]No diff received on stdin.[/yellow]")
            return
    else:
        import subprocess as _sp
        diff_text = _sp.run(
            ["git", "diff", from_ref, to_ref],
            capture_output=True, text=True,
        ).stdout

    if review:
        from koda.diff_review import review_diff_text
        findings = review_diff_text(diff_text)
        if findings:
            for f in sorted(findings):
                color = {"critical": "bold red", "warning": "yellow"}.get(
                    f.severity if hasattr(f,"severity") else f.get("severity",""), "cyan"
                )
                title = f.title if hasattr(f,"title") else f.get("title","")
                detail = f.detail if hasattr(f,"detail") else f.get("detail","")
                console.print(f"[{color}]{f.severity if hasattr(f,'severity') else f.get('severity','')}[/{color}]  {title}: {detail}")
        else:
            console.print("[green]✓ No issues in diff.[/green]")
    else:
        from koda.diff import generate_pr_description_from_text
        console.print(generate_pr_description_from_text(diff_text))


@main.command("test-gen")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.pass_context
def cmd_testgen(ctx, path) -> None:
    """Generate pytest tests for a file."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.testgen import generate_tests
    console.print(generate_tests(Path(path)))


@main.command("docs")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.pass_context
def cmd_docs(ctx, path) -> None:
    """Generate docstrings for a file."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.docgen import generate_docs
    console.print(generate_docs(Path(path)))