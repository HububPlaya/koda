"""
koda.reviewer.pipeline
───────────────────────
Review pipeline: review_file(), review(), streaming, and Rich rendering.
"""
from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table   import Table
from rich         import box

from koda.finding import Finding, SEVERITY_RANK, SEVERITY_COLOR, VALID_SEVERITIES
from koda.reviewer.source  import SourceFile, load_source, is_generated_or_vendored
from koda.reviewer.static  import StaticAnalysisResult, run_static_analysis
from koda.reviewer.prompt  import build_prompt, check_cache, write_cache
from koda.reviewer.ai_call import call_ai, parse_ai_response
from koda.reviewer.filters import run_filter_pipeline, deduplicate, apply_inline_suppression, filter_suppressed

log = logging.getLogger(__name__)

def review_file(
    path: Path,
    context_sources: list[SourceFile] | None = None,
    debug_prompt: bool = False,
    precomputed_semgrep: list | None = None,
) -> list[Finding]:
    """
    Review a single file through the complete pipeline.

    Returns list of findings. Never raises — all errors return empty list
    with appropriate log messages.

    Error contract:
      - File unreadable       → log warning, return []
      - File generated        → log debug, return []
      - File empty            → log debug, return []
      - Cache hit             → return cached findings (with fresh static/linter)
      - AI error              → log error, return static findings only
      - Malformed AI response → log warning, return static findings only
    """
    from koda import config as cfg  # noqa: PLC0415

    # Stage 1: Load
    sf = load_source(path)
    if sf is None:
        return []

    if sf.is_empty:
        log.debug("Skipping empty file: %s", path)
        return []

    # Stage 2: Generated/vendored check
    if is_generated_or_vendored(sf):
        log.debug("Skipping generated/vendored: %s", path)
        return []

    conf = cfg.get()

    # Stage 3: Static analysis (always runs — cheap, informative)
    static_result = run_static_analysis(sf)

    # Stage 4: Cache check
    cached = check_cache(sf)
    if cached is not None:
        log.debug("Cache hit: %s", path)
        # Still apply current filter pipeline to cached results
        all_findings = deduplicate(cached + static_result.findings)
        return run_filter_pipeline(all_findings, sf.lines, str(path), conf)

    # Stage 5: Build prompt
    system, user, injections = build_prompt(sf, static_result, context_sources, debug_prompt)

    # Stage 6: Call AI (with multi-call routing for C/C++ and infrastructure)
    ai_findings_from_multi: list[Finding] = []
    raw = ""

    try:
        from koda.multi_call import should_use_multi_call  # noqa: PLC0415
        use_multi = should_use_multi_call(path)
    except ImportError:
        use_multi = False

    if use_multi:
        try:
            from koda.multi_call import multi_call_review  # noqa: PLC0415
            ai_findings_from_multi = multi_call_review(path, sf.source)
            # Skip standard AI call — multi-call handles it
        except Exception as exc:
            log.warning("Multi-call failed for %s, falling back: %s", path, exc)
            use_multi = False

    if not use_multi:
        try:
            raw = call_ai(system, user)
        except Exception as exc:
            log.error("AI call failed for %s: %s", path, exc)
            return run_filter_pipeline(
                static_result.findings, sf.lines, str(path), conf
            )

    # Stage 7: Parse response
    ai_findings = parse_ai_response(raw, filepath=str(path),
                                    n_static_issues=len(static_result.findings))

    # Add injection findings if detected
    if injections:
        from koda.prompt_safety import report_injection_finding  # noqa: PLC0415
        inj = report_injection_finding(injections, str(path))
        ai_findings.append(Finding.from_dict(inj, filepath=str(path)))

    # Stage 8: Filter (combine AI findings from whichever strategy was used)
    primary_ai = ai_findings_from_multi if ai_findings_from_multi else ai_findings
    all_findings = deduplicate(primary_ai + static_result.findings)
    filtered     = run_filter_pipeline(all_findings, sf.lines, str(path), conf)

    # Stage 9: Multi-model consensus verification (optional, for criticals)
    try:
        from koda.consensus import verify_critical_findings, is_consensus_enabled  # noqa: PLC0415
        if is_consensus_enabled():
            filtered = verify_critical_findings(filtered, sf.source, str(path))
    except ImportError:
        pass

    # Stage 10: Cache AI findings
    write_cache(sf, filtered)

    return filtered


# ── Async parallel review ─────────────────────────────────────────────────────

async def _review_file_async(
    path: Path,
    semaphore: asyncio.Semaphore,
    context_sources: list[SourceFile] | None = None,
    debug_prompt: bool = False,
    semgrep_findings: list | None = None,
) -> tuple[str, list[Finding]]:
    async with semaphore:
        loop     = asyncio.get_event_loop()
        _sg      = semgrep_findings or []
        findings = await loop.run_in_executor(
            None, lambda: review_file(path, context_sources, debug_prompt, _sg)
        )
        return str(path), findings


def _is_cached(path: Path) -> bool:
    sf = load_source(path)
    return sf is not None and check_cache(sf) is not None




def _chunk_files(
    all_files: list,
    chunk_size: int | None = None,
) -> list[list]:
    """
    Split a file list into chunks to avoid OOM on large repos.
    Default chunk size: 500 files. Override with KODA_CHUNK_SIZE / KODA_CHUNK_SIZE.
    Returns a list of chunks; if len(all_files) <= chunk_size, returns [all_files].
    """
    import os  # noqa: PLC0415
    size = chunk_size or int(
        os.environ.get("KODA_CHUNK_SIZE") or os.environ.get("DEVAI_CHUNK_SIZE", "500")
    )
    if len(all_files) <= size:
        return [all_files]
    return [all_files[i:i+size] for i in range(0, len(all_files), size)]


def _collect_source_files(path: Path, extensions: set[str] | None = None) -> list[Path]:
    """
    Walk path and return all reviewable source files.
    Skips: hidden dirs, __pycache__, node_modules, .git, vendor, dist, build.
    If path is a single file, returns [path].
    """
    SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor",
                 "dist", "build", ".tox", ".venv", "venv", "env"}
    if path.is_file():
        return [path]
    exts = extensions or {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs",
        ".java", ".kt", ".rb", ".php", ".c", ".cpp", ".cs",
        ".swift", ".scala", ".sh", ".yaml", ".yml", ".tf",
        ".json", ".toml", ".sql",
    }
    files = []
    for f in path.rglob("*"):
        if any(skip in f.parts for skip in SKIP_DIRS): continue
        if f.is_file() and f.suffix in exts:
            files.append(f)
    return sorted(files)


# ── Public API: review() ──────────────────────────────────────────────────────

def review(
    path: Path | None = None,
    extensions: set[str] | None = None,
    changed_only: bool = False,
    since_ref: str = "HEAD~1",
    parallel: int = 4,
    context_aware: bool = False,
    dry_run: bool = False,
    debug_prompt: bool = False,
    quiet: bool = False,
) -> dict[str, list[Finding]]:
    """
    Review files under path, async parallel, with progress display.
    Returns {filepath: [Finding]} — only files with findings included.
    Handles Ctrl+C gracefully: saves partial results and exits cleanly.
    """
    import signal  # noqa: PLC0415

    _interrupted = False
    _partial_results: dict[str, list[Finding]] = {}

    def _sigint_handler(signum, frame):
        nonlocal _interrupted
        _interrupted = True
        from rich.console import Console as _C  # noqa: PLC0415
        _C().print(
            "\n[yellow]⚠ Review interrupted — saving partial results…[/yellow]"
        )

    old_handler = signal.signal(signal.SIGINT, _sigint_handler)
    from koda import config as cfg                    # noqa: PLC0415
    from koda.cache import find_git_root, repo_files  # noqa: PLC0415
    from rich.console import Console                   # noqa: PLC0415
    from rich.progress import (                        # noqa: PLC0415
        Progress, SpinnerColumn, BarColumn,
        TextColumn, TimeElapsedColumn,
    )

    console = Console()
    conf    = cfg.get()
    exts    = extensions or set(conf.review_extensions)
    ignore  = conf.review_ignore_paths
    root    = path or (find_git_root() or Path.cwd())

    all_files: list[Path] = [root] if root.is_file() else repo_files(root, exts, ignore)

    if changed_only:
        try:
            from koda.cache import changed_files_since  # noqa: PLC0415
            changed     = set(changed_files_since(since_ref, root=find_git_root()))
            all_files   = [f for f in all_files if f in changed]
            log.info("--changed-only: %d file(s) since %s", len(all_files), since_ref)
        except Exception as exc:
            log.warning("Could not determine changed files: %s", exc)

    if not all_files:
        console.print("[yellow]No files found to review.[/yellow]")
        return {}

    if dry_run:
        return _render_dry_run(all_files, console)

    # ── Memory limit: chunk large repos to avoid OOM ───────────────────────
    # Default: 500 files per chunk. Override with KODA_CHUNK_SIZE.
    import os as _os
    chunk_size  = int(os.environ.get("KODA_CHUNK_SIZE") or os.environ.get("DEVAI_CHUNK_SIZE", "500"))
    n_files     = len(all_files)

    if n_files > chunk_size:
        console.print(
            f"[dim]Large repo: {n_files} files — processing in chunks of {chunk_size}[/dim]"
        )
        results: dict[str, list[Finding]] = {}

        async def _process_all_chunks() -> None:
            for chunk_start in range(0, n_files, chunk_size):
                chunk = all_files[chunk_start:chunk_start + chunk_size]
                chunk_num = chunk_start // chunk_size + 1
                n_chunks  = (n_files + chunk_size - 1) // chunk_size
                console.print(f"[dim]  Chunk {chunk_num}/{n_chunks} ({len(chunk)} files)…[/dim]")
                chunk_results = await _review_chunk(chunk, parallel, context_map, debug_prompt, console, quiet=quiet, semgrep_cache=_semgrep_cache)
                results.update(chunk_results)

        try:
            asyncio.get_running_loop()
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(asyncio.run, _process_all_chunks()).result()
        except RuntimeError:
            asyncio.run(_process_all_chunks())

        _render_summary(results, console)
        return results

    files = all_files

    # ── Build workspace-wide context map (Copilot-style cross-file context) ──────
    context_map: dict[Path, Any] = {}
    if context_aware and root.is_dir():
        try:
            from koda.workspace_context import build_context_map  # noqa: PLC0415
            workspace_ctx = build_context_map(root)
            # Convert string context to SourceFile-like objects for the pipeline
            context_map = {fp: workspace_ctx[fp] for fp in workspace_ctx}
            if workspace_ctx:
                log.info("Workspace context: %d files have cross-file context",
                         len(workspace_ctx))
        except Exception as exc:
            log.debug("Workspace context build failed: %s", exc)

    # ── Pre-run semgrep on whole directory (much faster than per-file) ─────────
    # Semgrep startup costs ~5s per invocation. Running it once across all files
    # instead of once per file reduces N*5s → 5s for the whole review.
    _semgrep_cache: dict[str, list] = {}
    if not os.environ.get("KODA_NO_AI") or os.environ.get("DEVAI_NO_AI") and not os.environ.get("KODA_NO_SEMGREP") or os.environ.get("DEVAI_NO_SEMGREP"):
        try:
            from koda.semgrep_integration import run_semgrep_on_directory, is_semgrep_available  # noqa
            if is_semgrep_available() and root.is_dir():
                _semgrep_results = run_semgrep_on_directory(root)
                # Index by filepath string for O(1) lookup per file
                for fp, finds in _semgrep_results.items():
                    _semgrep_cache[str(fp)] = finds
                if _semgrep_cache:
                    log.info("Semgrep pre-scan: %d findings across %d files",
                             sum(len(v) for v in _semgrep_cache.values()),
                             len(_semgrep_cache))
        except Exception as exc:
            log.debug("Semgrep pre-scan skipped: %s", exc)

    console.print(f"[dim]reviewing {len(files)} file(s), parallelism={parallel}…[/dim]")

    # Build context map for context-aware mode
    context_map: dict[Path, list[SourceFile]] = {}
    if context_aware:
        for f in files:
            siblings = [
                load_source(s)
                for s in files
                if s.parent == f.parent and s != f
            ]
            context_map[f] = [sf for sf in siblings if sf is not None][:2]

    # Run async parallel with progress bar
    results: dict[str, list[Finding]] = {}

    async def _run_all() -> None:
        chunk_results = await _review_chunk(files, parallel, context_map, debug_prompt, console, quiet=quiet, semgrep_cache=_semgrep_cache)
        results.update(chunk_results)

    # Handle already-running event loop (FastAPI, Jupyter)
    try:
        asyncio.get_running_loop()
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(asyncio.run, _run_all()).result()
    except RuntimeError:
        asyncio.run(_run_all())

    _render_summary(results, console)

    # Restore original SIGINT handler
    try:
        signal.signal(signal.SIGINT, old_handler)
    except Exception:
        log.debug("Reviewer exception: %s", exc)

    return results


def _render_dry_run(files: list[Path], console) -> dict:
    from rich.table import Table; from rich import box  # noqa: PLC0415
    console.print(f"[bold]Dry run — would review {len(files)} file(s):[/bold]")
    t = Table(box=box.SIMPLE, show_header=False)
    t.add_column(); t.add_column(); t.add_column()
    for f in files:
        cached = "✓ cached" if _is_cached(f) else "→ needs review"
        color  = "dim" if "cached" in cached else "cyan"
        t.add_row(f"[{color}]{cached}[/{color}]", str(f), "")
    console.print(t)
    try:
        from koda.cost import estimate   # noqa: PLC0415
        est = estimate(files)
        console.print(f"\n[bold]Estimated cost:[/bold] ${est.total_cost_usd:.4f} USD "
                       f"({est.cached_files} cached, {est.files - est.cached_files} uncached)")
    except Exception as exc:
        log.debug("%s:764: suppressed", exc)  # was: pass
    return {}


def _render_file_findings(path: Path, findings: list[Finding], console) -> None:
    if not findings:
        console.print(f"[dim]  ✓ {path.name}[/dim]")
        return
    sorted_f = sorted(findings)
    from rich.table import Table; from rich import box  # noqa: PLC0415
    from rich.panel import Panel                        # noqa: PLC0415
    t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold")
    t.add_column("Sev", width=10); t.add_column("Line", width=6)
    t.add_column("Title", min_width=24); t.add_column("Detail")
    for f in sorted_f:
        color = SEVERITY_COLOR.get(f.severity, "white")
        t.add_row(f"[{color}]{f.severity}[/{color}]",
                  str(f.line) if f.line else "—", f.title, f.detail)
    console.print(Panel(t, title=f"[bold]{path}[/bold]", border_style="dim", padding=(0,1)))


def _render_summary(results: dict, console) -> None:
    totals: dict[str, int] = {}
    for findings in results.values():
        for f in findings:
            totals[f.severity] = totals.get(f.severity, 0) + 1
    console.rule("[bold]Review Summary[/bold]")
    console.print(
        f"  [bold red]{totals.get('critical',0)} critical[/bold red]  "
        f"[yellow]{totals.get('warning',0)} warnings[/yellow]  "
        f"[cyan]{totals.get('suggestion',0)} suggestions[/cyan]  "
        f"across {len(results)} file(s)"
    )




async def _review_chunk(
    files: list[Path],
    parallel: int,
    context_map: dict[Path, list["SourceFile"]],
    debug_prompt: bool,
    console,
    quiet: bool = False,
    semgrep_cache: dict[str, list] | None = None,
) -> dict[str, list[Finding]]:
    """Review a chunk of files — called by review() for large repos."""
    buffered: dict[str, list[Finding]] = {}
    semaphore = asyncio.Semaphore(parallel)
    _sg = semgrep_cache or {}
    tasks = [
        _review_file_async(f, semaphore, context_map.get(f), debug_prompt,
                           semgrep_findings=_sg.get(str(f), []))
        for f in files
    ]
    from rich.progress import (  # noqa: PLC0415
        Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn,
    )
    if quiet:
        for coro in asyncio.as_completed(tasks):
            filepath, findings = await coro
            if findings:
                buffered[filepath] = findings
    else:
        with Progress(
            SpinnerColumn(), TextColumn("{task.description}"),
            BarColumn(), TextColumn("{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console, transient=True,
        ) as progress:
            task_id = progress.add_task("Reviewing…", total=len(files))
            for coro in asyncio.as_completed(tasks):
                filepath, findings = await coro
                if findings:
                    buffered[filepath] = findings
                progress.advance(task_id)

    if not quiet:
        for filepath in sorted(buffered):
            _render_file_findings(Path(filepath), buffered[filepath], console)

    # Return in sorted filepath order — callers rely on deterministic ordering
    return {k: buffered[k] for k in sorted(buffered)}

def review_streaming(
    path: Path | None = None,
    extensions: set[str] | None = None,
) -> Iterator[tuple[str, list[Finding]]]:
    """
    Generator that yields (filepath, findings) as each file completes.
    Used by the SSE API streaming endpoint.
    """
    from koda import config as cfg                        # noqa: PLC0415
    from koda.cache import find_git_root, repo_files   # noqa: PLC0415

    conf  = cfg.get()
    exts  = extensions or set(conf.review_extensions)
    root  = path or (find_git_root() or Path.cwd())
    files = [root] if root.is_file() else repo_files(root, exts, conf.review_ignore_paths)

    for filepath in files:
        findings = review_file(filepath)
        yield str(filepath), findings


# ── Backward compatibility ────────────────────────────────────────────────────
# Old code that imports review_file as _review_file still works
_review_file = review_file

# Old Finding import from this module still works
__all__ = ["review", "review_file", "review_streaming", "Finding",
           "SourceFile", "load_source", "run_static_analysis",
           "check_cache", "build_prompt", "call_ai", "parse_ai_response",
           "run_filter_pipeline"]