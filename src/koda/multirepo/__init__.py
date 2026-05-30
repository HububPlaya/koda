"""
koda.multirepo
──────────────
Multi-repository review coordination.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.multirepo
───────────────
Review multiple repositories and aggregate results.

    koda multirepo scan ./repos/          # scan all git repos under a dir
    koda multirepo scan repo1 repo2 repo3  # specific paths
    koda multirepo schedule --daily 2am    # nightly scheduled runs

Aggregated results show cross-repo trends, worst files org-wide,
and persistent findings that exist in multiple repos.
"""


import json
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich import box

console = Console()


@dataclass
class RepoResult:
    path: str
    name: str
    n_critical: int
    n_warning: int
    n_suggestion: int
    files_scanned: int
    findings: dict[str, list[Any]] = field(default_factory=dict)
    error: str = ""


@dataclass
class MultiRepoResults:
    repos: list[RepoResult]

    @property
    def total_critical(self) -> int:
        return sum(r.n_critical for r in self.repos)

    @property
    def total_warning(self) -> int:
        return sum(r.n_warning for r in self.repos)

    @property
    def worst_repos(self) -> list[RepoResult]:
        return sorted(self.repos, key=lambda r: r.n_critical, reverse=True)

    def render(self) -> None:
        t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold",
                  title="Multi-Repo Review Summary")
        t.add_column("Repo")
        t.add_column("Critical", justify="right", style="bold red")
        t.add_column("Warning",  justify="right", style="yellow")
        t.add_column("Files",    justify="right")
        t.add_column("Status")

        for r in self.worst_repos:
            status = "[red]✗ errors[/red]" if r.error else "[green]✓[/green]"
            t.add_row(r.name, str(r.n_critical), str(r.n_warning),
                      str(r.files_scanned), status)

        console.print(t)
        console.print(f"\n[bold red]{self.total_critical} total critical[/bold red]  "
                      f"[yellow]{self.total_warning} total warnings[/yellow]  "
                      f"across {len(self.repos)} repositories")


def _find_git_repos(root: Path) -> list[Path]:
    """Find all git repositories under root."""
    repos = []
    for item in sorted(root.iterdir()):
        if item.is_dir() and (item / ".git").exists():
            repos.append(item)
    return repos


def _review_repo(repo_path: Path, backend: str | None, model: str | None) -> RepoResult:
    """Review a single repository. Always returns a result, never raises.

    Each thread gets its own AIContext — no shared os.environ mutation
    (which was a race condition when running parallel repos).
    """
    # Use request-scoped context to avoid env var races between threads
    try:
        from koda.context import AIContext, _current_context  # noqa: PLC0415
        ctx = AIContext(
            backend=backend or "anthropic",
            model=model or None,
        )
        _current_context.set(ctx)
    except ImportError:
        # Fallback: set env vars (legacy, may race in parallel mode)
        import os
        if backend:
            os.environ["KODA_BACKEND"] = backend
        if model:
            os.environ["KODA_MODEL"] = model

    name = repo_path.name
    console.print(f"[dim]  Scanning {name}…[/dim]")

    try:
        from koda.reviewer.core import review
        from koda import config as cfg
        cfg.reset()  # fresh config per repo

        results = review(path=repo_path)
        all_f   = [f for fs in results.values() for f in fs]
        sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")

        return RepoResult(
            path=str(repo_path),
            name=name,
            n_critical=sum(1 for f in all_f if sev(f)=="critical"),
            n_warning=sum(1 for f in all_f if sev(f)=="warning"),
            n_suggestion=sum(1 for f in all_f if sev(f)=="suggestion"),
            files_scanned=len(results),
            findings=results,
        )
    except Exception as exc:
        return RepoResult(
            path=str(repo_path), name=name,
            n_critical=0, n_warning=0, n_suggestion=0, files_scanned=0,
            error=str(exc),
        )


def scan(
    paths: list[str | Path],
    parallel_repos: int = 2,
    backend: str | None = None,
    model: str | None = None,
) -> MultiRepoResults:
    """
    Scan multiple repositories in parallel.

    Parameters
    ----------
    paths:          List of repo paths or a single directory containing repos.
    parallel_repos: Concurrent repos to review (default 2 — each uses its own API calls).
    """
    # Resolve paths
    resolved: list[Path] = []
    for p in paths:
        pp = Path(p)
        if not pp.exists():
            console.print(f"[yellow]⚠ {p} not found, skipping[/yellow]")
            continue
        if pp.is_dir() and not (pp / ".git").exists():
            # Directory of repos
            resolved.extend(_find_git_repos(pp))
        else:
            resolved.append(pp)

    if not resolved:
        console.print("[yellow]No repositories found.[/yellow]")
        return MultiRepoResults(repos=[])

    console.print(f"[bold]Multi-repo scan[/bold] — {len(resolved)} repositories, "
                  f"parallel={parallel_repos}")

    # Parallel execution using threading (each repo is independent)
    results: list[RepoResult] = [None] * len(resolved)  # type: ignore[list-item]
    semaphore = threading.Semaphore(parallel_repos)

    def _worker(i: int, path: Path) -> None:
        with semaphore:
            results[i] = _review_repo(path, backend, model)

    threads = [
        threading.Thread(target=_worker, args=(i, p))
        for i, p in enumerate(resolved)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    mr = MultiRepoResults(repos=results)
    mr.render()

    # Store aggregated results
    try:
        from koda.store import get_store
        store = get_store()
        for repo_result in results:
            if repo_result.findings:
                store.record_run(
                    repo_result.findings,
                    meta={"repo": repo_result.name, "multi_repo": True},
                )
    except Exception as exc:
        log.debug("Suppressed at __init__.py:204: %s", exc)

    return mr


# ── Scheduler ─────────────────────────────────────────────────────────────────

class Scheduler:
    """
    Runs koda review on a schedule and stores results.

        scheduler = Scheduler()
        scheduler.add_daily("./src", at="02:00")
        scheduler.add_weekly("./", at="Sunday 03:00")
        scheduler.run_forever()

    Or via CLI:
        koda schedule --daily 02:00 --path ./src
    """

    def __init__(self) -> None:
        self._jobs: list[dict] = []
        self._running = False

    def add_daily(
        self,
        path: str = ".",
        at: str = "02:00",
        backend: str | None = None,
        model: str | None = None,
    ) -> "Scheduler":
        self._jobs.append({
            "type": "daily", "path": path, "at": at,
            "backend": backend, "model": model,
        })
        return self

    def add_weekly(
        self,
        path: str = ".",
        day: str = "sunday",
        at: str = "03:00",
        backend: str | None = None,
        model: str | None = None,
    ) -> "Scheduler":
        self._jobs.append({
            "type": "weekly", "path": path, "day": day, "at": at,
            "backend": backend, "model": model,
        })
        return self

    def _run_review(self, job: dict) -> None:
        import os
        console.print(f"[dim]⏰ Scheduled review: {job['path']}[/dim]")
        if job.get("backend"):
            os.environ["KODA_BACKEND"] = job["backend"]
        if job.get("model"):
            os.environ["KODA_MODEL"] = job["model"]
        try:
            from koda.reviewer.core import review
            from koda.store import get_store
            results = review(path=Path(job["path"]))
            get_store().record_run(results, meta={"scheduled": True})
            all_f = [f for fs in results.values() for f in fs]
            n_crit = sum(1 for f in all_f if f.severity == "critical")
            console.print(f"[green]✓[/green] Scheduled review done: {n_crit} criticals")

            # Webhook notification
            webhook = os.environ.get("KODA_WEBHOOK_URL") or os.environ.get("DEVAI_WEBHOOK_URL")
            if webhook:
                from koda.sinks.webhook import send
                send(results, url=webhook)
        except Exception as exc:
            console.print(f"[red]✗ Scheduled review failed: {exc}[/red]")

    def run_forever(self) -> None:
        """Block and run scheduled jobs."""
        try:
            import schedule as _schedule
        except ImportError:
            raise RuntimeError("Scheduler requires: pip install schedule")

        for job in self._jobs:
            fn = lambda j=job: self._run_review(j)
            if job["type"] == "daily":
                _schedule.every().day.at(job["at"]).do(fn)
                console.print(f"[dim]Scheduled daily at {job['at']}: {job['path']}[/dim]")
            elif job["type"] == "weekly":
                day_fn = getattr(_schedule.every(), job.get("day", "sunday"))
                day_fn.at(job["at"]).do(fn)
                console.print(f"[dim]Scheduled weekly on {job.get('day','sunday')} at {job['at']}: {job['path']}[/dim]")

        self._running = True
        console.print("[green]Scheduler running. Press Ctrl-C to stop.[/green]")
        try:
            while self._running:
                _schedule.run_pending()
                time.sleep(30)
        except KeyboardInterrupt:
            self._running = False
            console.print("\n[dim]Scheduler stopped.[/dim]")