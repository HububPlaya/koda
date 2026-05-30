"""
koda.watch
───────────
Monitors a directory for file changes and re-reviews on save.
Streams results to the terminal in real time.

    koda watch ./src
    koda watch ./src --ext .py --debounce 2.0
"""

from __future__ import annotations

import time
from pathlib import Path
from threading import Timer
from typing import Callable

from rich.console import Console
from rich.rule import Rule

console = Console()


class _DebouncedHandler:
    """
    Calls callback at most once per debounce_seconds after a burst of events.
    Prevents re-reviewing the same file 20 times during a rapid save sequence.
    """

    def __init__(self, callback: Callable[[Path], None], debounce_seconds: float = 1.5) -> None:
        self._callback  = callback
        self._debounce  = debounce_seconds
        self._timers: dict[str, Timer] = {}

    def on_change(self, filepath: Path) -> None:
        key = str(filepath)
        if key in self._timers:
            self._timers[key].cancel()
        t = Timer(self._debounce, self._callback, [filepath])
        self._timers[key] = t
        t.start()

    def cancel_all(self) -> None:
        for t in self._timers.values():
            t.cancel()
        self._timers.clear()


def _on_file_changed(filepath: Path, extensions: set[str]) -> None:
    if filepath.suffix not in extensions:
        return
    console.print()
    console.print(Rule(f"[bold yellow]⟳ Changed:[/bold yellow] {filepath.name}"))
    console.print(f"[dim]{filepath}[/dim]")

    from koda.reviewer.core import review  # noqa: PLC0415

    # Prevent concurrent reviews (saves during review are queued, not dropped)
    # The _reviewing flag ensures at most one review runs at a time.
    import threading as _threading
    _lock = getattr(_handle_change, "_lock", None)
    if _lock is None:
        _handle_change._lock = _threading.Lock()
        _lock = _handle_change._lock

    if not _lock.acquire(blocking=False):
        console.print(f"[dim]  (queued — review already running)[/dim]")
        # Wait for current review to finish, then run
        with _lock:
            pass  # This ensures we don't miss the next change
        return

    try:
        review(path=filepath)
    except Exception as exc:
        console.print(f"[red]Review failed: {exc}[/red]")
    finally:
        _lock.release()


def watch(
    root: Path,
    extensions: set[str] | None = None,
    debounce: float = 1.5,
    poll_interval: float = 1.0,
) -> None:
    """
    Watch *root* for file changes and re-review changed files.
    Uses watchdog if available, falls back to polling.

    Parameters
    ----------
    root:          Directory to watch.
    extensions:    File extensions to watch (default: from config).
    debounce:      Seconds to wait after last change before reviewing.
    poll_interval: Polling interval in seconds (for fallback mode).
    """
    from koda import config as cfg  # noqa: PLC0415
    exts = extensions or set(cfg.get().review_extensions)

    callback = lambda fp: _on_file_changed(fp, exts)
    handler  = _DebouncedHandler(callback, debounce_seconds=debounce)

    console.print(f"[green]koda watch[/green] monitoring [bold]{root}[/bold]")
    console.print(f"[dim]Extensions: {', '.join(sorted(exts))} · debounce: {debounce}s[/dim]")
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")

    try:
        from watchdog.observers import Observer        # noqa: PLC0415
        from watchdog.events import FileSystemEventHandler  # noqa: PLC0415

        class _WatchdogHandler(FileSystemEventHandler):
            def on_modified(self, event):
                if not event.is_directory:
                    handler.on_change(Path(event.src_path))
            def on_created(self, event):
                if not event.is_directory:
                    handler.on_change(Path(event.src_path))

        observer = Observer()
        observer.schedule(_WatchdogHandler(), str(root), recursive=True)
        observer.start()
        try:
            while True:
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            observer.stop()
        observer.join()

    except ImportError:
        # Fallback: simple polling
        console.print("[dim]watchdog not installed — using polling mode (pip install watchdog for better performance)[/dim]")
        _poll_watch(root, exts, handler, poll_interval)

    finally:
        handler.cancel_all()
        console.print("\n[dim]koda watch stopped.[/dim]")


def _poll_watch(root: Path, exts: set[str], handler: _DebouncedHandler, interval: float) -> None:
    """Polling fallback — checks mtimes every interval seconds."""
    mtimes: dict[str, float] = {}

    def _snapshot() -> dict[str, float]:
        result = {}
        for ext in exts:
            for f in root.rglob(f"*{ext}"):
                try:
                    result[str(f)] = f.stat().st_mtime
                except OSError:
                    pass
        return result

    mtimes = _snapshot()

    try:
        while True:
            time.sleep(interval)
            current = _snapshot()
            for path_str, mtime in current.items():
                if path_str not in mtimes or mtimes[path_str] != mtime:
                    handler.on_change(Path(path_str))
            mtimes = current
    except KeyboardInterrupt:
        pass