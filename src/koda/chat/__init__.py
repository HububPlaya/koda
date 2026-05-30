"""
koda.chat
─────────
koda interactive chat interface.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.chat
──────────
Interactive conversational mode with session persistence.

    koda chat                # new session
    koda chat ./src          # with codebase context
    koda chat --resume       # continue last session
    koda chat --resume abc12 # continue specific session ID
"""

import json
import os
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Prompt

console = Console()

SESSIONS_DIR = Path(".koda_store") / "chat_sessions"

SYSTEM = """\
You are koda, an expert AI code assistant embedded in a developer's terminal.
You have access to the codebase context provided and the history of findings from previous reviews.

Be conversational, direct, and practical. When asked about specific files or findings,
reference them precisely. When suggesting fixes, show actual code. When asked about
priorities, give a concrete ordered list with reasoning.

Keep responses concise unless the user asks for detail.
"""


def _list_sessions() -> list[dict]:
    """List all saved chat sessions."""
    if not SESSIONS_DIR.exists():
        return []
    sessions = []
    for f in sorted(SESSIONS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(f.read_text())
            sessions.append({
                "id":       f.stem,
                "ts":       data.get("ts", ""),
                "turns":    len(data.get("history", [])),
                "preview":  data.get("history", [{}])[0].get("content", "")[:60] if data.get("history") else "",
            })
        except Exception as exc:
            log.debug("Suppressed at __init__.py:55: %s", exc)
    return sessions


def _load_session(session_id: str) -> tuple[list[dict], str]:
    """Load a saved session. Returns (history, session_id)."""
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    path = SESSIONS_DIR / f"{session_id}.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            return data.get("history", []), session_id
        except Exception as exc:
            log.debug("Suppressed at __init__.py:68: %s", exc)
    return [], session_id


def _save_session(session_id: str, history: list[dict]) -> None:
    """Save session to disk."""
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    path = SESSIONS_DIR / f"{session_id}.json"
    path.write_text(json.dumps({
        "session_id": session_id,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "history": history,
    }, indent=2))


def _build_context(path: Path | None) -> str:
    """Build codebase context for the chat session."""
    parts: list[str] = []

    try:
        from koda.store import get_store
        store = get_store()
        runs  = store.recent_runs(limit=1)
        if runs:
            run_id   = runs[0]["id"]
            findings = store.run_findings(run_id)
            worst    = store.worst_files(limit=5)

            parts.append(f"Recent review run (#{run_id}):")
            parts.append(f"  {runs[0]['n_critical']} critical, {runs[0]['n_warning']} warnings, "
                         f"{runs[0]['file_count']} files")
            parts.append("")

            if worst:
                parts.append("Worst files by critical findings:")
                for w in worst[:5]:
                    parts.append(f"  {w['filepath']}: {w['n_critical']} critical")
                parts.append("")

            if findings:
                parts.append("Recent findings (sample):")
                for f in findings[:10]:
                    parts.append(f"  [{f['severity']}] {f['filepath']}:{f['line'] or '?'} — {f['title']}")
    except Exception as exc:
        log.debug("Suppressed at __init__.py:112: %s", exc)

    if path and path.is_file():
        try:
            source = path.read_text(errors="replace")[:3000]
            parts.append(f"\nFile being discussed: {path}")
            parts.append(f"```\n{source}\n```")
        except OSError:
            pass
    elif path and path.is_dir():
        try:
            from koda.cache import repo_files, find_git_root
            from koda import config as cfg
            conf  = cfg.get()
            exts  = set(conf.review_extensions)
            files = repo_files(path, exts, conf.review_ignore_paths)[:20]
            parts.append(f"\nCodebase at {path} ({len(files)} tracked files):")
            for f in files:
                parts.append(f"  {f.relative_to(path) if f.is_relative_to(path) else f}")
        except Exception as exc:
            log.debug("Suppressed at __init__.py:132: %s", exc)

    return "\n".join(parts)


def _new_session_id() -> str:
    import hashlib
    return hashlib.md5(str(time.time()).encode()).hexdigest()[:8]


def chat(
    path: Path | None = None,
    resume: str | None = None,
) -> None:
    """Start or resume an interactive chat session."""
    from koda.ai import ask

    # Session management
    if resume == "last" or resume == "":
        sessions = _list_sessions()
        if sessions:
            session_id = sessions[0]["id"]
            console.print(f"[dim]Resuming session {session_id}[/dim]")
        else:
            console.print("[dim]No previous sessions found. Starting new session.[/dim]")
            session_id = _new_session_id()
    elif resume:
        session_id = resume
    else:
        session_id = _new_session_id()

    history, _ = _load_session(session_id)

    context = _build_context(path)
    system  = SYSTEM
    if context:
        system += f"\n\nCodebase context:\n{context}"

    console.print()
    title = f"[bold]koda chat[/bold] · session {session_id}"
    if history:
        title += f" · {len(history)} previous messages"
    console.print(Panel(
        title + "\n[dim]Type 'exit' to quit · '/sessions' to list · '/clear' to reset[/dim]",
        border_style="cyan",
    ))
    if path:
        console.print(f"[dim]Context: {path}[/dim]")
    console.print()

    # Show last exchange on resume
    if history:
        last_user = next((m["content"] for m in reversed(history) if m["role"] == "user"), None)
        last_ai   = next((m["content"] for m in reversed(history) if m["role"] == "assistant"), None)
        if last_user and last_ai:
            console.print(f"[dim]Last exchange:[/dim]")
            console.print(f"[bold cyan]you:[/bold cyan] {last_user[:80]}…")
            console.print(f"[dim]koda: {last_ai[:80]}…[/dim]")
            console.print()

    while True:
        try:
            user_input = Prompt.ask("[bold cyan]you[/bold cyan]").strip()
        except (KeyboardInterrupt, EOFError):
            _save_session(session_id, history)
            console.print(f"\n[dim]Session saved (ID: {session_id}). Resume with: koda chat --resume {session_id}[/dim]")
            break

        if not user_input:
            continue

        # Special commands
        if user_input.lower() in ("exit", "quit", "q"):
            _save_session(session_id, history)
            console.print(f"[dim]Session saved. Resume with: koda chat --resume {session_id}[/dim]")
            break

        if user_input in ("/help", "/?", "help"):
            help_text = (
                "[bold]koda chat commands:[/bold]\n\n"
                "  [cyan]/help[/cyan]        Show this help\n"
                "  [cyan]/sessions[/cyan]    List saved sessions\n"
                "  [cyan]/clear[/cyan]       Clear conversation history\n"
                "  [cyan]/save[/cyan]        Save session now\n"
                "  [cyan]/budget[/cyan]      Show token budget status\n"
                "  [cyan]/context[/cyan]     Show loaded codebase context\n"
                f"  [cyan]exit[/cyan]         Exit (saves session)\n\n"
                f"[dim]Session ID: {session_id}[/dim]"
            )
            console.print(Panel(help_text, title="[bold]Help[/bold]", border_style="dim"))
            continue

        if user_input == "/budget":
            from koda.budget import get_guard
            get_guard().render_status()
            continue

        if user_input == "/context":
            console.print(Panel(
                context[:500] + ("..." if len(context) > 500 else ""),
                title="[bold]Loaded Context[/bold]", border_style="dim",
            ))
            continue

        if user_input == "/sessions":
            sessions = _list_sessions()
            if sessions:
                for s in sessions[:5]:
                    console.print(f"  {s['id']}  {s['ts']}  ({s['turns']} turns)  {s['preview'][:50]}")
            else:
                console.print("[dim]No saved sessions.[/dim]")
            continue

        if user_input == "/clear":
            history = []
            console.print("[dim]Session history cleared.[/dim]")
            continue

        if user_input == "/save":
            _save_session(session_id, history)
            console.print(f"[dim]Saved. ID: {session_id}[/dim]")
            continue

        history.append({"role": "user", "content": user_input})

        # Multi-turn prompt
        conversation = "\n\n".join(
            f"{'User' if m['role'] == 'user' else 'koda'}: {m['content']}"
            for m in history[-10:]
        )

        full_prompt = f"Conversation:\n{conversation}\n\nRespond to the last user message."

        try:
            response = ask(system, full_prompt, max_tokens=1024)
        except Exception as exc:
            # Error message with "what to do"
            console.print(f"[red]Error: {exc}[/red]")
            console.print("[dim]What to do: Check your ANTHROPIC_API_KEY is set correctly, or try --backend ollama for local inference.[/dim]")
            history.pop()
            continue

        history.append({"role": "assistant", "content": response})
        _save_session(session_id, history)

        console.print()
        console.print(Panel(
            Markdown(response),
            title="[bold]koda[/bold]",
            border_style="dim",
            padding=(0, 1),
        ))
        console.print()