"""
koda.streaming
───────────────
Streaming wrappers that print tokens as they arrive rather than
waiting for the full response. Drop-in replacement for ask().

Usage:
    from koda.streaming import stream

    stream(system="You are...", user="Review this...", title="Reviewing")
"""

from __future__ import annotations

import os
from typing import Iterator

from rich.console import Console
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel

console = Console()


def _stream_anthropic(system: str, user: str, max_tokens: int) -> Iterator[str]:
    import anthropic
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    model = os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "claude-sonnet-4-20250514")
    client = anthropic.Anthropic(api_key=api_key)

    with client.messages.stream(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
    ) as s:
        for text in s.text_stream:
            yield text


def _stream_openai(system: str, user: str, max_tokens: int) -> Iterator[str]:
    from openai import OpenAI
    model = os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "gpt-4o")
    client = OpenAI()
    stream = client.chat.completions.create(
        model=model,
        max_tokens=max_tokens,
        stream=True,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    )
    for chunk in stream:
        delta = chunk.choices[0].delta.content or ""
        if delta:
            yield delta


def _stream_ollama(system: str, user: str, max_tokens: int) -> Iterator[str]:
    import json
    import urllib.request

    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    model = os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "llama3")

    payload = json.dumps({
        "model": model,
        "stream": True,
        "options": {"num_predict": max_tokens},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode()

    req = urllib.request.Request(
        f"{host}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        for line in resp:
            if line.strip():
                data = json.loads(line)
                token = data.get("message", {}).get("content", "")
                if token:
                    yield token


def stream(
    system: str,
    user: str,
    max_tokens: int = 2048,
    title: str = "koda",
    border_style: str = "cyan",
) -> str:
    """
    Stream a response token-by-token, rendering live markdown in the terminal.
    Returns the complete response string when done.
    """
    backend = os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic").lower()

    # Harness / test mode — fall back to regular ask()
    if backend == "harness":
        from koda.ai import ask
        result = ask(system, user, max_tokens)
        console.print(Panel(Markdown(result), title=title, border_style=border_style))
        return result

    generators = {
        "anthropic": _stream_anthropic,
        "claude":    _stream_anthropic,
        "openai":    _stream_openai,
        "chatgpt":   _stream_openai,
        "ollama":    _stream_ollama,
        "local":     _stream_ollama,
    }

    gen_fn = generators.get(backend)
    if gen_fn is None:
        # Unknown backend — fall back to regular ask()
        from koda.ai import ask
        result = ask(system, user, max_tokens)
        console.print(Panel(Markdown(result), title=title, border_style=border_style))
        return result

    accumulated = ""
    with Live(
        Panel(Markdown("▌"), title=title, border_style=border_style),
        refresh_per_second=15,
        console=console,
    ) as live:
        for token in gen_fn(system, user, max_tokens):
            accumulated += token
            live.update(Panel(Markdown(accumulated + "▌"), title=title, border_style=border_style))

    console.print(Panel(Markdown(accumulated), title=title, border_style=border_style))
    return accumulated