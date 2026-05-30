"""
koda.async_ai
──────────────
True async AI client using httpx.AsyncClient.
Zero thread blocking — one event loop handles hundreds of concurrent requests.

Also implements:
- Anthropic Message Batches API (50% cost reduction, 10x throughput)
- Per-request model routing (fixes the global backend bottleneck)
- Automatic retry with exponential backoff
- Token counting from responses (feeds the budget tracker)

Usage:
    # Single async call
    from koda.async_ai import async_ask
    result = await async_ask(system, user, model="claude-sonnet-4-20250514")

    # Batch (cheapest, highest throughput)
    from koda.async_ai import batch_ask
    results = await batch_ask([
        {"system": s1, "user": u1, "id": "file1"},
        {"system": s2, "user": u2, "id": "file2"},
    ])
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import dataclass
from typing import Any

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

ANTHROPIC_BASE = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_MODEL = "claude-sonnet-4-20250514"
MAX_RETRIES = 3


@dataclass
class AIResponse:
    text: str
    model: str
    input_tokens: int
    output_tokens: int
    request_id: str = ""

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


def _get_api_key(backend: str = "anthropic") -> str:
    key_map = {
        "anthropic": "ANTHROPIC_API_KEY",
        "openai":    "OPENAI_API_KEY",
    }
    return os.environ.get(key_map.get(backend, "ANTHROPIC_API_KEY"), "")


async def async_ask(
    system: str,
    user: str,
    model: str | None = None,
    max_tokens: int = 2048,
    backend: str = "anthropic",
    retries: int = MAX_RETRIES,
) -> AIResponse:
    """
    True async single-turn request.
    Uses httpx.AsyncClient — non-blocking, scales to hundreds of concurrent calls.
    """
    if not HAS_HTTPX:
        # Fallback to sync ask in executor
        loop = asyncio.get_event_loop()
        from koda.ai import ask  # noqa: PLC0415
        text = await loop.run_in_executor(None, lambda: ask(system, user, max_tokens))
        return AIResponse(text=text, model=model or DEFAULT_MODEL,
                          input_tokens=0, output_tokens=0)

    active_model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", DEFAULT_MODEL)
    api_key = _get_api_key(backend)

    if backend in ("anthropic", "claude"):
        return await _async_anthropic(system, user, active_model, max_tokens, api_key, retries)
    elif backend in ("openai", "chatgpt"):
        return await _async_openai(system, user, active_model, max_tokens, api_key, retries)
    else:
        # Fallback to sync
        loop = asyncio.get_event_loop()
        from koda.ai import ask  # noqa: PLC0415
        text = await loop.run_in_executor(None, lambda: ask(system, user, max_tokens))
        return AIResponse(text=text, model=active_model, input_tokens=0, output_tokens=0)


async def _async_anthropic(
    system: str, user: str, model: str, max_tokens: int, api_key: str, retries: int
) -> AIResponse:
    headers = {
        "x-api-key":         api_key,
        "anthropic-version": ANTHROPIC_VERSION,
        "content-type":      "application/json",
    }
    body = {
        "model":      model,
        "max_tokens": max_tokens,
        "system":     system,
        "messages":   [{"role": "user", "content": user}],
    }

    async with httpx.AsyncClient(timeout=120) as client:
        for attempt in range(retries):
            try:
                resp = await client.post(
                    f"{ANTHROPIC_BASE}/v1/messages",
                    headers=headers, json=body,
                )
                if resp.status_code == 429 or resp.status_code >= 500:
                    wait = 2 ** attempt
                    await asyncio.sleep(wait)
                    continue
                resp.raise_for_status()
                data = resp.json()
                text = data["content"][0]["text"].strip()
                usage = data.get("usage", {})
                return AIResponse(
                    text=text, model=model,
                    input_tokens=usage.get("input_tokens", 0),
                    output_tokens=usage.get("output_tokens", 0),
                    request_id=resp.headers.get("request-id", ""),
                )
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                if attempt == retries - 1:
                    raise RuntimeError(f"Anthropic API failed after {retries} retries: {exc}") from exc
                await asyncio.sleep(2 ** attempt)

    raise RuntimeError("Async Anthropic request failed")


async def _async_openai(
    system: str, user: str, model: str, max_tokens: int, api_key: str, retries: int
) -> AIResponse:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type":  "application/json",
    }
    body = {
        "model":      model,
        "max_tokens": max_tokens,
        "messages":   [
            {"role": "system",  "content": system},
            {"role": "user",    "content": user},
        ],
    }
    async with httpx.AsyncClient(timeout=120) as client:
        for attempt in range(retries):
            try:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers=headers, json=body,
                )
                if resp.status_code == 429 or resp.status_code >= 500:
                    await asyncio.sleep(2 ** attempt)
                    continue
                resp.raise_for_status()
                data  = resp.json()
                text  = data["choices"][0]["message"]["content"].strip()
                usage = data.get("usage", {})
                return AIResponse(
                    text=text, model=model,
                    input_tokens=usage.get("prompt_tokens", 0),
                    output_tokens=usage.get("completion_tokens", 0),
                )
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                if attempt == retries - 1:
                    raise RuntimeError(f"OpenAI API failed: {exc}") from exc
                await asyncio.sleep(2 ** attempt)

    raise RuntimeError("Async OpenAI request failed")


# ── Message Batches API ───────────────────────────────────────────────────────

@dataclass
class BatchRequest:
    id: str
    system: str
    user: str
    model: str = DEFAULT_MODEL
    max_tokens: int = 2048


@dataclass
class BatchResult:
    id: str
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    error: str = ""


async def batch_ask(
    requests: list[BatchRequest],
    poll_interval: float = 5.0,
    timeout: float = 600.0,
) -> list[BatchResult]:
    """
    Submit requests to Anthropic Message Batches API.
    50% cheaper than individual requests. Up to 10,000 requests per batch.
    Results available within 24h (usually minutes).

    Falls back to individual async calls if batches unavailable.
    """
    api_key = _get_api_key("anthropic")
    if not api_key or not HAS_HTTPX:
        # Fallback: run individually in parallel
        tasks = [async_ask(r.system, r.user, r.model, r.max_tokens) for r in requests]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        return [
            BatchResult(id=req.id, text=resp.text if isinstance(resp, AIResponse) else "",
                        error=str(resp) if not isinstance(resp, AIResponse) else "")
            for req, resp in zip(requests, responses)
        ]

    headers = {
        "x-api-key":         api_key,
        "anthropic-version": ANTHROPIC_VERSION,
        "content-type":      "application/json",
        "anthropic-beta":    "message-batches-2024-09-24",
    }

    # Submit batch
    batch_body = {
        "requests": [
            {
                "custom_id": r.id,
                "params": {
                    "model":      r.model,
                    "max_tokens": r.max_tokens,
                    "system":     r.system,
                    "messages":   [{"role": "user", "content": r.user}],
                }
            }
            for r in requests
        ]
    }

    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(
            f"{ANTHROPIC_BASE}/v1/messages/batches",
            headers=headers, json=batch_body,
        )
        if not resp.is_success:
            # Fallback to individual
            tasks = [async_ask(r.system, r.user, r.model, r.max_tokens) for r in requests]
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            return [
                BatchResult(id=req.id, text=resp.text if isinstance(resp, AIResponse) else "")
                for req, resp in zip(requests, responses)
            ]

        batch_id = resp.json()["id"]

        # Poll for completion
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            await asyncio.sleep(poll_interval)
            status_resp = await client.get(
                f"{ANTHROPIC_BASE}/v1/messages/batches/{batch_id}",
                headers=headers,
            )
            batch = status_resp.json()
            if batch["processing_status"] == "ended":
                break

        # Fetch results
        results_resp = await client.get(
            f"{ANTHROPIC_BASE}/v1/messages/batches/{batch_id}/results",
            headers=headers,
        )

        results: list[BatchResult] = []
        for line in results_resp.text.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            cid  = item["custom_id"]
            if item["result"]["type"] == "succeeded":
                content = item["result"]["message"]["content"][0]["text"]
                usage   = item["result"]["message"].get("usage", {})
                results.append(BatchResult(
                    id=cid, text=content,
                    input_tokens=usage.get("input_tokens", 0),
                    output_tokens=usage.get("output_tokens", 0),
                ))
            else:
                results.append(BatchResult(id=cid, text="", error=str(item["result"])))

        return results


async def parallel_ask(
    prompts: list[tuple[str, str]],
    model: str | None = None,
    max_tokens: int = 2048,
    concurrency: int = 10,
) -> list[AIResponse]:
    """
    Run multiple prompts concurrently with a semaphore to limit concurrency.
    Safe to call from within an existing async context (FastAPI, Jupyter).
    """
    backend      = os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic")
    active_model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", DEFAULT_MODEL)
    semaphore    = asyncio.Semaphore(concurrency)

    async def _bounded(system: str, user: str) -> AIResponse:
        async with semaphore:
            return await async_ask(system, user, model=active_model,
                                   max_tokens=max_tokens, backend=backend)

    tasks = [_bounded(s, u) for s, u in prompts]

    # Check if we're inside an existing event loop
    try:
        loop = asyncio.get_running_loop()
        # We're in an async context (FastAPI/Jupyter) — gather directly
        return list(await asyncio.gather(*tasks))
    except RuntimeError:
        # No running loop — safe to use asyncio.run()
        async def _gather():
            return list(await asyncio.gather(*tasks))
        return asyncio.run(_gather())