"""
koda.reviewer.prompt
─────────────────────
Prompt construction, cache namespace generation, and cache I/O.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from koda.finding import Finding
from koda.reviewer.source import SourceFile
from koda.reviewer.static import StaticAnalysisResult

log = logging.getLogger(__name__)

def _cache_namespace(sf: SourceFile) -> str:
    """
    Cache key includes: model + rule engine state + severity map.
    Changing any of these invalidates the cache.
    """
    from koda import config as cfg           # noqa: PLC0415
    from koda.rules import get_engine        # noqa: PLC0415
    conf       = cfg.get()
    engine     = get_engine()
    rules_hash = hashlib.md5(
        (json.dumps(conf.get("rules", default={}), sort_keys=True) +
         json.dumps(conf.get("severity_map", default={}), sort_keys=True)
        ).encode()
    ).hexdigest()[:8]
    model = conf.model or "default"
    return f"review:{model}:{rules_hash}"


def check_cache(sf: SourceFile) -> list[Finding] | None:
    """
    Return cached findings if available, else None.
    Never raises — cache miss is always a valid outcome.
    """
    try:
        from koda.cache import get_cache  # noqa: PLC0415
        cache  = get_cache()
        ns     = _cache_namespace(sf)
        cached = cache.get(sf.source, ns)
        if cached:
            return [Finding.from_dict(f) for f in cached]
    except Exception as exc:
        log.debug("Cache check failed: %s", exc)
    return None


def write_cache(sf: SourceFile, findings: list[Finding]) -> None:
    """Write findings to cache. Only AI-sourced findings are cached."""
    try:
        from koda.cache import get_cache  # noqa: PLC0415
        cache    = get_cache()
        ns       = _cache_namespace(sf)
        ai_only  = [f.to_dict() for f in findings if f.source == "ai"]
        cache.set(sf.source, ns, ai_only)
    except Exception as exc:
        log.debug("Cache write failed: %s", exc)


# ── Stage 5: build prompt ────────────────────────────────────────────────────

def build_prompt(
    sf: SourceFile,
    static_result: StaticAnalysisResult,
    context_sources: list[SourceFile] | None = None,
    debug: bool = False,
) -> tuple[str, str]:
    """
    Build (system_prompt, user_prompt) for AI review.
    Returns prompts ready to send — sanitized for injection, hardened.
    """
    from koda.languages import get_system_prompt     # noqa: PLC0415
    from koda.prompt_safety import (                  # noqa: PLC0415
        sanitize_source, build_hardened_system_prompt,
        report_injection_finding,
    )
    from koda.routing import get_router               # noqa: PLC0415

    # Sanitize source before sending to AI
    san     = sanitize_source(sf.source)
    # Warn when file is truncated — developer should know findings may be incomplete
    import os as _os2
    _max_chars = int(
        _os2.environ.get("KODA_MAX_SOURCE_CHARS") or
        _os2.environ.get("KODA_MAX_SOURCE_CHARS") or
        _os2.environ.get("KODA_MAX_FILE_CHARS") or
        "100000"  # 100KB default — matches prompt_safety.cap_source_length
    )
    _full_len  = len(san.sanitized_source)
    if _full_len > _max_chars:
        log.warning(
            "File truncated: %s (%d chars → %d). "
            "Findings cover only the first ~%d lines. "
            "Set KODA_MAX_FILE_CHARS=%d to increase.",
            sf.path, _full_len, _max_chars,
            _max_chars // 80,   # rough line estimate
            _full_len,
        )
    content = san.sanitized_source[:_max_chars]

    # Language-specific system prompt, hardened
    router     = get_router()
    decision   = router.route("review", filepath=sf.path, source=sf.source)
    raw_system = get_system_prompt(sf.path)
    system     = build_hardened_system_prompt(raw_system)

    # Inject repo-specific learned feedback (suppression history → prompt adjustment).
    # This is the feedback learning loop: suppressions reduce future false positives.
    try:
        from koda.learn import build_feedback_block  # noqa: PLC0415
        feedback = build_feedback_block()
        if feedback:
            system = system + feedback
    except Exception as exc:
        log.debug("Could not load learned feedback: %s", exc)

    # Context from related files
    context_block = ""
    if context_sources:
        snippets = [
            f"# {c.path.name}\n{c.source[:1000]}"
            for c in (context_sources or [])[:3]
        ]
        if snippets:
            context_block = "\n\nRelated files:\n" + "\n---\n".join(snippets)

    user = (
        f"File: {sf.path}"
        f"{context_block}"
        f"{static_result.linter_context}"
        f"\n\n```\n{content}\n```"
    )

    if debug:
        log.debug("SYSTEM PROMPT for %s:\n%s", sf.path, system[:400])
        log.debug("USER PROMPT for %s:\n%s", sf.path, user[:400])

    return system, user, san.injections_found