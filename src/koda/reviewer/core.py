"""
koda.reviewer.core
───────────────────
AI-powered code reviewer. Entry point for all review operations.

Architecture (split for navigability):
  source.py   — SourceFile, load_source(), binary detection
  static.py   — run_static_analysis(), linters, Semgrep
  prompt.py   — build_prompt(), cache management
  ai_call.py  — call_ai(), parse_ai_response(), retry logic
  filters.py  — run_filter_pipeline(), deduplication, ignore rules
  pipeline.py — review_file(), review(), streaming, rendering

All names are re-exported here for backward compatibility.
"""
from __future__ import annotations

# Re-export everything so existing imports keep working
from koda.finding import Finding, SEVERITY_COLOR, SEVERITY_RANK, VALID_SEVERITIES  # noqa: F401
from koda.reviewer.source import (   # noqa: F401
    SourceFile,
    load_source,
    is_generated_or_vendored,
)
from koda.reviewer.static import (   # noqa: F401
    StaticAnalysisResult,
    run_static_analysis,
)
from koda.reviewer.prompt import (   # noqa: F401
    build_prompt,
    check_cache,
    write_cache,
    _cache_namespace,
)
from koda.reviewer.ai_call import (  # noqa: F401
    call_ai,
    parse_ai_response,
)
from koda.reviewer.filters import (  # noqa: F401
    run_filter_pipeline,
    deduplicate,
    apply_severity_map,
    apply_kodaignore,
    apply_appeals,
    apply_inline_suppression,
    check_inline_suppression,  # backward-compat alias
    apply_threshold,
    apply_title_ignore,
    filter_suppressed,
)
from koda.reviewer.pipeline import (  # noqa: F401
    review_file,
    review_file as _review_file,  # backward compat alias (sync wrapper)
    review,
    review_streaming,
    _review_file_async,
    _review_chunk,
    _is_cached,
    _render_file_findings,
    _render_summary,
    _render_dry_run,
)

__all__ = [
    # Core types
    "Finding",
    # Source
    "SourceFile", "load_source", "is_generated_or_vendored",
    # Static
    "StaticAnalysisResult", "run_static_analysis",
    # Prompt
    "build_prompt", "check_cache", "write_cache",
    # AI
    "call_ai", "parse_ai_response",
    # Filters
    "run_filter_pipeline", "deduplicate",
    "apply_severity_map", "apply_kodaignore", "apply_appeals",
    "apply_threshold", "apply_title_ignore", "filter_suppressed",
    "apply_inline_suppression",
    # Pipeline
    "review_file", "review", "review_streaming",
]