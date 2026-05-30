"""
koda.reviewer
──────────────
AI-powered code reviewer.

Submodules (split for navigability):
  source.py   — SourceFile, load_source(), binary detection
  static.py   — run_static_analysis(), linters, Semgrep
  prompt.py   — build_prompt(), cache management
  ai_call.py  — call_ai(), response parsing, retry
  filters.py  — run_filter_pipeline(), ignore rules, dedup
  pipeline.py — review_file(), review(), streaming, rendering
  core.py     — backward-compat facade (re-exports all of the above)

Quick start::

    from koda.reviewer import review, review_file
    results = review(path="src/")
"""
from koda.reviewer.core import (  # noqa: F401
    review,
    review_file,
    SourceFile,
    load_source,
    build_prompt,
    call_ai,
    run_filter_pipeline,
    StaticAnalysisResult,
)