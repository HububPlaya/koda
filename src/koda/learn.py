"""
koda.learn
───────────
Feedback learning: reads suppression and appeal history to adjust what
the AI flags in future reviews.

Two mechanisms:
  1. Prompt injection — "in this codebase, do not flag: X, Y, Z"
     Added to the system prompt before every review call.
     Effective immediately. Threshold: 3+ suppressions of same pattern.

  2. Auto-ignore — promote high-frequency suppressions into .kodaignore
     Triggered explicitly: `koda learn --apply` or Store.promote_suppressions()
     Threshold: configurable, default 10 suppressions.

This is the ML learning loop without fine-tuning:
  Developer suppresses → audit trail records it → learn() reads it →
  next review prompt includes "don't flag X" → fewer false positives.

Usage:
    from koda.learn import get_learned_ignores, build_feedback_block

    # In build_prompt():
    feedback = build_feedback_block()
    system   = base_system + feedback

    # CLI:
    koda learn              # show what has been learned
    koda learn --apply      # promote top suppressions to .kodaignore
    koda learn --reset      # clear the learned cache
"""
from __future__ import annotations

import logging
import os
import time
from collections import Counter
from pathlib import Path

log = logging.getLogger(__name__)

# Threshold: how many suppressions before the pattern is injected into the prompt
PROMPT_INJECT_THRESHOLD = int((os.environ.get("KODA_LEARN_THRESHOLD") or os.environ.get("DEVAI_LEARN_THRESHOLD", "3")))

# Threshold for auto-promoting to .kodaignore
AUTO_IGNORE_THRESHOLD = int((os.environ.get("KODA_LEARN_AUTO_THRESHOLD") or os.environ.get("DEVAI_LEARN_AUTO_THRESHOLD", "10")))

# How many days of history to look back
LOOKBACK_DAYS = int((os.environ.get("KODA_LEARN_DAYS") or os.environ.get("DEVAI_LEARN_DAYS", "90")))

# How many patterns to inject max (to keep prompts short)
MAX_INJECTED_PATTERNS = 15

# Cache the learned patterns for the process lifetime (re-read on first call per process)
_cache: dict | None = None
_cache_ts: float    = 0.0
_CACHE_TTL          = 300.0   # 5 minutes


def _load_suppression_counts(since_days: int = LOOKBACK_DAYS) -> Counter:
    """
    Read the suppression audit trail and count occurrences per finding title.
    Returns Counter(title → count) sorted by most suppressed.
    """
    try:
        from koda.audit import get_audit_log  # noqa: PLC0415
        audit = get_audit_log()
        suppressions = audit.query_suppressions(since_days=since_days)
        return Counter(s["title"] for s in suppressions if s.get("title"))
    except Exception as exc:
        log.debug("Could not read suppression history: %s", exc)
        return Counter()


def _load_appeal_counts(since_days: int = LOOKBACK_DAYS) -> Counter:
    """
    Read the appeals store and count dismissed finding titles.
    Returns Counter(title → count).
    """
    try:
        from koda.appeals import get_appeals_store  # noqa: PLC0415
        store   = get_appeals_store()
        appeals = store.list_appeals() if hasattr(store, "list_appeals") else []
        return Counter(a.title for a in appeals if hasattr(a, "title") and a.title)
    except Exception as exc:
        log.debug("Could not read appeals store: %s", exc)
        return Counter()


def get_learned_ignores(
    threshold:   int = PROMPT_INJECT_THRESHOLD,
    since_days:  int = LOOKBACK_DAYS,
    max_patterns: int = MAX_INJECTED_PATTERNS,
) -> list[tuple[str, int]]:
    """
    Return list of (finding_title, count) for patterns suppressed >= threshold times.
    Sorted by count descending (most-suppressed first).

    This is what gets injected into the system prompt.
    """
    global _cache, _cache_ts

    now = time.monotonic()
    if _cache is not None and (now - _cache_ts) < _CACHE_TTL:
        return _cache["ignores"]

    # Merge suppression + appeal counts
    supp_counts   = _load_suppression_counts(since_days)
    appeal_counts = _load_appeal_counts(since_days)
    combined      = supp_counts + appeal_counts   # Counter addition

    ignores = [
        (title, count)
        for title, count in combined.most_common(max_patterns * 2)
        if count >= threshold
    ][:max_patterns]

    _cache    = {"ignores": ignores, "combined": combined}
    _cache_ts = now

    if ignores:
        log.debug(
            "Learned %d ignored patterns (threshold=%d): %s",
            len(ignores),
            threshold,
            [t for t, _ in ignores[:5]],
        )

    return ignores


def build_feedback_block(
    threshold:   int = PROMPT_INJECT_THRESHOLD,
    since_days:  int = LOOKBACK_DAYS,
) -> str:
    """
    Build the feedback injection block for the system prompt.

    Returns a string to append to the system prompt, e.g.:

        REPO-SPECIFIC FEEDBACK (from 47 developer suppressions):
        The following patterns have been repeatedly marked as not relevant
        in THIS codebase. Do NOT flag these unless severity is critical:
          - Missing type hints (suppressed 23×)
          - Print statement in library (suppressed 11×)
          - TODO comment (suppressed 8×)

    Returns empty string if no patterns meet the threshold.
    """
    ignores = get_learned_ignores(threshold=threshold, since_days=since_days)
    if not ignores:
        return ""

    total_suppressions = sum(count for _, count in ignores)
    lines = [
        f"\nREPO-SPECIFIC FEEDBACK (from {total_suppressions} developer suppressions):",
        "The following patterns have been repeatedly marked as false positives",
        "in THIS codebase. Do NOT flag these unless the severity is clearly critical:",
    ]
    for title, count in ignores:
        lines.append(f"  - {title} (suppressed {count}×)")
    lines.append(
        "Use your judgment — if a genuinely dangerous instance appears, still flag it."
    )
    return "\n".join(lines)


def get_candidates_for_auto_ignore(
    threshold:   int = AUTO_IGNORE_THRESHOLD,
    since_days:  int = LOOKBACK_DAYS,
) -> list[tuple[str, int]]:
    """
    Return patterns that have been suppressed enough to auto-promote to .kodaignore.
    These are patterns so consistently dismissed they should be permanently ignored.
    """
    supp_counts   = _load_suppression_counts(since_days)
    appeal_counts = _load_appeal_counts(since_days)
    combined      = supp_counts + appeal_counts
    return [(t, c) for t, c in combined.most_common() if c >= threshold]


def apply_auto_ignore(
    threshold:   int  = AUTO_IGNORE_THRESHOLD,
    since_days:  int  = LOOKBACK_DAYS,
    dry_run:     bool = False,
    koda_ignore: Path | None = None,
) -> list[tuple[str, int]]:
    """
    Promote high-frequency suppressions into .kodaignore.

    Reads candidates (≥ threshold suppressions), adds them to .kodaignore
    as title-based ignore rules, and returns the list of what was added.

    Parameters
    ----------
    threshold:    Minimum suppression count to promote.
    dry_run:      If True, show what would be added without writing.
    koda_ignore: Path to .kodaignore file (default: .kodaignore in cwd).
    """
    candidates = get_candidates_for_auto_ignore(threshold=threshold, since_days=since_days)
    if not candidates:
        return []

    ignore_file = koda_ignore or Path(".kodaignore")

    # Load existing ignores
    existing: set[str] = set()
    if ignore_file.exists():
        for line in ignore_file.read_text().splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                existing.add(stripped.lower())

    # Determine which are new
    new_ignores = [
        (title, count)
        for title, count in candidates
        if title.lower() not in existing
    ]

    if not new_ignores or dry_run:
        return new_ignores

    # Append to .kodaignore
    with ignore_file.open("a") as f:
        f.write(f"\n# Auto-added by koda learn ({time.strftime('%Y-%m-%d')})\n")
        for title, count in new_ignores:
            f.write(f"# Suppressed {count}× — promoted from feedback\n")
            f.write(f"{title}\n")

    # Invalidate the learned cache
    global _cache, _cache_ts
    _cache    = None
    _cache_ts = 0.0

    log.info(
        "Auto-ignored %d patterns (threshold=%d): %s",
        len(new_ignores), threshold, [t for t, _ in new_ignores[:5]],
    )
    return new_ignores


def reset_cache() -> None:
    """Invalidate the in-process learned pattern cache."""
    global _cache, _cache_ts
    _cache    = None
    _cache_ts = 0.0


def learning_summary(since_days: int = LOOKBACK_DAYS) -> dict:
    """
    Return a summary dict of what the system has learned.

    Keys:
      total_suppressions  — total suppression events in the period
      total_appeals       — total appeals in the period
      prompt_injected     — patterns currently injected into prompts
      auto_ignore_ready   — patterns ready to promote to .kodaignore
      top_patterns        — [(title, count)] top 10
    """
    supp   = _load_suppression_counts(since_days)
    app    = _load_appeal_counts(since_days)
    combined = supp + app
    injected = get_learned_ignores()
    ready    = get_candidates_for_auto_ignore()

    return {
        "total_suppressions":   sum(supp.values()),
        "total_appeals":        sum(app.values()),
        "prompt_injected":      len(injected),
        "auto_ignore_ready":    len(ready),
        "top_patterns":         combined.most_common(10),
        "inject_threshold":     PROMPT_INJECT_THRESHOLD,
        "auto_ignore_threshold": AUTO_IGNORE_THRESHOLD,
        "lookback_days":        since_days,
    }