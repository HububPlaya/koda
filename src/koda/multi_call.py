"""
koda.multi_call
────────────────
Multi-call AI review strategy for languages where a single general-purpose
prompt produces unreliable results.

C/C++: Three focused calls cover more ground than one general call:
    1. Memory safety (buffer overflows, use-after-free, memory leaks)
    2. Concurrency (races, deadlocks, atomic operations)
    3. Security (injection, integer overflow, format strings)

Infrastructure (Terraform/K8s): Directory-level call, not per-file:
    - Sends related files together (IAM + security groups, deployments + services)
    - Finds cross-file issues a per-file review misses

Python: Optional split into security + logic + quality calls for critical files.

Usage:
    from koda.multi_call import should_use_multi_call, multi_call_review
    
    if should_use_multi_call(filepath):
        findings = multi_call_review(filepath, source)
    else:
        findings = single_call_review(filepath, source)
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from koda.finding import Finding, VALID_SEVERITIES

log = logging.getLogger(__name__)

# Languages that benefit from multiple focused calls
MULTI_CALL_LANGUAGES = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}

# Infrastructure files that should be reviewed at directory level
INFRA_EXTENSIONS = {".tf", ".tfvars"}
INFRA_FILENAMES  = {"main.tf", "variables.tf", "outputs.tf", "providers.tf"}


def should_use_multi_call(filepath: Path) -> bool:
    """Return True if this file should use multi-call review."""
    ext = filepath.suffix.lower()
    return ext in MULTI_CALL_LANGUAGES


def should_use_directory_review(filepath: Path) -> bool:
    """Return True if this file should be reviewed with its directory context."""
    return (filepath.suffix.lower() in INFRA_EXTENSIONS or
            filepath.name in INFRA_FILENAMES)


# ── C/C++ focused prompts ─────────────────────────────────────────────────────

_C_MEMORY_PROMPT = """You are a C/C++ memory safety expert.
Review ONLY for memory safety issues:
- Buffer overflows (strcpy/sprintf/gets without bounds)
- Heap buffer overflows (off-by-one in malloc size)
- Use after free (accessing freed memory)
- Double free (freeing same pointer twice)
- Memory leaks (malloc/new without matching free/delete)
- Stack smashing (large local arrays, VLAs)
- Integer overflow in size calculations (size_t arithmetic)
- NULL pointer dereference without checks

Return ONLY JSON: [{"severity":"critical"|"warning","line":int|null,"title":"...","detail":"..."}]
Focus only on memory issues. Empty array [] is valid."""

_C_CONCURRENCY_PROMPT = """You are a C/C++ concurrency and threading expert.
Review ONLY for concurrency issues:
- Race conditions (shared mutable state accessed without locks)
- Deadlocks (lock ordering issues, lock held while calling callbacks)
- Missing volatile/atomic for shared variables
- Signal safety (async-signal-unsafe functions in signal handlers)
- Thread-unsafe library functions (strtok, localtime, etc.)
- POSIX threading mistakes (pthread_mutex misuse)
- Lock-free programming mistakes (incorrect memory ordering)

Return ONLY JSON: [{"severity":"critical"|"warning","line":int|null,"title":"...","detail":"..."}]
Focus only on concurrency. Empty array [] is valid."""

_C_SECURITY_PROMPT = """You are a C/C++ security expert.
Review ONLY for security vulnerabilities:
- Format string vulnerabilities (printf(user_input))
- Command injection (system(), popen() with user data)
- Integer overflow in security-sensitive calculations
- Signed/unsigned confusion leading to unexpected behavior
- TOCTOU (time-of-check time-of-use) race conditions
- Information disclosure (uninitialized memory, out-of-bounds reads)
- Unsafe string comparisons (strcmp vs memcmp for secrets)
- Weak cryptography or incorrect crypto usage

Return ONLY JSON: [{"severity":"critical"|"warning","line":int|null,"title":"...","detail":"..."}]
Focus only on security. Empty array [] is valid."""


async def _focused_call(system: str, prompt: str) -> list[dict]:
    """Make one focused AI call and parse the result."""
    from koda.ai import ask  # noqa: PLC0415
    loop = asyncio.get_event_loop()
    try:
        raw = await loop.run_in_executor(None, lambda: ask(system, prompt))
        text = raw.strip()
        if text.startswith("["):
            return json.loads(text)
        start, end = text.find("["), text.rfind("]") + 1
        if start != -1 and end > start:
            return json.loads(text[start:end])
        return []
    except Exception as exc:
        log.debug("Focused AI call failed: %s", exc)
        return []


async def multi_call_review_async(
    filepath: Path,
    source: str,
) -> list[Finding]:
    """
    Run three focused AI calls in parallel for C/C++ files.
    Combines and deduplicates results.
    """
    prompt = f"File: {filepath}\n\n```\n{source[:6000]}\n```"

    # Run all three focused calls in parallel
    results = await asyncio.gather(
        _focused_call(_C_MEMORY_PROMPT,      prompt),
        _focused_call(_C_CONCURRENCY_PROMPT, prompt),
        _focused_call(_C_SECURITY_PROMPT,    prompt),
        return_exceptions=True,
    )

    all_findings: list[Finding] = []
    for result in results:
        if isinstance(result, list):
            for item in result:
                if isinstance(item, dict):
                    all_findings.append(Finding.from_ai_response(
                        item, filepath=str(filepath), source="ai"
                    ))

    # Deduplicate by fingerprint
    seen: set[str] = set()
    unique = []
    for f in all_findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)

    return unique


def multi_call_review(filepath: Path, source: str) -> list[Finding]:
    """Sync wrapper for multi-call review."""
    try:
        loop = asyncio.get_running_loop()
        # Already in async context
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            return pool.submit(asyncio.run, multi_call_review_async(filepath, source)).result()
    except RuntimeError:
        return asyncio.run(multi_call_review_async(filepath, source))


# ── Infrastructure directory review ───────────────────────────────────────────

_INFRA_MULTI_FILE_PROMPT = """You are a cloud infrastructure security expert.
Review the provided Terraform files TOGETHER — cross-file issues matter:
- IAM roles that reference resources defined in other files
- Security group rules that affect resources in other files  
- Variables passed between modules that create security issues
- Missing encryption or access controls across resource types
- Resource dependencies that create privilege escalation paths

Return ONLY JSON: [{"severity":"critical"|"warning"|"suggestion","line":null,"title":"...","detail":"...",
"filepath":"filename where issue is"}]"""


def infrastructure_directory_review(
    directory: Path,
    files: list[Path],
) -> list[Finding]:
    """
    Review a set of infrastructure files together.
    Sends multiple files in one prompt for cross-file analysis.
    """
    from koda.ai import ask  # noqa: PLC0415

    # Build combined prompt with all files
    parts = [f"Directory: {directory}"]
    total_chars = 0
    included_files = []

    for f in files:
        if total_chars >= 8000:
            break
        try:
            content = f.read_text(errors="replace")
            snippet = f"--- {f.name} ---\n{content[:2000]}"
            parts.append(snippet)
            total_chars += len(snippet)
            included_files.append(f.name)
        except OSError:
            pass

    if not included_files:
        return []

    prompt = "\n\n".join(parts)

    try:
        raw = ask(_INFRA_MULTI_FILE_PROMPT, prompt)
        text = raw.strip()
        data = []
        if text.startswith("["):
            data = json.loads(text)
        else:
            start, end = text.find("["), text.rfind("]") + 1
            if start != -1:
                data = json.loads(text[start:end])

        return [
            Finding.from_ai_response(item, filepath=str(directory / item.get("filepath", "")))
            for item in data
            if isinstance(item, dict)
        ]
    except Exception as exc:
        log.debug("Infrastructure directory review failed: %s", exc)
        return []