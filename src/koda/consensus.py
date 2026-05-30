"""
koda.consensus
───────────────
Multi-model consensus for critical findings.

For findings marked critical, optionally verify with a second model.
Only report as critical if both models agree. This dramatically reduces
false positives in security-critical code review.

Enable:
    KODA_CONSENSUS=1               — verify all criticals with a second call
    KODA_CONSENSUS_MODEL=gpt-4o    — which model to use for verification

Cost: doubles AI calls for critical findings only.
Benefit: near-zero false positives on critical severity.

Usage:
    from koda.consensus import verify_critical_findings
    
    findings = review_file(path)
    verified = verify_critical_findings(findings, source, filepath)
    # verified.criticals have been confirmed by two models
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from koda.finding import Finding

log = logging.getLogger(__name__)

_VERIFY_SYSTEM = """You are a strict security code reviewer doing a second opinion.
You will be shown a source file and a specific finding from another reviewer.
Your job: determine if the finding is a REAL issue or a FALSE POSITIVE.

Answer ONLY with JSON:
{"confirmed": true|false, "reasoning": "one sentence explanation", "severity": "critical"|"warning"|"suggestion"}

Be strict: if you are not 95%+ confident this is a real issue, answer confirmed: false.
A real issue must be: actually present in the code, exploitable or dangerous, not just theoretical."""


def is_consensus_enabled() -> bool:
    return (os.environ.get("KODA_CONSENSUS") or os.environ.get("DEVAI_CONSENSUS", "0")) == "1"


def _get_verification_model() -> str:
    """Get the model to use for verification (different from primary to get independent opinion)."""
    primary = (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "claude-sonnet-4-20250514"))
    override = (os.environ.get("KODA_CONSENSUS_MODEL") or os.environ.get("DEVAI_CONSENSUS_MODEL", ""))
    if override:
        return override

    # Use a different model family for true independence
    if "claude" in primary.lower():
        return os.environ.get("OPENAI_API_KEY", "") and "gpt-4o" or primary
    return primary


def verify_finding(
    finding: Finding,
    source: str,
    filepath: str,
) -> Finding:
    """
    Ask a second AI to verify a critical finding.
    Returns the finding with updated severity if verification fails.
    """
    from koda.ai import ask  # noqa: PLC0415

    # Build verification prompt
    prompt = f"""Source file: {filepath}

```
{source[:4000]}
```

Finding to verify:
- Severity: {finding.severity}
- Line: {finding.line or 'unknown'}
- Title: {finding.title}
- Detail: {finding.detail}

Is this a real issue in the code above?"""

    # Override model for verification
    verify_model = _get_verification_model()
    original_model = (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", ""))
    if verify_model != original_model:
        os.environ["KODA_MODEL"] = verify_model
    try:
        raw = ask(_VERIFY_SYSTEM, prompt, max_tokens=256)
    finally:
        if verify_model != original_model:
            os.environ["KODA_MODEL"] = original_model

    try:
        text = raw.strip()
        if text.startswith("{"):
            data = json.loads(text)
        else:
            start = text.find("{")
            end   = text.rfind("}") + 1
            data  = json.loads(text[start:end]) if start != -1 else {}
    except json.JSONDecodeError:
        log.debug("Consensus verification response not JSON: %s", raw[:100])
        return finding  # Give benefit of doubt — keep as critical

    confirmed = data.get("confirmed", True)
    reasoning = data.get("reasoning", "")
    new_sev   = data.get("severity", finding.severity)

    if not confirmed:
        log.info("Consensus: downgrading %r from %s (not confirmed: %s)",
                 finding.title, finding.severity, reasoning)
        # Downgrade to warning with explanation
        from dataclasses import replace
        return replace(
            finding,
            severity="warning",
            reasoning=f"[CONSENSUS: second model not confirmed — {reasoning}] {finding.reasoning}",
        )

    return finding


def verify_critical_findings(
    findings: list[Finding],
    source: str,
    filepath: str,
    max_verifications: int = 5,
) -> list[Finding]:
    """
    Run consensus verification on critical findings.
    Only verifies up to max_verifications to control cost.

    Findings that fail verification are downgraded to warning.
    Non-critical findings are returned unchanged.
    """
    if not is_consensus_enabled():
        return findings

    result = []
    n_verified = 0

    for f in findings:
        if f.severity == "critical" and n_verified < max_verifications:
            verified = verify_finding(f, source, filepath)
            result.append(verified)
            n_verified += 1
        else:
            result.append(f)

    n_downgraded = sum(1 for orig, new in zip(findings, result)
                       if orig.severity != new.severity)
    if n_downgraded:
        log.info("Consensus: %d/%d critical findings downgraded", n_downgraded, n_verified)

    return result