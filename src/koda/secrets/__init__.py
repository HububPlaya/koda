"""
koda.secrets
─────────────
Static secrets detection engine. Zero AI cost. Runs before any API call.
Catches hardcoded credentials before they're committed.

Detects:
- API keys (AWS, GCP, Azure, Stripe, Twilio, GitHub, Slack, etc.)
- Passwords and connection strings
- Private keys (RSA, EC, PEM)
- JWT tokens
- Generic high-entropy strings that look like secrets

    koda secrets scan ./src
    koda secrets scan ./src --output secrets.json
    git diff | koda secrets scan --stdin
"""

from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

console = Console()


@dataclass
class SecretFinding:
    rule_name:   str
    severity:    str
    filepath:    str
    line:        int
    line_text:   str
    match:       str
    description: str


# ── Detection rules ───────────────────────────────────────────────────────────
# Each rule: (name, severity, regex, description)

RULES: list[tuple[str, str, str, str]] = [
    # AWS
    ("aws-access-key",      "critical", r"AKIA[0-9A-Z]{16}",
     "AWS Access Key ID"),
    ("aws-secret-key",      "critical", r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
     "AWS Secret Access Key"),
    # GCP
    ("gcp-api-key",         "critical", r"AIza[0-9A-Za-z\-_]{35}",
     "Google Cloud API Key"),
    ("gcp-service-account", "critical", r'"type"\s*:\s*"service_account"',
     "GCP Service Account JSON"),
    # GitHub
    ("github-token",        "critical", r"ghp_[0-9a-zA-Z]{20,}",
     "GitHub Personal Access Token"),
    ("github-oauth",        "critical", r"gho_[0-9a-zA-Z]{36}",
     "GitHub OAuth Token"),
    ("github-app-token",    "critical", r"(ghu|ghs)_[0-9a-zA-Z]{36}",
     "GitHub App Token"),
    # Slack
    ("slack-token",         "critical", r"xox[baprs]-[0-9a-zA-Z\-]{10,48}",
     "Slack Token"),
    ("slack-webhook",       "warning",  r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+",
     "Slack Webhook URL"),
    # Stripe
    ("stripe-secret",       "critical", r"sk_live_[0-9a-zA-Z]{24,}",
     "Stripe Live Secret Key"),
    ("stripe-test",         "warning",  r"sk_test_[0-9a-zA-Z]{24,}",
     "Stripe Test Key (shouldn't be in code)"),
    # Twilio
    ("twilio-sid",          "warning",  r"AC[0-9a-f]{32}",
     "Twilio Account SID"),
    # Anthropic
    ("anthropic-key",       "critical", r"sk-ant-[0-9a-zA-Z\-]{40,}",
     "Anthropic API Key"),
    # OpenAI
    ("openai-key",          "critical", r"sk-[0-9a-zA-Z]{48}",
     "OpenAI API Key"),
    # Azure
    ("azure-connection",    "critical", r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}",
     "Azure Storage Connection String"),
    # Private keys
    ("private-key-rsa",     "critical", r"-----BEGIN RSA PRIVATE KEY-----",
     "RSA Private Key"),
    ("private-key-ec",      "critical", r"-----BEGIN EC PRIVATE KEY-----",
     "EC Private Key"),
    ("private-key-generic", "critical", r"-----BEGIN PRIVATE KEY-----",
     "Private Key"),
    # Passwords in code
    ("hardcoded-password",  "critical",
     r"""(?i)(password|passwd|pwd|secret)\s*=\s*['"][^'"]{6,}['"]""",
     "Hardcoded password/secret assignment"),
    ("db-url-with-password","critical",
     r"(?i)(postgres|mysql|mongodb|redis)://[^:]+:[^@]{4,}@",
     "Database URL with embedded password"),
    # JWT
    ("jwt-token",           "warning",
     r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*",
     "JWT Token"),
    # Generic high-entropy (catches unknown key formats)
    ("high-entropy-string", "warning",
     r"""(?i)(api[_-]?key|token|secret|credential)\s*=\s*['"][0-9a-zA-Z+/=_\-]{20,}['"]""",
     "High-entropy string assigned to secret-looking variable"),
]

# Files/patterns to skip
SKIP_PATTERNS = [
    ".git/", "__pycache__/", "node_modules/", ".devai_cache/",
    ".min.js", ".lock", "package-lock.json", "yarn.lock",
    ".pyc", ".pyo", ".so", ".dylib", ".dll",
]

# Lines to skip (common false positives)
# Lines to skip (common false positives)
# Lines to skip (common false positives)
SKIP_LINE_PATTERNS = [
    "#.*noqa",
    "#.*nosec",
    "#.*koda-ignore",
    "os.environ",
    "env.get",
    "getenv",
    "settings",
    "example.com",
    "placeholder",
    "your.key",
    "xxxx",
]

_SKIP_LINE_RE = re.compile("|".join(SKIP_LINE_PATTERNS), re.IGNORECASE)
_COMPILED_RULES = [(name, sev, re.compile(pattern), desc) for name, sev, pattern, desc in RULES]


def _should_skip_file(path: Path) -> bool:
    s = str(path)
    return any(p in s for p in SKIP_PATTERNS)


def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f / len(s)) * math.log2(f / len(s)) for f in freq.values())


def scan_file(filepath: Path) -> list[SecretFinding]:
    """Scan a single file for secrets. Returns findings."""
    if _should_skip_file(filepath):
        return []

    try:
        source = filepath.read_text(errors="replace")
    except OSError:
        return []

    findings = []
    for i, line in enumerate(source.splitlines(), 1):
        # Skip comment-annotated lines
        if _SKIP_LINE_RE.search(line):
            continue

        for name, sev, pattern, desc in _COMPILED_RULES:
            m = pattern.search(line)
            if m:
                match_text = m.group(0)
                # Redact for display
                redacted = match_text[:4] + "***" + match_text[-2:] if len(match_text) > 6 else "***"
                findings.append(SecretFinding(
                    rule_name=name, severity=sev,
                    filepath=str(filepath), line=i,
                    line_text=line.strip()[:80],
                    match=redacted, description=desc,
                ))

    return findings


def scan_directory(
    root: Path,
    extensions: set[str] | None = None,
) -> dict[str, list[SecretFinding]]:
    """Scan all files under root."""
    from koda import config as cfg  # noqa: PLC0415
    from koda.cache import repo_files, find_git_root  # noqa: PLC0415

    exts   = extensions or {".py",".js",".ts",".go",".rs",".java",
                             ".yaml",".yml",".json",".env",".sh",".tf",".toml"}
    ignore = cfg.get().review_ignore_paths
    files  = repo_files(find_git_root() or root, exts, ignore) if root.is_dir() else [root]

    results: dict[str, list[SecretFinding]] = {}
    for f in files:
        findings = scan_file(f)
        if findings:
            results[str(f)] = findings

    return results


def scan_diff(diff_text: str) -> list[SecretFinding]:
    """Scan a git diff for secrets in added lines only."""
    findings = []
    current_file = "unknown"
    line_num = 0

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            line_num = 0
        elif line.startswith("@@ "):
            # Parse line number from @@ -a,b +c,d @@
            m = re.search(r"\+(\d+)", line)
            line_num = int(m.group(1)) - 1 if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            line_num += 1
            content = line[1:]
            if _SKIP_LINE_RE.search(content):
                continue
            for name, sev, pattern, desc in _COMPILED_RULES:
                m = pattern.search(content)
                if m:
                    match_text = m.group(0)
                    redacted = match_text[:4] + "***" if len(match_text) > 4 else "***"
                    findings.append(SecretFinding(
                        rule_name=name, severity=sev,
                        filepath=current_file, line=line_num,
                        line_text=content.strip()[:80],
                        match=redacted, description=desc,
                    ))
        elif not line.startswith("-"):
            line_num += 1

    return findings


def render_findings(results: dict[str, list[SecretFinding]]) -> None:
    all_findings = [f for fs in results.values() for f in fs]
    if not all_findings:
        console.print("[green]✓ No secrets detected.[/green]")
        return

    n_crit = sum(1 for f in all_findings if f.severity == "critical")
    n_warn = sum(1 for f in all_findings if f.severity == "warning")
    console.print(f"\n[bold red]⚠ Secrets scan: {n_crit} critical, {n_warn} warnings[/bold red]\n")

    for filepath, findings in results.items():
        t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold")
        t.add_column("Line",  width=6)
        t.add_column("Severity", width=10)
        t.add_column("Type")
        t.add_column("Match")

        for f in findings:
            color = "bold red" if f.severity == "critical" else "yellow"
            t.add_row(str(f.line), f"[{color}]{f.severity}[/{color}]",
                      f.description, f"[dim]{f.match}[/dim]")

        console.print(Panel(t, title=f"[bold]{filepath}[/bold]", border_style="red"))