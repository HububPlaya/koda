"""
koda.compliance
────────────────
Map findings to security compliance frameworks:
  - CWE  (Common Weakness Enumeration)
  - OWASP Top 10 (2021)
  - NIST 800-53 Rev 5
  - SANS/CIS Top 25

Usage:
    from koda.compliance import map_finding, ComplianceReport

    finding = Finding("critical", 42, "SQL injection", "Use params")
    mapping = map_finding(finding)
    print(mapping.cwe)         # "CWE-89"
    print(mapping.owasp)       # "A03:2021 - Injection"
    print(mapping.nist)        # "SI-10"
    print(mapping.description) # "Improper Neutralization of..."

CLI:
    koda review src/ --compliance-report compliance.json
    koda compliance-report findings.json --format html
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


# ── Compliance database ───────────────────────────────────────────────────────
# Each entry: list of (keyword_pattern, CWE_id, OWASP_category, NIST_control,
#                       SANS_rank, description)

_MAPPINGS: list[tuple[str, str, str, str, str, str]] = [
    # ── Injection ─────────────────────────────────────────────────────────────
    (r"sql.injection|sql.concat|parameteriz",
     "CWE-89", "A03:2021 - Injection", "SI-10", "Top 25 #1",
     "Improper Neutralization of Special Elements in SQL Commands"),

    (r"command.injection|os\.system|shell=True|subprocess.*user",
     "CWE-78", "A03:2021 - Injection", "SI-10", "Top 25 #5",
     "Improper Neutralization of Special Elements in OS Commands"),

    (r"eval[\(\b]|exec[\(\b]|code.injection|eval.*user|exec.*user",
     "CWE-94", "A03:2021 - Injection", "SI-10", "Top 25 #7",
     "Improper Control of Code Generation (Code Injection)"),

    (r"xpath.injection|ldap.injection|nosql.injection",
     "CWE-943", "A03:2021 - Injection", "SI-10", "-",
     "Improper Neutralization of Special Elements in Data Query Logic"),

    (r"template.injection|ssti",
     "CWE-1336", "A03:2021 - Injection", "SI-10", "-",
     "Improper Neutralization of Special Elements in Template Engine"),

    # ── Broken Authentication ─────────────────────────────────────────────────
    (r"hardcod.password|hardcod.secret|hardcod.credential|plaintext.password",
     "CWE-798", "A07:2021 - Identification and Authentication Failures", "IA-5", "Top 25 #18",
     "Use of Hard-coded Credentials"),

    (r"weak.password|password.length|min_length.*password",
     "CWE-521", "A07:2021 - Identification and Authentication Failures", "IA-5", "-",
     "Weak Password Requirements"),

    (r"jwt.none|algorithm.*none|no.signature|unsigned.token",
     "CWE-347", "A07:2021 - Identification and Authentication Failures", "IA-8", "-",
     "Improper Verification of Cryptographic Signature"),

    (r"session.fixation|session.id.*reuse",
     "CWE-384", "A07:2021 - Identification and Authentication Failures", "SC-23", "-",
     "Session Fixation"),

    (r"timing.attack|compare.*password.*==|string.*comparison.*secret",
     "CWE-208", "A07:2021 - Identification and Authentication Failures", "IA-5", "-",
     "Observable Timing Discrepancy"),

    # ── Sensitive Data Exposure ───────────────────────────────────────────────
    (r"md5|sha1|weak.hash|insecure.hash",
     "CWE-327", "A02:2021 - Cryptographic Failures", "SC-13", "Top 25 #19",
     "Use of a Broken or Risky Cryptographic Algorithm"),

    (r"http://|unencrypted|cleartext|plain.text.transmission",
     "CWE-319", "A02:2021 - Cryptographic Failures", "SC-8", "-",
     "Cleartext Transmission of Sensitive Information"),

    (r"hardcod.key|hardcod.api.key|hardcod.token|private.key",
     "CWE-321", "A02:2021 - Cryptographic Failures", "SC-28", "-",
     "Use of Hard-coded Cryptographic Key"),

    (r"log.*password|log.*secret|log.*token|print.*credential",
     "CWE-312", "A02:2021 - Cryptographic Failures", "AU-9", "-",
     "Cleartext Storage of Sensitive Information"),

    # ── Path Traversal ────────────────────────────────────────────────────────
    (r"path.traversal|directory.traversal|\.\./|open\(.*user|file.*user.input",
     "CWE-22", "A01:2021 - Broken Access Control", "AC-3", "Top 25 #8",
     "Improper Limitation of a Pathname to a Restricted Directory"),

    # ── XSS ──────────────────────────────────────────────────────────────────
    (r"cross.site.script|xss|html.inject|innerHTML.*user|render_template_string",
     "CWE-79", "A03:2021 - Injection", "SI-10", "Top 25 #2",
     "Improper Neutralization of Input During Web Page Generation (XSS)"),

    # ── SSRF ─────────────────────────────────────────────────────────────────
    (r"ssrf|server.side.request|requests\.get\(.*user|fetch.*user.url",
     "CWE-918", "A10:2021 - Server-Side Request Forgery", "SC-7", "-",
     "Server-Side Request Forgery (SSRF)"),

    # ── Open Redirect ────────────────────────────────────────────────────────
    (r"open.redirect|redirect.*user.input|location.*user",
     "CWE-601", "A01:2021 - Broken Access Control", "AC-3", "-",
     "URL Redirection to Untrusted Site"),

    # ── Deserialization ───────────────────────────────────────────────────────
    (r"pickle|deserializ|unmarshall|unsafe.*deserializ|yaml\.load\b",
     "CWE-502", "A08:2021 - Software and Data Integrity Failures", "SI-16", "Top 25 #13",
     "Deserialization of Untrusted Data"),

    # ── Buffer / Memory ───────────────────────────────────────────────────────
    (r"buffer.overflow|out.of.bounds|stack.overflow|heap.overflow|memory.corruption",
     "CWE-119", "A06:2021 - Vulnerable and Outdated Components", "SI-16", "Top 25 #3",
     "Improper Restriction of Operations within Bounds of Memory Buffer"),

    (r"use.after.free|dangling.pointer|double.free",
     "CWE-416", "A06:2021 - Vulnerable and Outdated Components", "SI-16", "Top 25 #7",
     "Use After Free"),

    (r"null.pointer|null.dereference|none.*\[",
     "CWE-476", "A06:2021 - Vulnerable and Outdated Components", "SI-16", "Top 25 #15",
     "NULL Pointer Dereference"),

    # ── Access Control ────────────────────────────────────────────────────────
    (r"missing.authori|no.auth.check|privilege.escalat|broken.access",
     "CWE-862", "A01:2021 - Broken Access Control", "AC-3", "Top 25 #11",
     "Missing Authorization"),

    (r"idor|insecure.direct.object|object.reference.*user",
     "CWE-639", "A01:2021 - Broken Access Control", "AC-3", "-",
     "Authorization Bypass Through User-Controlled Key"),

    (r"csrf|cross.site.request.forgery|missing.csrf|no.csrf.token",
     "CWE-352", "A01:2021 - Broken Access Control", "SC-23", "Top 25 #9",
     "Cross-Site Request Forgery (CSRF)"),

    # ── Vulnerable Dependencies ───────────────────────────────────────────────
    (r"cve-\d{4}-\d+|known.vulnerability|outdated.depend|vulnerable.version",
     "CWE-1395", "A06:2021 - Vulnerable and Outdated Components", "SA-22", "-",
     "Dependency on Vulnerable Third-Party Component"),

    # ── Security Misconfiguration ─────────────────────────────────────────────
    (r"debug.mode|debug=True|stack.trace.*user|verbose.error",
     "CWE-209", "A05:2021 - Security Misconfiguration", "SI-11", "-",
     "Generation of Error Message Containing Sensitive Information"),

    (r"default.credential|default.password|admin.admin|change.default",
     "CWE-1188", "A05:2021 - Security Misconfiguration", "CM-6", "-",
     "Insecure Default Initialization of Resource"),

    (r"cors.*\*|allow.all.origin|wildcard.cors",
     "CWE-942", "A05:2021 - Security Misconfiguration", "SC-8", "-",
     "Permissive Cross-domain Policy with Untrusted Domains"),

    # ── Logging / Monitoring ──────────────────────────────────────────────────
    (r"no.logging|missing.log|audit.trail|insufficient.log",
     "CWE-778", "A09:2021 - Security Logging and Monitoring Failures", "AU-2", "-",
     "Insufficient Logging"),

    (r"sensitive.*log|log.*sensitive|log.*pii|log.*password",
     "CWE-532", "A09:2021 - Security Logging and Monitoring Failures", "AU-9", "-",
     "Insertion of Sensitive Information into Log File"),

    # ── Supply Chain ──────────────────────────────────────────────────────────
    (r"typosquat|dependency.confusion|malicious.package",
     "CWE-494", "A08:2021 - Software and Data Integrity Failures", "SA-12", "-",
     "Download of Code Without Integrity Check"),

    # ── License / Compliance ──────────────────────────────────────────────────
    (r"gpl.*commercial|agpl.*proprietary|license.violation|copyleft",
     "CWE-664", "N/A - License Compliance", "SA-4", "-",
     "Improper Control of a Resource Through its Lifetime (License)"),

    # ── Quality (not security but trackable) ──────────────────────────────────
    (r"mutable.default|mutable.argument",
     "CWE-1173", "N/A - Code Quality", "SA-11", "-",
     "Improper Use of Validation Framework"),

    (r"exception.*swallow|except.*pass|silent.*fail",
     "CWE-390", "N/A - Code Quality", "SI-11", "-",
     "Detection of Error Condition Without Action"),
]


@dataclass
class ComplianceMapping:
    """Compliance framework mapping for a single finding."""
    cwe:         str = ""       # e.g. "CWE-89"
    cwe_desc:    str = ""       # e.g. "Improper Neutralization of..."
    owasp:       str = ""       # e.g. "A03:2021 - Injection"
    nist:        str = ""       # e.g. "SI-10"
    sans_rank:   str = ""       # e.g. "Top 25 #1"
    confidence:  float = 0.0   # 0.0–1.0 match confidence

    @property
    def has_mapping(self) -> bool:
        return bool(self.cwe)

    def to_dict(self) -> dict:
        import dataclasses
        return dataclasses.asdict(self)


@dataclass
class ComplianceReport:
    """Compliance report for a full review result set."""
    findings:         list[dict]                              = field(default_factory=list)
    by_owasp:         dict[str, list[dict]]                   = field(default_factory=dict)
    by_cwe:           dict[str, list[dict]]                   = field(default_factory=dict)
    by_nist:          dict[str, list[dict]]                   = field(default_factory=dict)
    unmapped_count:   int                                     = 0
    total_findings:   int                                     = 0


def map_finding(
    finding: Any,
    extra_text: str = "",
) -> ComplianceMapping:
    """
    Map a single Finding to compliance frameworks.

    Matches the finding's title and detail against known vulnerability
    patterns and returns the best matching compliance mapping.

    Parameters
    ----------
    finding:    A Finding object or dict with title/detail/severity fields.
    extra_text: Additional context (e.g. surrounding code) to improve matching.
    """
    title  = (finding.title  if hasattr(finding, "title")  else finding.get("title",  "")).lower()
    detail = (finding.detail if hasattr(finding, "detail") else finding.get("detail", "")).lower()
    text   = f"{title} {detail} {extra_text.lower()}"

    best_match: ComplianceMapping | None = None
    best_score = 0.0

    for pattern, cwe, owasp, nist, sans, desc in _MAPPINGS:
        try:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                # Score: more keyword matches = higher confidence
                score = len(matches) / max(1, len(text.split()))
                if score > best_score:
                    best_score = score
                    best_match = ComplianceMapping(
                        cwe=cwe, cwe_desc=desc, owasp=owasp,
                        nist=nist, sans_rank=sans, confidence=min(1.0, score * 50),
                    )
        except re.error:
            continue

    return best_match or ComplianceMapping()


def map_results(results: dict[str, list[Any]]) -> ComplianceReport:
    """
    Map all findings from a review result to compliance frameworks.

    Returns a ComplianceReport with findings grouped by OWASP, CWE, and NIST.
    """
    report = ComplianceReport()

    for filepath, findings in results.items():
        for f in findings:
            mapping = map_finding(f)
            sev    = f.severity if hasattr(f, "severity") else f.get("severity", "")
            title  = f.title    if hasattr(f, "title")    else f.get("title", "")
            line   = f.line     if hasattr(f, "line")     else f.get("line")

            entry = {
                "filepath": filepath,
                "line":     line,
                "severity": sev,
                "title":    title,
                "cwe":      mapping.cwe,
                "cwe_desc": mapping.cwe_desc,
                "owasp":    mapping.owasp,
                "nist":     mapping.nist,
                "sans":     mapping.sans_rank,
            }
            report.findings.append(entry)
            report.total_findings += 1

            if mapping.has_mapping:
                report.by_owasp.setdefault(mapping.owasp, []).append(entry)
                report.by_cwe.setdefault(mapping.cwe, []).append(entry)
                report.by_nist.setdefault(mapping.nist, []).append(entry)
            else:
                report.unmapped_count += 1

    # Sort categories by finding count (most critical first)
    report.by_owasp = dict(sorted(report.by_owasp.items(), key=lambda x: -len(x[1])))
    report.by_cwe   = dict(sorted(report.by_cwe.items(),   key=lambda x: -len(x[1])))

    return report


def render_compliance_report(report: ComplianceReport) -> None:
    """Print a rich compliance report to console."""
    from rich.console import Console
    from rich.table   import Table
    from rich         import box

    console = Console()

    console.print(f"\n[bold]Compliance Mapping Report[/bold]")
    console.print(f"  {report.total_findings} findings · "
                  f"{report.total_findings - report.unmapped_count} mapped · "
                  f"{report.unmapped_count} unmapped\n")

    if report.by_owasp:
        t = Table(box=box.SIMPLE, title="By OWASP Top 10 (2021)")
        t.add_column("OWASP Category",     min_width=35)
        t.add_column("Findings",           justify="right", width=9)
        t.add_column("Critical",           justify="right", width=9)
        for cat, findings in report.by_owasp.items():
            n_crit = sum(1 for f in findings if f.get("severity") == "critical")
            t.add_row(cat, str(len(findings)),
                      f"[bold red]{n_crit}[/bold red]" if n_crit else "0")
        console.print(t)

    if report.by_cwe:
        t2 = Table(box=box.SIMPLE, title="By CWE (Top entries)")
        t2.add_column("CWE",    width=10)
        t2.add_column("Description",   min_width=45)
        t2.add_column("Count",         justify="right", width=7)
        for cwe, findings in list(report.by_cwe.items())[:10]:
            desc = findings[0].get("cwe_desc", "")[:50] if findings else ""
            t2.add_row(cwe, desc, str(len(findings)))
        console.print(t2)


def generate_compliance_html(report: ComplianceReport, title: str = "koda Compliance Report") -> str:
    """Generate a standalone HTML compliance report."""
    owasp_rows = "".join(
        f"<tr><td>{cat}</td><td>{len(fs)}</td>"
        f"<td>{sum(1 for f in fs if f.get('severity')=='critical')}</td></tr>"
        for cat, fs in report.by_owasp.items()
    )
    cwe_rows = "".join(
        f"<tr><td>{cwe}</td>"
        f"<td>{(fs[0].get('cwe_desc','') if fs else '')[:60]}</td>"
        f"<td>{len(fs)}</td></tr>"
        for cwe, fs in list(report.by_cwe.items())[:20]
    )
    finding_rows = "".join(
        f"<tr><td>{f.get('severity','')}</td>"
        f"<td>{f.get('filepath','').split('/')[-1]}</td>"
        f"<td>{f.get('title','')[:60]}</td>"
        f"<td>{f.get('cwe','—')}</td>"
        f"<td>{f.get('owasp','—')}</td></tr>"
        for f in report.findings[:50]
    )
    return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>{title}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0d1117;color:#c9d1d9;padding:24px;}}
h1{{color:#f78166;}}h2{{color:#79c0ff;margin-top:24px;}}
table{{border-collapse:collapse;width:100%;margin-bottom:16px;}}
th{{background:#161b22;padding:8px;text-align:left;border:1px solid #30363d;}}
td{{padding:6px 8px;border:1px solid #21262d;font-size:13px;}}
tr:hover td{{background:#161b22;}}
.critical{{color:#f85149;font-weight:700;}}
.warning{{color:#e3b341;}}
</style></head><body>
<h1>🔍 {title}</h1>
<p>{report.total_findings} findings · {report.total_findings-report.unmapped_count} mapped to compliance frameworks · {report.unmapped_count} unmapped</p>
<h2>OWASP Top 10 (2021)</h2>
<table><tr><th>Category</th><th>Findings</th><th>Critical</th></tr>{owasp_rows}</table>
<h2>CWE Mapping (Top 20)</h2>
<table><tr><th>CWE</th><th>Description</th><th>Count</th></tr>{cwe_rows}</table>
<h2>All Findings</h2>
<table><tr><th>Severity</th><th>File</th><th>Finding</th><th>CWE</th><th>OWASP</th></tr>{finding_rows}</table>
<p style="color:#8b949e;font-size:11px;margin-top:24px;">Generated by koda · CWE data from MITRE · OWASP Top 10 2021</p>
</body></html>"""