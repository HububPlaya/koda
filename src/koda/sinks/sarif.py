"""
koda.sinks.sarif
─────────────────
SARIF 2.1.0 output — the industry-standard format for static analysis results.

GitHub natively renders SARIF as PR annotations and Security tab entries.
VS Code, SonarQube, and most commercial SAST tools can import SARIF.

GitHub Actions usage:
    - name: Upload SARIF
      uses: github/codeql-action/upload-sarif@v3
      with:
        sarif_file: koda.sarif
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


SEVERITY_LEVEL = {
    "critical":   "error",
    "warning":    "warning",
    "suggestion": "note",
}


def write_sarif(
    results: dict[str, list[Any]],
    output: Path,
    tool_version: str = "0.1.0",
) -> Path:
    rules: list[dict] = []
    rule_ids: set[str] = set()
    result_entries: list[dict] = []

    sev  = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "suggestion")
    line = lambda f: f.line     if hasattr(f, "line")     else f.get("line") or 1
    title  = lambda f: f.title  if hasattr(f, "title")    else f.get("title", "")
    detail = lambda f: f.detail if hasattr(f, "detail")   else f.get("detail", "")

    for filepath, findings in results.items():
        for f in findings:
            rule_id = _slugify(title(f)) or "koda/finding"

            if rule_id not in rule_ids:
                rule_ids.add(rule_id)
                rules.append({
                    "id": rule_id,
                    "name": title(f),
                    "shortDescription": {"text": title(f)},
                    "defaultConfiguration": {
                        "level": SEVERITY_LEVEL.get(sev(f), "note"),
                    },
                })

            result_entries.append({
                "ruleId": rule_id,
                "level": SEVERITY_LEVEL.get(sev(f), "note"),
                "message": {"text": detail(f)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": filepath, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, int(line(f) or 1))},
                    }
                }],
            })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "koda",
                    "version": tool_version,
                    "informationUri": "https://github.com/yourname/koda",
                    "rules": rules,
                }
            },
            "results": result_entries,
        }],
    }

    output.write_text(json.dumps(sarif, indent=2))
    return output


def _slugify(text: str) -> str:
    import re
    return re.sub(r"[^a-z0-9/]", "-", text.lower())[:64].strip("-")