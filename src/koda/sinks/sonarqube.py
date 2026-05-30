"""
koda.sinks.sonarqube
─────────────────────
Push koda findings to SonarQube as external issues.

Requires SonarQube 7.2+ with the Generic Issue Import feature.
https://docs.sonarqube.org/latest/analyzing-source-code/importing-external-issues/generic-issue-import-format/

Usage:
    koda review ./src --sink sonarqube

Environment:
    SONAR_HOST_URL    e.g. https://sonar.mycompany.com
    SONAR_TOKEN       project analysis token

The sink writes sonarqube-issues.json in SonarQube's generic format,
then passes it to sonar-scanner via -Dsonar.externalIssuesReportPaths.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any


SEVERITY_MAP = {
    "critical":   "CRITICAL",
    "warning":    "MAJOR",
    "suggestion": "MINOR",
}

TYPE_MAP = {
    "critical":   "BUG",
    "warning":    "CODE_SMELL",
    "suggestion": "CODE_SMELL",
}


def write_generic_format(
    results: dict[str, list[Any]],
    output: Path = Path("sonarqube-issues.json"),
) -> Path:
    """Write findings in SonarQube generic issue import format."""
    sev    = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "suggestion")
    line   = lambda f: f.line     if hasattr(f, "line")     else f.get("line") or 1
    title  = lambda f: f.title    if hasattr(f, "title")    else f.get("title", "")
    detail = lambda f: f.detail   if hasattr(f, "detail")   else f.get("detail", "")

    issues = []
    for filepath, findings in results.items():
        for f in findings:
            issues.append({
                "engineId": "koda",
                "ruleId": f"koda:{_slugify(title(f))}",
                "severity": SEVERITY_MAP.get(sev(f), "MINOR"),
                "type": TYPE_MAP.get(sev(f), "CODE_SMELL"),
                "primaryLocation": {
                    "message": f"{title(f)}: {detail(f)}",
                    "filePath": filepath,
                    "textRange": {
                        "startLine": max(1, int(line(f) or 1)),
                    },
                },
            })

    output.write_text(json.dumps({"issues": issues}, indent=2))
    return output


def push(
    results: dict[str, list[Any]],
    host: str | None = None,
    token: str | None = None,
    project_key: str | None = None,
    output: Path = Path("sonarqube-issues.json"),
    run_scanner: bool = False,
) -> Path:
    """
    Write generic format file, and optionally invoke sonar-scanner.

    If run_scanner=True, requires sonar-scanner on PATH and sets:
        -Dsonar.externalIssuesReportPaths=sonarqube-issues.json
    """
    write_generic_format(results, output)

    if run_scanner:
        sonar_host  = host  or os.environ.get("SONAR_HOST_URL", "")
        sonar_token = token or os.environ.get("SONAR_TOKEN", "")
        proj        = project_key or os.environ.get("SONAR_PROJECT_KEY", "")

        cmd = [
            "sonar-scanner",
            f"-Dsonar.host.url={sonar_host}",
            f"-Dsonar.login={sonar_token}",
            f"-Dsonar.projectKey={proj}",
            f"-Dsonar.externalIssuesReportPaths={output}",
        ]
        subprocess.run(cmd, check=True)

    return output


def _slugify(text: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]", "-", text.lower())[:50].strip("-")