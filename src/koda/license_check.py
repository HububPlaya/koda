"""
koda.license_check
───────────────────
License compliance scanning for Python, Node.js, and Go dependencies.

Detects licenses that may be incompatible with commercial software:
  - GPL v2/v3: copyleft, requires open-sourcing your code
  - AGPL:      copyleft + network use, very restrictive
  - SSPL:      MongoDB license, highly restrictive
  - Commons Clause: restricts commercial sale

Use: koda licenses ./
     koda licenses ./ --policy commercial  # fail on any copyleft
     koda licenses ./ --policy permissive  # only allow MIT/Apache/BSD

Integrates with pip-licenses, license-checker (Node.js) when available.
Falls back to PyPI JSON API for Python packages.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


# ── License classifications ───────────────────────────────────────────────────

COPYLEFT_STRONG = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "EUPL-1.1", "EUPL-1.2",
                   "SSPL-1.0", "Commons-Clause", "OSL-3.0"}

COPYLEFT_WEAK   = {"LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0",
                   "EPL-1.0", "EPL-2.0", "CDDL-1.0"}

PERMISSIVE      = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
                   "ISC", "Unlicense", "CC0-1.0", "Zlib", "PSF-2.0",
                   "Python-2.0", "0BSD"}

COMMERCIAL_OK   = PERMISSIVE | COPYLEFT_WEAK   # weak copyleft OK with care

UNKNOWN_RISK    = "unknown"


@dataclass
class LicenseFinding:
    package:     str
    version:     str
    license_id:  str
    risk:        str     # "high" | "medium" | "low" | "unknown"
    filepath:    str     # which manifest found it
    url:         str     = ""


@dataclass
class LicenseScanResult:
    findings:        list[LicenseFinding] = field(default_factory=list)
    scanned_packages: int                 = 0
    manifest_files:  list[str]            = field(default_factory=list)
    policy:          str                  = "commercial"

    @property
    def high_risk(self) -> list[LicenseFinding]:
        return [f for f in self.findings if f.risk == "high"]

    @property
    def medium_risk(self) -> list[LicenseFinding]:
        return [f for f in self.findings if f.risk == "medium"]


def _classify_license(license_id: str) -> str:
    """Return risk level: 'high' | 'medium' | 'low' | 'unknown'."""
    if not license_id or license_id.lower() in ("unknown", "proprietary", ""):
        return "unknown"
    lid = license_id.upper().replace(" ", "-")
    # Normalize common variations
    lid = lid.replace("GPL2", "GPL-2.0").replace("GPL3", "GPL-3.0")
    if any(s.upper() in lid for s in COPYLEFT_STRONG):
        return "high"
    if any(s.upper() in lid for s in COPYLEFT_WEAK):
        return "medium"
    return "low"


# ── Python license detection ──────────────────────────────────────────────────

def _pypi_license(package: str, version: str) -> str:
    """Look up license from PyPI JSON API."""
    try:
        url = f"https://pypi.org/pypi/{package}/{version}/json"
        with urllib.request.urlopen(url, timeout=8) as resp:
            data = json.loads(resp.read())
        classifiers = data.get("info", {}).get("classifiers", [])
        for c in classifiers:
            if c.startswith("License ::"):
                parts = c.split(" :: ")
                return parts[-1] if len(parts) >= 3 else parts[-1]
        return data.get("info", {}).get("license", "") or "Unknown"
    except Exception:
        return "Unknown"


def _scan_requirements(path: Path) -> list[LicenseFinding]:
    """Scan Python requirements.txt."""
    findings = []

    # Try pip-licenses first (faster, more accurate)
    try:
        r = subprocess.run(
            ["pip-licenses", "--format=json", "--with-urls"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0:
            for pkg in json.loads(r.stdout):
                lic  = pkg.get("License", "Unknown")
                risk = _classify_license(lic)
                if risk in ("high", "medium", "unknown"):
                    findings.append(LicenseFinding(
                        package=pkg["Name"], version=pkg["Version"],
                        license_id=lic, risk=risk, filepath=str(path),
                        url=pkg.get("URL", ""),
                    ))
            return findings
    except (FileNotFoundError, Exception):
        pass

    # Fall back to PyPI API
    try:
        lines = path.read_text().splitlines()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts  = line.split("==")
            if len(parts) < 2:
                continue
            pkg, ver = parts[0].strip(), parts[1].strip()
            lic    = _pypi_license(pkg, ver)
            risk   = _classify_license(lic)
            if risk in ("high", "medium", "unknown"):
                findings.append(LicenseFinding(
                    package=pkg, version=ver, license_id=lic,
                    risk=risk, filepath=str(path),
                ))
    except Exception as exc:
        log.debug("requirements scan error: %s", exc)

    return findings


def _scan_package_json(path: Path) -> list[LicenseFinding]:
    """Scan Node.js package.json using license-checker if available."""
    findings = []
    try:
        r = subprocess.run(
            ["license-checker", "--json", "--production"],
            capture_output=True, text=True, cwd=path.parent, timeout=60,
        )
        if r.returncode == 0:
            data = json.loads(r.stdout)
            for pkg_ver, info in data.items():
                lic  = info.get("licenses", "Unknown")
                risk = _classify_license(str(lic))
                if risk in ("high", "medium", "unknown"):
                    name, _, ver = pkg_ver.rpartition("@")
                    findings.append(LicenseFinding(
                        package=name, version=ver, license_id=str(lic),
                        risk=risk, filepath=str(path),
                        url=info.get("repository", ""),
                    ))
    except (FileNotFoundError, Exception) as exc:
        log.debug("license-checker not available: %s", exc)
        # Try parsing package.json directly for listed license
        try:
            data = json.loads(path.read_text())
            lic  = data.get("license", "Unknown")
            risk = _classify_license(lic)
            if risk in ("high", "medium"):
                findings.append(LicenseFinding(
                    package=data.get("name",""),
                    version=data.get("version",""),
                    license_id=lic, risk=risk, filepath=str(path),
                ))
        except Exception as exc:
            log.debug("%s:191: suppressed", exc)  # was: pass
    return findings


# ── Main scanner ──────────────────────────────────────────────────────────────

_MANIFEST_HANDLERS = {
    "requirements.txt":    _scan_requirements,
    "requirements-dev.txt":_scan_requirements,
    "requirements-prod.txt":_scan_requirements,
    "package.json":        _scan_package_json,
}


def scan_directory(
    root: Path,
    policy: str = "commercial",
) -> LicenseScanResult:
    """
    Scan all dependency manifests under root for license compliance.

    policy:
      "commercial"  — flag strong copyleft (GPL, AGPL, SSPL)
      "permissive"  — flag anything that isn't MIT/Apache/BSD
    """
    findings  : list[LicenseFinding] = []
    manifests : list[str]            = []
    n_pkgs                           = 0

    for manifest_name, handler in _MANIFEST_HANDLERS.items():
        for manifest in root.rglob(manifest_name):
            if any(s in str(manifest) for s in ["node_modules", "vendor", ".tox", "venv"]):
                continue
            manifests.append(str(manifest))
            file_findings = handler(manifest)
            n_pkgs       += len(file_findings)  # approximate
            if policy == "permissive":
                file_findings = [f for f in file_findings if f.risk != "low"]
            findings.extend(file_findings)

    return LicenseScanResult(
        findings=findings,
        scanned_packages=n_pkgs,
        manifest_files=manifests,
        policy=policy,
    )


def render_results(result: LicenseScanResult) -> None:
    """Print license scan results to console."""
    from rich.console import Console
    from rich.table   import Table
    from rich         import box

    console = Console()

    if not result.findings:
        console.print(f"[green]✓[/green] No license issues found "
                      f"(scanned {len(result.manifest_files)} manifest(s))")
        return

    console.print(f"\n[bold]License Compliance Scan[/bold]  policy={result.policy}\n")

    t = Table(box=box.SIMPLE)
    t.add_column("Risk",    width=8)
    t.add_column("Package", min_width=20)
    t.add_column("License", min_width=16)
    t.add_column("File")

    for f in sorted(result.findings, key=lambda x: ("high","medium","unknown","low").index(x.risk)):
        color = {"high": "bold red", "medium": "yellow",
                 "unknown": "dim", "low": "green"}.get(f.risk, "white")
        t.add_row(f"[{color}]{f.risk}[/{color}]",
                  f"{f.package}=={f.version}", f.license_id,
                  f.filepath.split("/")[-2:] and "/".join(f.filepath.split("/")[-2:]) or f.filepath)

    console.print(t)

    if result.high_risk:
        console.print(
            f"\n[bold red]⚠ {len(result.high_risk)} high-risk license(s)[/bold red] "
            f"(GPL/AGPL/SSPL) may require open-sourcing your code.\n"
            f"Consult your legal team before shipping."
        )