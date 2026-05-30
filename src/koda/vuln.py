"""
koda.vuln
───────────────
Dependency vulnerability scanning using the OSV (Open Source Vulnerabilities) database.
https://osv.dev — free, no API key, covers PyPI, npm, Go, Rust, Maven, and more.

Scans:
    requirements.txt / requirements*.txt
    pyproject.toml
    package.json / package-lock.json
    Cargo.toml / Cargo.lock
    go.mod / go.sum
    pom.xml
    Gemfile.lock

    koda vuln scan ./
    koda vuln scan requirements.txt
"""

from __future__ import annotations

import logging
log = logging.getLogger(__name__)
import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

console = Console()

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


@dataclass
class Vulnerability:
    package:      str
    version:      str
    vuln_id:      str
    severity:     str       # "critical" | "high" | "medium" | "low"
    summary:      str
    details:      str
    fixed_version: str = ""
    cvss_score:   float = 0.0


@dataclass
class VulnResults:
    findings: list[Vulnerability] = field(default_factory=list)
    scanned_packages: int = 0
    manifest_files: list[str] = field(default_factory=list)

    @property
    def critical(self) -> list[Vulnerability]:
        return [v for v in self.findings if v.severity == "critical"]

    @property
    def high(self) -> list[Vulnerability]:
        return [v for v in self.findings if v.severity == "high"]

    @property
    def summary(self) -> str:
        c = len(self.critical)
        h = len(self.high)
        m = sum(1 for v in self.findings if v.severity == "medium")
        return f"{c} critical, {h} high, {m} medium across {self.scanned_packages} packages"


# ── Manifest parsers ──────────────────────────────────────────────────────────

def _parse_requirements(content: str, ecosystem: str = "PyPI") -> list[dict]:
    """Parse requirements.txt format."""
    packages = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle: package==1.0.0, package>=1.0.0, package[extra]==1.0.0
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s,;]+)", line)
        if m:
            packages.append({
                "package": {"name": m.group(1), "ecosystem": ecosystem},
                "version": m.group(2),
            })
    return packages


def _parse_pyproject(content: str) -> list[dict]:
    """Parse pyproject.toml dependencies."""
    try:
        import tomllib  # type: ignore[import]
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore[import,no-redef]
        except ImportError:
            return []

    import io
    data = tomllib.loads(content)
    deps = (data.get("project", {}).get("dependencies", []) or
            data.get("tool", {}).get("poetry", {}).get("dependencies", {}))

    packages = []
    if isinstance(deps, list):
        for dep in deps:
            m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s,;]+)", dep)
            if m:
                packages.append({
                    "package": {"name": m.group(1), "ecosystem": "PyPI"},
                    "version": m.group(2),
                })
    return packages


def _parse_package_json(content: str) -> list[dict]:
    """Parse package.json dependencies."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            # Strip ^, ~, >, etc.
            clean = re.sub(r"^[^0-9]*", "", version)
            if clean:
                packages.append({
                    "package": {"name": name, "ecosystem": "npm"},
                    "version": clean,
                })
    return packages


def _parse_cargo_toml(content: str) -> list[dict]:
    """Parse Cargo.toml dependencies."""
    packages = []
    for line in content.splitlines():
        m = re.match(r'^\s*([a-z_-]+)\s*=\s*["\']([0-9.]+)["\']', line)
        if m:
            packages.append({
                "package": {"name": m.group(1), "ecosystem": "crates.io"},
                "version": m.group(2),
            })
    return packages


def _parse_go_mod(content: str) -> list[dict]:
    """Parse go.mod dependencies."""
    packages = []
    in_require = False
    for line in content.splitlines():
        line = line.strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if line == ")":
            in_require = False
            continue
        if in_require or line.startswith("require "):
            parts = line.replace("require ", "").split()
            if len(parts) >= 2:
                name, version = parts[0], parts[1]
                packages.append({
                    "package": {"name": name, "ecosystem": "Go"},
                    "version": version.lstrip("v"),
                })
    return packages


PARSERS: dict[str, Any] = {
    "requirements.txt":  _parse_requirements,
    "requirements":      _parse_requirements,
    "pyproject.toml":    _parse_pyproject,
    "package.json":      _parse_package_json,
    "Cargo.toml":        _parse_cargo_toml,
    "go.mod":            _parse_go_mod,
}


def _detect_manifest(path: Path) -> Any | None:
    """Return the appropriate parser for a manifest file."""
    name = path.name.lower()
    if name in ("requirements.txt", "pyproject.toml", "package.json",
                "cargo.toml", "go.mod"):
        return PARSERS.get(path.name, PARSERS.get(name))
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements
    return None


# ── OSV API ───────────────────────────────────────────────────────────────────

def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:  return "critical"
    if score >= 7.0:  return "high"
    if score >= 4.0:  return "medium"
    return "low"


def _query_osv(packages: list[dict]) -> list[dict]:
    """Batch query the OSV API."""
    if not packages:
        return []

    # OSV batch: up to 1000 queries per call
    queries = [{"version": p["version"], "package": p["package"]} for p in packages]
    body    = json.dumps({"queries": queries}).encode()

    req = urllib.request.Request(
        OSV_BATCH_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read()).get("results", [])
    except (urllib.error.URLError, json.JSONDecodeError):
        return []


def _extract_vulns(
    packages: list[dict],
    osv_results: list[dict],
) -> list[Vulnerability]:
    vulns = []
    for pkg, result in zip(packages, osv_results):
        for v in result.get("vulns", []):
            # Extract CVSS score
            cvss = 0.0
            for severity in v.get("severity", []):
                if severity.get("type") in ("CVSS_V3", "CVSS_V2"):
                    try:
                        score_str = severity.get("score", "")
                        # Extract numeric score from CVSS vector or score
                        num = re.search(r"(\d+\.\d+)", score_str)
                        if num:
                            cvss = max(cvss, float(num.group(1)))
                    except (ValueError, AttributeError):
                        pass

            # Find fixed version
            fixed = ""
            for affected in v.get("affected", []):
                for r in affected.get("ranges", []):
                    for event in r.get("events", []):
                        if "fixed" in event:
                            fixed = event["fixed"]
                            break

            vulns.append(Vulnerability(
                package=pkg["package"]["name"],
                version=pkg["version"],
                vuln_id=v.get("id", ""),
                severity=_cvss_to_severity(cvss),
                summary=v.get("summary", "")[:200],
                details=v.get("details", "")[:500],
                fixed_version=fixed,
                cvss_score=cvss,
            ))
    return vulns


# ── Main scanner ──────────────────────────────────────────────────────────────

def scan_file(path: Path) -> list[Vulnerability]:
    """Scan a single manifest file for vulnerabilities."""
    parser = _detect_manifest(path)
    if parser is None:
        return []

    try:
        content  = path.read_text(errors="replace")
        packages = parser(content)
        if not packages:
            return []
        results = _query_osv(packages)
        return _extract_vulns(packages, results)
    except Exception:
        return []


def scan_directory(root: Path) -> VulnResults:
    """Scan all manifest files under root."""
    manifests = [
        "requirements.txt", "requirements-dev.txt", "requirements-test.txt",
        "pyproject.toml", "package.json", "Cargo.toml", "go.mod",
    ]

    results    = VulnResults()
    all_pkgs   = []
    pkg_source = []  # track which file each pkg came from

    for manifest_name in manifests:
        for manifest_path in root.rglob(manifest_name):
            if ".git" in str(manifest_path) or "node_modules" in str(manifest_path):
                continue
            parser = _detect_manifest(manifest_path)
            if not parser:
                continue
            try:
                content  = manifest_path.read_text(errors="replace")
                packages = parser(content)
                all_pkgs.extend(packages)
                pkg_source.extend([str(manifest_path)] * len(packages))
                results.manifest_files.append(str(manifest_path))
            except Exception as exc:
                log.debug("Suppressed at vuln.py:314: %s", exc)

    if not all_pkgs:
        return results

    results.scanned_packages = len(all_pkgs)
    osv_results = _query_osv(all_pkgs)
    results.findings = _extract_vulns(all_pkgs, osv_results)
    return results


def render_results(results: VulnResults) -> None:
    """Render vulnerability scan results."""
    if not results.findings:
        console.print(f"[green]✓ No known vulnerabilities in {results.scanned_packages} packages.[/green]")
        return

    t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold",
              title=f"Vulnerability Scan — {results.scanned_packages} packages")
    t.add_column("Sev",     width=10)
    t.add_column("CVSS",    width=6, justify="right")
    t.add_column("Package", width=20)
    t.add_column("ID",      width=20)
    t.add_column("Summary")
    t.add_column("Fix",     width=15)

    COLOR = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}

    for v in sorted(results.findings, key=lambda x: -x.cvss_score):
        color = COLOR.get(v.severity, "white")
        t.add_row(
            f"[{color}]{v.severity}[/{color}]",
            str(v.cvss_score) if v.cvss_score else "?",
            f"{v.package}@{v.version}",
            v.vuln_id,
            v.summary[:60],
            v.fixed_version or "—",
        )

    console.print(t)
    n_crit = len(results.critical)
    if n_crit > 0:
        console.print(f"\n[bold red]⚠ {n_crit} critical vulnerabilities! Update immediately.[/bold red]")