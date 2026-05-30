"""
koda.iac
─────────
Infrastructure-as-Code review. Same AI pipeline as code review
but with IaC-specific system prompts and file type detection.

Supports:
- Terraform (.tf, .tfvars)
- Dockerfile
- Kubernetes manifests (.yaml/.yml with k8s markers)
- GitHub Actions workflows (.github/workflows/*.yml)
- Docker Compose (docker-compose.yml)
- Helm charts (Chart.yaml, values.yaml)
- Ansible playbooks

    koda iac scan ./infrastructure
    koda iac scan ./  # scans everything including .github/
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from koda.ai import ask
from koda import config as cfg
from koda.cache import get_cache

console = Console()


SYSTEM_TERRAFORM = """\
You are a Terraform and cloud infrastructure security expert.
Review the provided Terraform configuration for:
- Security misconfigurations (open security groups, public S3 buckets, unencrypted storage)
- Missing required tags or naming conventions
- Hardcoded values that should be variables
- Deprecated resource types or arguments
- Missing lifecycle rules, backup policies, or monitoring

Return ONLY a JSON array of findings with keys: severity, line, title, detail.
severity: "critical" | "warning" | "suggestion"
"""

SYSTEM_DOCKERFILE = """\
You are a Docker and container security expert.
Review the provided Dockerfile for:
- Running as root (missing USER instruction)
- Using :latest tags (not pinned versions)
- Exposing unnecessary ports
- Secrets or credentials in ENV/ARG
- Missing HEALTHCHECK
- Large image size issues (not using multi-stage builds)
- Outdated base images

Return ONLY a JSON array of findings with keys: severity, line, title, detail.
"""

SYSTEM_KUBERNETES = """\
You are a Kubernetes security and reliability expert.
Review the provided Kubernetes manifest for:
- Containers running as root or with privileged mode
- Missing resource limits and requests
- Missing liveness/readiness probes
- Permissive RBAC (cluster-admin, wildcard verbs)
- Sensitive data in ConfigMaps instead of Secrets
- Images using :latest or no digest pinning
- Missing network policies
- Deprecated API versions

Return ONLY a JSON array of findings with keys: severity, line, title, detail.
"""

SYSTEM_GITHUB_ACTIONS = """\
You are a GitHub Actions and CI/CD security expert.
Review the provided workflow for:
- Unpinned action versions (using branch refs instead of SHA)
- Overly permissive GITHUB_TOKEN permissions
- Secrets exposed in logs (echo $SECRET)
- Script injection via untrusted inputs
- Missing environment protection rules
- Unnecessary permissions

Return ONLY a JSON array of findings with keys: severity, line, title, detail.
"""

SYSTEM_GENERIC_IAC = """\
You are an infrastructure and DevOps security expert.
Review the provided infrastructure configuration file for security issues,
misconfigurations, best practice violations, and reliability concerns.

Return ONLY a JSON array of findings with keys: severity, line, title, detail.
"""


@dataclass
class IaCFinding:
    severity: str
    line: int | None
    title: str
    detail: str
    file_type: str = ""


IaC_EXTENSIONS = {
    ".tf", ".tfvars", ".tfstate",
    ".yaml", ".yml",
    ".json",
}

IaC_FILENAMES = {
    "Dockerfile", "Dockerfile.dev", "Dockerfile.prod", "Dockerfile.test",
    "docker-compose.yml", "docker-compose.yaml",
    "docker-compose.dev.yml", "docker-compose.prod.yml",
    "Chart.yaml", "values.yaml",
}


def _detect_type(path: Path, source: str) -> str | None:
    """Detect IaC file type."""
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]

    if "dockerfile" in name or name.startswith("dockerfile"):
        return "dockerfile"

    if path.suffix in (".tf", ".tfvars"):
        return "terraform"

    if ".github" in parts and "workflows" in parts:
        return "github_actions"

    if path.suffix in (".yaml", ".yml"):
        if "docker-compose" in name:
            return "docker_compose"
        # K8s detection heuristic
        k8s_markers = ["apiVersion:", "kind:", "metadata:", "spec:"]
        if sum(1 for m in k8s_markers if m in source) >= 2:
            return "kubernetes"
        if "helm" in name or "chart" in name.lower():
            return "helm"
        return "yaml_generic"

    return None


def _get_system(file_type: str) -> str:
    return {
        "terraform":      SYSTEM_TERRAFORM,
        "dockerfile":     SYSTEM_DOCKERFILE,
        "kubernetes":     SYSTEM_KUBERNETES,
        "github_actions": SYSTEM_GITHUB_ACTIONS,
    }.get(file_type, SYSTEM_GENERIC_IAC)


def scan_file(filepath: Path) -> list[IaCFinding]:
    """Review a single IaC file."""
    try:
        source = filepath.read_text(errors="replace")
    except OSError:
        return []

    file_type = _detect_type(filepath, source)
    if file_type is None:
        return []

    conf  = cfg.get()
    cache = get_cache()

    cached = cache.get(source, f"iac:{file_type}", model=conf.model or "")
    if cached:
        console.print(f"[dim]  ↩ cache hit: {filepath}[/dim]")
        return [IaCFinding(**f) for f in cached]

    system = _get_system(file_type)
    prompt = f"File: {filepath} (type: {file_type})\n\n```\n{source[:6000]}\n```"

    try:
        raw  = ask(system, prompt)
        data = json.loads(raw) if raw.strip().startswith("[") else \
               json.loads(raw[raw.find("["):raw.rfind("]")+1]) if "[" in raw else []
    except Exception:
        data = []

    findings = [
        IaCFinding(
            severity=f.get("severity", "suggestion"), line=f.get("line"),
            title=f.get("title", ""), detail=f.get("detail", ""),
            file_type=file_type,
        )
        for f in data
    ]

    cache.set(source, f"iac:{file_type}", [vars(f) for f in findings], model=conf.model or "")
    return findings


def scan_directory(root: Path) -> dict[str, list[IaCFinding]]:
    """Scan all IaC files under root."""
    results: dict[str, list[IaCFinding]] = {}

    # Collect IaC files
    files: list[Path] = []
    for ext in IaC_EXTENSIONS:
        files.extend(root.rglob(f"*{ext}"))
    for name in IaC_FILENAMES:
        files.extend(root.rglob(name))

    # Also scan Dockerfiles without extension
    for f in root.rglob("Dockerfile*"):
        if f not in files:
            files.append(f)

    files = sorted(set(files))

    for f in files:
        if any(skip in str(f) for skip in [".git/","__pycache__/","node_modules/",".devai_cache/"]):
            continue
        console.print(f"[dim]scanning {f} …[/dim]")
        findings = scan_file(f)
        if findings:
            results[str(f)] = findings
            _render_file(f, findings)

    _render_summary(results)
    return results


def _render_file(path: Path, findings: list[IaCFinding]) -> None:
    t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold")
    t.add_column("Sev", width=10); t.add_column("Line", width=6)
    t.add_column("Title", min_width=24); t.add_column("Detail")
    for f in sorted(findings, key=lambda x: {"critical":0,"warning":1,"suggestion":2}.get(x.severity,9)):
        color = {"critical":"bold red","warning":"yellow","suggestion":"cyan"}.get(f.severity,"white")
        t.add_row(f"[{color}]{f.severity}[/{color}]",
                  str(f.line) if f.line else "—", f.title, f.detail)
    console.print(Panel(t, title=f"[bold]{path}[/bold]", border_style="dim"))


def _render_summary(results: dict) -> None:
    all_f = [f for fs in results.values() for f in fs]
    n_crit = sum(1 for f in all_f if f.severity=="critical")
    n_warn = sum(1 for f in all_f if f.severity=="warning")
    console.rule("[bold]IaC Scan Summary[/bold]")
    console.print(f"  [bold red]{n_crit} critical[/bold red]  [yellow]{n_warn} warnings[/yellow]  across {len(results)} file(s)")