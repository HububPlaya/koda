"""
koda.sdk
─────────
Clean public Python API for koda. Import this, don't shell out to the CLI.

Quick start:
    from koda.sdk import Koda

    ai = Koda(backend="anthropic", api_key="sk-ant-...")
    results = ai.review("./src")
    print(results.summary)

    # With budget guard
    ai = Koda(budget_daily_usd=5.0)
    results = ai.review("./src", parallel=8)

    # Secrets scan
    secrets = ai.scan_secrets("./src")

    # IaC review
    iac = ai.review_iac("./infrastructure")

    # Auto-fix
    fixed = ai.fix("./src/auth.py", severity=["critical"])

    # Cost estimate
    est = ai.estimate_cost("./src")
    print(f"Will cost ~${est.total_cost_usd:.3f}")
"""

from __future__ import annotations

import dataclasses
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator


# ── Result types ──────────────────────────────────────────────────────────────

# Import canonical Finding type — SDK re-exports from reviewer.core
# This eliminates the three-Finding-type problem
from koda.reviewer.core import Finding  # noqa: F401 (re-export)

# SDK-specific result wrappers use the same Finding type


@dataclass
class ReviewResults:
    findings: dict[str, list[Finding]]   # filepath → findings
    run_id: int | None = None
    elapsed_seconds: float = 0.0
    cached_files: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def all_findings(self) -> list[Finding]:
        return [f for fs in self.findings.values() for f in fs]

    @property
    def critical(self) -> list[Finding]:
        return [f for f in self.all_findings if f.severity == "critical"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.all_findings if f.severity == "warning"]

    @property
    def suggestions(self) -> list[Finding]:
        return [f for f in self.all_findings if f.severity == "suggestion"]

    @property
    def summary(self) -> str:
        return (f"{len(self.critical)} critical, {len(self.warnings)} warnings, "
                f"{len(self.suggestions)} suggestions across {len(self.findings)} files")

    def to_sarif(self, output: Path) -> Path:
        from koda.sinks.sarif import write_sarif
        # Convert to internal Finding type
        from koda.reviewer.core import Finding as InternalFinding
        internal = {
            fp: [InternalFinding(f.severity, f.line, f.title, f.detail) for f in findings]
            for fp, findings in self.findings.items()
        }
        return write_sarif(internal, output)

    def to_dict(self) -> dict:
        return {
            fp: [dataclasses.asdict(f) for f in findings]
            for fp, findings in self.findings.items()
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


@dataclass
class SecretResults:
    findings: dict[str, list[Any]]

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.findings.values())

    @property
    def has_critical(self) -> bool:
        return any(
            f.severity == "critical"
            for fs in self.findings.values()
            for f in fs
        )


@dataclass
class IaCResults:
    findings: dict[str, list[Any]]

    @property
    def summary(self) -> str:
        all_f = [f for fs in self.findings.values() for f in fs]
        n_crit = sum(1 for f in all_f if f.severity == "critical")
        n_warn = sum(1 for f in all_f if f.severity == "warning")
        return f"{n_crit} critical, {n_warn} warnings across {len(self.findings)} IaC files"


@dataclass
class FixResult:
    filepath: str
    applied: int
    skipped: int
    diffs: list[str]


@dataclass
class CostEstimate:
    model: str
    files: int
    input_tokens: int
    output_tokens: int
    total_cost_usd: float
    cached_files: int = 0


# ── Main SDK class ────────────────────────────────────────────────────────────

class Koda:
    """
    Main entry point for the koda SDK.

    Parameters
    ----------
    backend:        AI provider — 'anthropic' | 'openai' | 'ollama' | 'harness'
    api_key:        API key (falls back to env vars)
    model:          Model name override
    budget_daily_usd:   Hard daily spending cap in USD
    budget_weekly_usd:  Hard weekly spending cap in USD
    budget_per_run_usd: Hard per-run spending cap in USD
    on_finding:     Optional callback called for each finding as it's discovered
    quiet:          Suppress Rich console output (default False)
    """

    def __init__(
        self,
        backend: str = "anthropic",
        api_key: str | None = None,
        model: str | None = None,
        budget_daily_usd: float | None = None,
        budget_weekly_usd: float | None = None,
        budget_per_run_usd: float | None = None,
        on_finding: Callable[[Finding], None] | None = None,
        quiet: bool = False,
    ) -> None:
        self._backend_name = backend
        self._api_key       = api_key
        self._model         = model
        self._on_finding    = on_finding
        self._quiet         = quiet

        # Configure backend
        if api_key:
            os.environ[f"{backend.upper()}_API_KEY"] = api_key
        os.environ["KODA_BACKEND"] = backend
        if model:
            os.environ["KODA_MODEL"] = model

        import koda.ai as _ai
        _ai._backend = None  # reset so env vars take effect

        # Budget
        budget_cfg: dict = {}
        if budget_daily_usd:
            budget_cfg["daily_usd"] = budget_daily_usd
        if budget_weekly_usd:
            budget_cfg["weekly_usd"] = budget_weekly_usd
        if budget_per_run_usd:
            budget_cfg["per_run_usd"] = budget_per_run_usd

        from koda.budget import BudgetGuard
        self._budget = BudgetGuard(config=budget_cfg) if budget_cfg else None

    # ── Review ────────────────────────────────────────────────────────────────

    def review(
        self,
        path: str | Path = ".",
        extensions: list[str] | None = None,
        parallel: int = 4,
        changed_only: bool = False,
        since_ref: str = "HEAD~1",
        context_aware: bool = False,
        check_budget: bool = True,
    ) -> ReviewResults:
        """
        Review source files under path.

        Returns ReviewResults with findings, summary, and metadata.
        Never raises on per-file errors — failed files appear in results.errors.
        """
        import time
        from koda.reviewer.core import review as _review
        from koda.reviewer.core import Finding as InternalFinding

        p = Path(path)

        # Budget check
        if check_budget and self._budget:
            from koda.cost import estimate as _estimate
            from koda.cache import repo_files, find_git_root
            from koda import config as cfg
            conf  = cfg.get()
            exts  = set(extensions or conf.review_extensions)
            root  = find_git_root(p) or p
            files = repo_files(root, exts, conf.review_ignore_paths)
            est   = _estimate(files, model=self._model)
            try:
                self._budget.check_estimate(est)
            except Exception as exc:
                raise

        t0 = time.perf_counter()
        raw = _review(
            path=p,
            extensions=set(extensions) if extensions else None,
            parallel=parallel,
            changed_only=changed_only,
            since_ref=since_ref,
            context_aware=context_aware,
        )
        elapsed = time.perf_counter() - t0

        findings: dict[str, list[Finding]] = {}
        for fp, internal_findings in raw.items():
            sdk_findings = []
            for f in internal_findings:
                sdk_f = Finding(
                    severity=f.severity if hasattr(f,"severity") else f.get("severity","suggestion"),
                    line=f.line if hasattr(f,"line") else f.get("line"),
                    title=f.title if hasattr(f,"title") else f.get("title",""),
                    detail=f.detail if hasattr(f,"detail") else f.get("detail",""),
                )
                sdk_findings.append(sdk_f)
                if self._on_finding:
                    self._on_finding(sdk_f)
            findings[fp] = sdk_findings

        return ReviewResults(
            findings=findings,
            elapsed_seconds=elapsed,
        )

    # ── Secrets ───────────────────────────────────────────────────────────────

    def scan_secrets(self, path: str | Path = ".") -> SecretResults:
        """Scan for hardcoded secrets. Zero API cost."""
        from koda.secrets import scan_directory, scan_file
        p = Path(path)
        if p.is_file():
            findings = scan_file(p)
            raw = {str(p): findings} if findings else {}
        else:
            raw = scan_directory(p)
        return SecretResults(findings=raw)

    # ── IaC ───────────────────────────────────────────────────────────────────

    def review_iac(self, path: str | Path = ".") -> IaCResults:
        """Review Infrastructure-as-Code files."""
        from koda.iac import scan_directory, scan_file
        p = Path(path)
        if p.is_file():
            findings = scan_file(p)
            raw = {str(p): findings} if findings else {}
        else:
            raw = scan_directory(p)
        return IaCResults(findings=raw)

    # ── Fix ───────────────────────────────────────────────────────────────────

    def fix(
        self,
        path: str | Path,
        severity: list[str] | None = None,
        dry_run: bool = True,
    ) -> FixResult:
        """Auto-apply AI fixes. Default dry_run=True for safety."""
        from koda.autofix import fix_file, fix_directory
        p = Path(path)
        sevs = severity or ["critical", "warning"]

        if p.is_file():
            results = fix_file(p, severity_filter=sevs, dry_run=dry_run, yes=True)
        else:
            all_results = fix_directory(p, severity_filter=sevs, dry_run=dry_run, yes=True)
            results = [r for rs in all_results.values() for r in rs]

        applied = sum(1 for r in results if r.applied)
        return FixResult(
            filepath=str(p),
            applied=applied,
            skipped=len(results) - applied,
            diffs=[r.diff for r in results if r.diff],
        )

    # ── Cost estimate ─────────────────────────────────────────────────────────

    def estimate_cost(
        self,
        path: str | Path = ".",
        extensions: list[str] | None = None,
    ) -> CostEstimate:
        """Estimate API cost without making any calls."""
        from koda.cost import estimate as _estimate
        from koda.cache import repo_files, find_git_root
        from koda import config as cfg

        p    = Path(path)
        conf = cfg.get()
        exts = set(extensions or conf.review_extensions)
        root = find_git_root(p) or p if p.is_dir() else p.parent
        files = [p] if p.is_file() else repo_files(root, exts, conf.review_ignore_paths)
        est   = _estimate(files, model=self._model)

        return CostEstimate(
            model=est.model,
            files=est.files,
            input_tokens=est.input_tokens,
            output_tokens=est.output_tokens,
            total_cost_usd=est.total_cost_usd,
            cached_files=est.cached_files,
        )

    # ── Explain ───────────────────────────────────────────────────────────────

    def explain(self, path: str | Path, function: str | None = None) -> str:
        """Explain a file or function in plain English."""
        from koda.explainer import explain_file, explain_overview
        p = Path(path)
        if p.is_dir():
            return explain_overview(p)
        return explain_file(p, function=function)

    # ── Diff / PR description ─────────────────────────────────────────────────

    def generate_pr_description(
        self,
        from_ref: str = "main",
        to_ref: str = "HEAD",
        diff_text: str | None = None,
    ) -> str:
        """Generate a PR description from a git diff."""
        from koda.diff import generate_pr_description
        return generate_pr_description(
            diff_text=diff_text, from_ref=from_ref, to_ref=to_ref
        )

    # ── Budget ────────────────────────────────────────────────────────────────

    @property
    def budget_status(self):
        """Current budget status."""
        if self._budget:
            return self._budget.status()
        return None

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(self) -> "Koda":
        return self


    # ── New features added after initial SDK release ──────────────────────────

    def vuln_scan(self, path: str = ".") -> "ReviewResult":
        """Scan dependencies for known vulnerabilities via OSV."""
        from koda.vuln import scan_file as _scan  # noqa: PLC0415
        from pathlib import Path as _P             # noqa: PLC0415
        results: dict = {}
        p = _P(path)
        manifests = [p] if p.is_file() else (
            list(p.rglob("requirements*.txt")) + list(p.rglob("package.json"))
        )
        for manifest in manifests[:5]:
            r = _scan(manifest)
            if hasattr(r, "vulnerabilities") and r.vulnerabilities:
                results[str(manifest)] = r.vulnerabilities
        return ReviewResult(results)

    def license_check(self, path: str = ".", policy: str = "commercial"):
        """Scan dependencies for license compliance. Returns LicenseScanResult."""
        from koda.license_check import scan_directory  # noqa: PLC0415
        from pathlib import Path as _P                  # noqa: PLC0415
        return scan_directory(_P(path), policy=policy)

    def tech_debt(self, hourly_rate: float = 150.0):
        """Estimate tech debt cost from stored findings. Returns TechDebtEstimate."""
        from koda.store import get_store                    # noqa: PLC0415
        from koda.tech_debt import estimate_debt            # noqa: PLC0415
        from koda.finding import Finding as _Finding        # noqa: PLC0415
        store   = get_store()
        runs    = store.recent_runs(limit=1)
        if not runs:
            from koda.tech_debt import TechDebtEstimate  # noqa: PLC0415
            return TechDebtEstimate(0,0,0,0,0,0,0,hourly_rate)
        raw      = store.run_findings(runs[0]["id"])
        findings = [_Finding.from_dict(f) for f in raw if isinstance(f,dict)]
        results  = {}
        for f in findings:
            fp = f.filepath or "unknown"
            results.setdefault(fp,[]).append(f)
        return estimate_debt(results, hourly_rate=hourly_rate)

    def audit_log(self, days: int = 30):
        """Query the koda audit log. Returns list of AuditEvent."""
        from koda.audit import get_audit_log  # noqa: PLC0415
        return get_audit_log().query(since_days=days)

    def occurrence_count(self, title: str, days: int = 90) -> dict:
        """Count how many times a finding pattern appears across all runs."""
        from koda.store import get_store  # noqa: PLC0415
        return get_store().occurrence_count(title=title, days=days)

    def top_recurring(self, limit: int = 10, days: int = 90) -> list:
        """Return the most frequently occurring findings across all runs."""
        from koda.store import get_store  # noqa: PLC0415
        return get_store().top_recurring(limit=limit, days=days)

    def compare_runs(self, run_a: int, run_b: int) -> dict:
        """Compare two review runs. Returns {new: [...], resolved: [...], unchanged: [...]}."""
        from koda.store import get_store  # noqa: PLC0415
        return get_store().compare_runs(run_a, run_b)

    def delete_user(self, email: str | None = None, username: str | None = None) -> dict:
        """GDPR right to erasure: delete all findings for a user."""
        from koda.store import get_store  # noqa: PLC0415
        return get_store().delete_user_data(email=email, username=username)

    def export_user(self, email: str | None = None, username: str | None = None) -> dict:
        """GDPR right to access: export all findings data for a user."""
        from koda.store import get_store  # noqa: PLC0415
        return get_store().export_user_data(email=email, username=username)

    def ask(self, question: str, path: str | None = None) -> str:
        """One-shot AI question, optionally grounded in a specific file."""
        from koda.ai import ask as _ask   # noqa: PLC0415
        context = ""
        if path:
            try:
                from pathlib import Path as _P  # noqa: PLC0415
                context = f"File {path}:\n```\n{_P(path).read_text(errors='replace')[:4000]}\n```\n\n"
            except OSError:
                pass
        return _ask(
            "You are a helpful code assistant. Answer concisely and accurately.",
            context + question,
            max_tokens=512,
        )

    def pr_walkthrough(self, diff_text: str, pr_number: int | None = None,
                       repo: str | None = None, token: str | None = None) -> str | None:
        """Post a CodeRabbit-style PR walkthrough comment."""
        from koda.github_pr import post_pr_walkthrough  # noqa: PLC0415
        return post_pr_walkthrough(
            results={}, diff_text=diff_text,
            pr_number=pr_number, repo=repo, token=token,
        )

    def quality_metrics(self, path: str = ".") -> list[dict]:
        """Code quality metrics: complexity, duplication, churn per file."""
        from koda.metrics_analysis import compute_metrics  # noqa: PLC0415
        from pathlib import Path as _P                      # noqa: PLC0415
        return compute_metrics(_P(path))

    def coverage_gate(self, coverage_file: str, threshold: float = 80.0) -> dict:
        """Check if coverage meets threshold. Returns {passed, coverage, threshold}."""
        from pathlib import Path as _P                    # noqa: PLC0415
        from koda.coverage_integration import load_coverage_xml  # noqa: PLC0415
        cov = load_coverage_xml(_P(coverage_file))
        pct = getattr(cov, "line_rate", 0) * 100
        return {"passed": pct >= threshold, "coverage_pct": round(pct,2), "threshold": threshold}

    def compliance(
        self,
        results: "dict[str, list]",
        format: str = "dict",
    ) -> "dict":
        """
        Map review findings to OWASP Top 10, CWE, and NIST 800-53.

        Parameters
        ----------
        results:  dict from review() — {filepath: [Finding, ...]}
        format:   "dict" | "html" | "json"

        Returns a ComplianceReport as a dict, or HTML string if format="html".
        """
        from koda.compliance import map_results, generate_compliance_html  # noqa: PLC0415
        report = map_results(results)
        if format == "html":
            return generate_compliance_html(report)
        return {
            "total_findings": report.total_findings,
            "unmapped_count": report.unmapped_count,
            "by_owasp":       {k: len(v) for k,v in report.by_owasp.items()},
            "by_cwe":         {k: len(v) for k,v in report.by_cwe.items()},
            "findings":       report.findings[:100],
        }

    def learn_summary(self, since_days: int = 90) -> "dict":
        """
        Show what koda has learned from your suppression history.

        Returns a summary dict with:
          total_suppressions, total_appeals, prompt_injected,
          auto_ignore_ready, top_patterns, thresholds.

        The injected patterns are automatically added to the system prompt
        before every review — you don't need to call this to benefit from
        learning. Call it to understand what koda has adapted to.
        """
        from koda.learn import learning_summary  # noqa: PLC0415
        return learning_summary(since_days=since_days)

    def suppression_log(
        self,
        since_days: int = 90,
        filepath: "str | None" = None,
        user: "str | None" = None,
    ) -> "list[dict]":
        """
        Return the suppression audit trail.

        Every time a developer uses # koda-ignore (or # devai-ignore, # noqa)
        the event is recorded: filepath, line, finding title, severity,
        marker used, and git author.

        Compliance teams use this to audit who suppressed what and why.
        """
        from koda.audit import get_audit_log  # noqa: PLC0415
        return get_audit_log().query_suppressions(
            since_days=since_days,
            filepath=filepath,
            user=user,
        )


    def __exit__(
        self,
        exc_type: type | None,
        exc_val:  BaseException | None,
        exc_tb:   Any,
    ) -> bool:
        """
        Clean up resources and log any unhandled exception.

        Returns False so exceptions propagate normally.
        Does NOT suppress exceptions — the caller is responsible for handling them.
        """
        # Log any exception that occurred inside the with block
        if exc_type is not None and exc_type is not KeyboardInterrupt:
            log.warning(
                "Koda context manager exiting with exception %s: %s",
                exc_type.__name__, exc_val,
            )
        # Clean up: reset any thread-local state, close temp resources
        try:
            # Reset the backend override if we set one
            import koda.ai as _ai  # noqa: PLC0415
            _ai._backend = None
        except Exception as exc:
            log.debug("Koda cleanup error: %s", exc)

        return False  # Do not suppress exceptions

    def __repr__(self) -> str:
        return f"Koda(backend={self._backend_name!r}, model={self._model!r})"