"""
koda — AI-powered developer toolkit.

Quick start:
    from koda import review, Finding, ask

    # Review a directory
    results = review(path="src/")
    for filepath, findings in results.items():
        for f in findings:
            print(f.severity, f.title)

    # Review a single file
    findings = review_file("src/auth.py")

    # One-shot AI question
    answer = ask("What does the auth module do?")

    # Security scans
    from koda import scan_secrets, scan_vuln, scan_licenses
    secrets  = scan_secrets(".")
    vulns    = scan_vuln("requirements.txt")
    licenses = scan_licenses(".")

    # Store and analytics
    from koda import get_store
    store = get_store()
    store.trend(days=30)
    store.worst_files(limit=10)
    store.top_recurring(limit=5)

    # SDK (context manager)
    from koda import Koda
    with Koda() as d:
        result = d.review("src/")
        print(result.summary())

Full CLI:   koda --help
REST API:   koda api serve
Docs:       https://docs.koda.example.com
"""

# ── Version ───────────────────────────────────────────────────────────────────
from koda.security import VERSION as __version__  # noqa: F401

# ── Core types (always needed) ────────────────────────────────────────────────
from koda.finding import (  # noqa: F401
    Finding,
    VALID_SEVERITIES,
    SEVERITY_RANK,
    SEVERITY_COLOR,
)

# ── Core review functions ─────────────────────────────────────────────────────
from koda.reviewer.core import (  # noqa: F401
    review,
    review_file,
)

# ── AI access ─────────────────────────────────────────────────────────────────
from koda.ai import (  # noqa: F401
    ask,
    get_backend,
    set_backend,
)

# ── Security scans ────────────────────────────────────────────────────────────
from koda.secrets import scan_directory as scan_secrets  # noqa: F401
from koda.vuln    import scan_file      as scan_vuln     # noqa: F401
from koda.license_check import (  # noqa: F401
    scan_directory as scan_licenses,
    LicenseScanResult,
)

# ── Infrastructure & config scans ─────────────────────────────────────────────
from koda.iac import scan_directory as scan_iac  # noqa: F401

# ── Autofix ───────────────────────────────────────────────────────────────────
from koda.autofix import fix_file, rollback_file as rollback  # noqa: F401

# ── Store & analytics ─────────────────────────────────────────────────────────
from koda.store import get_store, Store  # noqa: F401
from koda.audit import get_audit_log     # noqa: F401

# ── Tech debt & SLA ───────────────────────────────────────────────────────────
from koda.tech_debt import estimate_debt, render_debt_report, TechDebtEstimate  # noqa: F401

# ── Gates ─────────────────────────────────────────────────────────────────────
from koda.gates import Gate, GateResult, evaluate_gates  # noqa: F401

# ── Config ────────────────────────────────────────────────────────────────────
from koda.config import get as get_config  # noqa: F401

# ── Backends ─────────────────────────────────────────────────────────────────
from koda.backends.base import BackendError  # noqa: F401
from koda.backends.constants import (  # noqa: F401
    ANTHROPIC, OPENAI, OLLAMA, HARNESS,
)

# ── SDK (context-manager wrapper) ─────────────────────────────────────────────
from koda.sdk import Koda  # noqa: F401

# ── Notifications ─────────────────────────────────────────────────────────────
from koda.notifications import check_for_regressions  # noqa: F401

# ── GitHub PR ────────────────────────────────────────────────────────────────
from koda.github_pr import (  # noqa: F401
    post_pr_comments,
    post_pr_summary,
    create_check_run,
    post_pr_walkthrough,
)



# ── Metrics (complexity, duplication, churn) ──────────────────────────────────
from koda.metrics_analysis import (  # noqa: F401
    compute_metrics,
    render_metrics,
    FileMetrics,
)

# ── Workspace context (cross-file awareness) ──────────────────────────────────
from koda.workspace_context import (  # noqa: F401
    build_context_map,
    build_import_graph,
    get_cross_file_context,
)

# ── Automatic fix PRs ─────────────────────────────────────────────────────────
from koda.fix_pr import (  # noqa: F401
    open_fix_pr,
    open_fix_prs_for_results,
)

# ── Coverage gate ─────────────────────────────────────────────────────────────
from koda.coverage_integration import coverage_gate  # noqa: F401


# ── Feedback learning ─────────────────────────────────────────────────────────
from koda.learn import (  # noqa: F401
    get_learned_ignores,
    build_feedback_block,
    apply_auto_ignore,
    learning_summary,
)

__all__ = [
    # Version (accessible as koda.__version__)
    # Core types
    "Finding", "VALID_SEVERITIES", "SEVERITY_RANK", "SEVERITY_COLOR",
    # Review
    "review", "review_file",
    # AI
    "ask", "get_backend", "set_backend",
    # Scans
    "scan_secrets", "scan_vuln", "scan_licenses", "scan_iac",
    "LicenseScanResult",
    # Fix
    "fix_file", "rollback",
    # Store
    "get_store", "Store", "get_audit_log",
    # Analytics
    "estimate_debt", "render_debt_report", "TechDebtEstimate",
    # Gates
    "Gate", "GateResult", "evaluate_gates",
    # Config
    "get_config",
    # Backends
    "BackendError", "ANTHROPIC", "OPENAI", "OLLAMA", "HARNESS",
    # SDK
    "Koda",
    # Notifications
    "check_for_regressions",
    # GitHub PR
    "post_pr_comments", "post_pr_summary",
    "create_check_run", "post_pr_walkthrough",

    # Metrics
    "compute_metrics", "render_metrics", "FileMetrics",
    # Workspace
    "build_context_map", "build_import_graph", "get_cross_file_context",
    # Fix PRs
    "open_fix_pr", "open_fix_prs_for_results",
    # Coverage
    "coverage_gate",
]