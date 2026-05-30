"""
koda.cli
─────────
CLI entry point. Commands are organized into focused modules:

    cli/review.py       — koda review, diff-only, streaming
    cli/store.py        — koda store trend/worst/runs/export/compare
    cli/integrations.py — koda secrets, iac, issue, notify
    cli/analysis.py     — koda profile, queries, explain, diff, test-gen, docs
    cli/fix.py          — koda fix, rollback, appeal
    cli/server.py       — koda serve, api, github-app
    cli/workflow.py     — koda chat, schedule, multirepo, watch
    cli/config.py       — koda init, config chain/validate/show, ignore
    cli/system.py       — koda doctor, upgrade, completion, budget, vuln, sla
    cli/main.py         — root Click group, global options
"""

from koda.cli.main import main  # noqa: F401

__all__ = ["main"]