"""
koda.store
───────────
Pluggable findings store with schema migrations.
The Store class is the public interface. Backends are in store/backends.py.

Quick start::

    from koda.store import get_store
    store = get_store()
    store.record_run(results)
    store.trend(days=30)
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from koda.store.backends import (  # noqa: F401
    StoreBackend,
    SQLiteBackend,
    PostgreSQLBackend,
    BigQueryBackend,
    _create_backend,
    _backend_registry,
)

log = logging.getLogger(__name__)


class _nullctx:
    """No-op context manager for backends without _con."""
    def __enter__(self): return self
    def __exit__(self, *a): pass

_backend_registry: dict = {
    "sqlite":     SQLiteBackend,
    "postgresql": PostgreSQLBackend,
    "postgres":   PostgreSQLBackend,
    "bigquery":   BigQueryBackend,
}


class Store:
    """
    Public store interface. Wraps whichever backend is configured.
    Delegates all calls through — drop-in replacement for old Store class.
    """
    def __init__(self, backend: StoreBackend | None = None) -> None:
        self._backend = backend or _create_backend()

    def record_run(self, results, **kwargs) -> int:
        run_id = self._backend.record_run(results, **kwargs)
        try:
            self.auto_vacuum()   # keep store bounded
        except Exception:
            pass                 # vacuum failure never blocks a record_run
        return run_id

    def trend(self, days: int = 30) -> list[dict]:
        return self._backend.trend(days)

    def worst_files(self, limit: int = 10, days: int | None = None) -> list[dict]:
        return self._backend.worst_files(limit, days)

    def recent_runs(self, limit: int = 10) -> list[dict]:
        return self._backend.recent_runs(limit)

    def run_findings(self, run_id: int) -> list[dict]:
        return self._backend.run_findings(run_id)

    def compare_runs(self, run_a: int, run_b: int) -> dict:
        return self._backend.compare_runs(run_a, run_b)

    def export_csv(self, path: Path) -> Path:
        return self._backend.export_csv(path)

    def persistent_findings(self, min_occurrences: int = 3) -> list[dict]:
        if isinstance(self._backend, SQLiteBackend):
            return self._backend.persistent_findings(min_occurrences)
        return []

    def close(self) -> None:
        self._backend.close()


    def delete_user_data(self, email: str | None = None, username: str | None = None) -> dict:
        """
        GDPR right to erasure: delete all findings associated with a user.

        Matches on audit log entries for the given email or username, then
        removes associated run data from the findings store.

        Returns {"deleted_runs": N, "deleted_findings": N}.
        """
        if not email and not username:
            raise ValueError("Provide at least one of: email, username")

        # ── Delete from audit log ──────────────────────────────────────────────
        n_audit = 0
        try:
            from koda.audit import get_audit_log  # noqa: PLC0415
            audit  = get_audit_log()
            query  = email or username or ""
            events = audit.query(since_days=36500)  # all history
            matching_commits = set()
            for ev in events:
                if (email and ev.user == email) or (username and ev.user == username):
                    matching_commits.add(ev.commit_sha)
            if matching_commits:
                for ev in events:
                    if ev.user == (email or username):
                        audit._con.execute("DELETE FROM audit WHERE id = ?", (ev.id,))
                        n_audit += 1
                audit._con.commit()
        except Exception as exc:
            log.warning("Audit log deletion failed: %s", exc)

        # ── Delete from findings store (runs tagged with matching git refs) ─────
        n_runs = 0
        n_findings = 0
        try:
            if hasattr(self._backend, "_con"):
                con = self._backend._con
                # Find runs by git_ref matching any of the user's commits
                if matching_commits:
                    ph  = ",".join("?" * len(matching_commits))
                    run_ids = [r[0] for r in con.execute(
                        f"SELECT id FROM runs WHERE git_ref IN ({ph})",
                        list(matching_commits),
                    ).fetchall()]
                    if run_ids:
                        rph = ",".join("?" * len(run_ids))
                        n_findings = con.execute(
                            f"SELECT COUNT(*) FROM findings WHERE run_id IN ({rph})",
                            run_ids,
                        ).fetchone()[0]
                        # rph = "?,?,?" placeholders — not user data, injection-safe
                        # rph is "?,?,?" SQLite placeholders — not user data, injection-safe
                        con.execute(  # nosec B608
                            f"DELETE FROM findings WHERE run_id IN ({rph})", run_ids
                        )
                        con.execute(  # nosec B608
                            f"DELETE FROM runs WHERE id IN ({rph})", run_ids
                        )
                        con.commit()
                        n_runs = len(run_ids)
        except Exception as exc:
            log.warning("Findings store deletion failed: %s", exc)

        log.info(
            "GDPR erasure for '%s': deleted %d audit events, %d runs, %d findings",
            email or username, n_audit, n_runs, n_findings,
        )
        return {
            "deleted_audit_events": n_audit,
            "deleted_runs":         n_runs,
            "deleted_findings":     n_findings,
            "user":                 email or username,
        }

    def export_user_data(self, email: str | None = None, username: str | None = None) -> dict:
        """
        GDPR right to access: export all data associated with a user.
        Returns a dict suitable for JSON serialisation.
        """
        if not email and not username:
            raise ValueError("Provide at least one of: email, username")

        data: dict = {"user": email or username, "audit_events": [], "runs": []}

        try:
            from koda.audit import get_audit_log  # noqa: PLC0415
            audit  = get_audit_log()
            events = audit.query(since_days=36500)
            import dataclasses
            data["audit_events"] = [
                dataclasses.asdict(ev) for ev in events
                if ev.user in (email, username)
            ]
        except Exception as exc:
            log.debug("audit export failed: %s", exc)

        return data


    def occurrence_count(self, title: str, days: int = 90) -> dict:
        """
        Count occurrences of a finding pattern across all recent runs.
        Returns {"title": title, "count": N, "files": [filepaths], "first_seen": ts}.
        This is the DeepSource "this pattern appears 47 times" feature.
        """
        try:
            if not hasattr(self._backend, "_con"):
                return {"title": title, "count": 0, "files": []}
            import time
            cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                   time.gmtime(time.time() - days * 86400))
            rows = self._backend._con.execute(
                """SELECT f.filepath, MIN(r.ts) as first_seen
                   FROM findings f
                   JOIN runs r ON f.run_id = r.id
                   WHERE f.title = ? AND r.ts >= ?
                   GROUP BY f.filepath
                   ORDER BY first_seen ASC""",
                (title, cutoff),
            ).fetchall()
            count_total = self._backend._con.execute(
                """SELECT COUNT(*) FROM findings f
                   JOIN runs r ON f.run_id = r.id
                   WHERE f.title = ? AND r.ts >= ?""",
                (title, cutoff),
            ).fetchone()[0]
            return {
                "title":      title,
                "count":      count_total,
                "files":      [r[0] for r in rows],
                "first_seen": rows[0][1] if rows else None,
                "n_files":    len(rows),
            }
        except Exception as exc:
            log.debug("occurrence_count failed: %s", exc)
            return {"title": title, "count": 0, "files": []}

    def top_recurring(self, limit: int = 10, days: int = 90) -> list[dict]:
        """
        Return the findings that appear most frequently across runs.
        The DeepSource "most common issues" view.
        """
        try:
            if not hasattr(self._backend, "_con"):
                return []
            import time
            cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                   time.gmtime(time.time() - days * 86400))
            rows = self._backend._con.execute(
                """SELECT f.title, f.severity, COUNT(*) as n,
                          COUNT(DISTINCT f.filepath) as n_files
                   FROM findings f
                   JOIN runs r ON f.run_id = r.id
                   WHERE r.ts >= ?
                   GROUP BY f.title, f.severity
                   ORDER BY n DESC
                   LIMIT ?""",
                (cutoff, limit),
            ).fetchall()
            return [
                {"title": r[0], "severity": r[1], "count": r[2], "n_files": r[3]}
                for r in rows
            ]
        except Exception as exc:
            log.debug("top_recurring failed: %s", exc)
            return []


    def clear(self, confirm: bool = False) -> dict:
        """
        Delete ALL findings and runs from the store.

        This is irreversible. Pass confirm=True to proceed.
        Returns {"deleted_runs": N, "deleted_findings": N}.

        Usage:
            store.clear(confirm=True)  # programmatic
            koda store --clear        # CLI
        """
        if not confirm:
            raise ValueError(
                "Pass confirm=True to clear all findings. "
                "This cannot be undone."
            )
        with self._backend._con if hasattr(self._backend, "_con") else _nullctx():
            n_findings = 0
            n_runs     = 0
            if hasattr(self._backend, "_con"):
                con = self._backend._con
                n_findings = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
                n_runs     = con.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
                con.execute("DELETE FROM findings")
                con.execute("DELETE FROM runs")
                con.commit()
                con.execute("VACUUM")
            log.info("Store cleared: %d runs, %d findings deleted", n_runs, n_findings)
            return {"deleted_runs": n_runs, "deleted_findings": n_findings}

    def vacuum(self, retain_days: int = 90) -> dict:
        """Remove findings older than retain_days and VACUUM the SQLite file.
        Returns {"deleted_runs": N, "deleted_findings": N, "reclaimed_kb": N}.
        Call periodically or use auto_vacuum() for automatic management.
        """
        import time
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                               time.gmtime(time.time() - retain_days * 86400))
        old_ids = [
            r[0] for r in self._backend._con.execute(
                "SELECT id FROM runs WHERE ts < ?", (cutoff,)
            ).fetchall()
        ] if hasattr(self._backend, "_con") else []

        n_findings = 0
        if old_ids:
            ph = ",".join("?" * len(old_ids))
            with self._backend._con:
                n_findings = self._backend._con.execute(
                    f"SELECT COUNT(*) FROM findings WHERE run_id IN ({ph})", old_ids
                ).fetchone()[0]
                self._backend._con.execute(
                    f"DELETE FROM findings WHERE run_id IN ({ph})", old_ids)
                self._backend._con.execute(
                    f"DELETE FROM runs WHERE id IN ({ph})", old_ids)

        pg_b = pg_a = pg_s = 1
        if hasattr(self._backend, "_con"):
            pg_b = self._backend._con.execute("PRAGMA page_count").fetchone()[0]
            self._backend._con.execute("VACUUM")
            pg_a = self._backend._con.execute("PRAGMA page_count").fetchone()[0]
            pg_s = self._backend._con.execute("PRAGMA page_size").fetchone()[0]

        return {
            "deleted_runs":     len(old_ids),
            "deleted_findings": n_findings,
            "reclaimed_kb":     max(0, (pg_b - pg_a) * pg_s // 1024),
            "retained_days":    retain_days,
        }

    def auto_vacuum(self, retain_days: int = 90, every_n_runs: int = 50) -> None:
        """Vacuum automatically every N runs. Call after record_run()."""
        try:
            runs = self.recent_runs(limit=1)
            # Approximate run count from latest run ID
            if runs and runs[0].get("id", 0) % every_n_runs == 0:
                result = self.vacuum(retain_days=retain_days)
                log.info("Auto-vacuum: %d runs, %d findings, %d KB",
                         result["deleted_runs"], result["deleted_findings"],
                         result["reclaimed_kb"])
        except Exception as exc:
            log.debug("Auto-vacuum skipped: %s", exc)







# ── Helpers ───────────────────────────────────────────────────────────────────

def _fingerprint(filepath: str, title: str) -> str:
    import hashlib
    return hashlib.sha256(f"{filepath}:{title}".encode()).hexdigest()[:16]

def _sev(f: Any)    -> str: return f.severity if hasattr(f,"severity") else f.get("severity","")
def _line(f: Any)   -> Any: return f.line     if hasattr(f,"line")     else f.get("line")
def _title(f: Any)  -> str: return f.title    if hasattr(f,"title")    else f.get("title","")
def _detail(f: Any) -> str: return f.detail   if hasattr(f,"detail")   else f.get("detail","")

def _git_ref() -> str:
    try:
        r = subprocess.run(["git","rev-parse","--short","HEAD"], capture_output=True,text=True)
        return r.stdout.strip() if r.returncode==0 else ""
    except FileNotFoundError: return ""

def _git_branch() -> str:
    try:
        r = subprocess.run(["git","rev-parse","--abbrev-ref","HEAD"], capture_output=True,text=True)
        return r.stdout.strip() if r.returncode==0 else ""
    except FileNotFoundError: return ""



# ── Singleton ─────────────────────────────────────────────────────────────────
_store: Store | None = None


def register_backend(name: str, cls: type) -> None:
    """
    Register a custom store backend.

    Usage::

        from koda.store import register_backend, StoreBackend

        class MyBackend(StoreBackend):
            ...

        register_backend("mybackend", MyBackend)

    Then configure with KODA_STORE_BACKEND=mybackend.
    """
    from koda.store.backends import _backend_registry  # noqa: PLC0415
    _backend_registry[name.lower()] = cls


def get_store() -> Store:
    global _store
    if _store is None:
        _store = Store()
    return _store



def reset() -> None:
    """Reset the store singleton (used in tests)."""
    global _store
    _store = None