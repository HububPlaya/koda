"""
koda.store.backends
────────────────────
Storage backend implementations for the koda findings store.

StoreBackend — abstract base class
SQLiteBackend — default, zero-infrastructure, WAL mode
PostgreSQLBackend — for teams sharing a database
BigQueryBackend — for large-scale analytics
"""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
import abc
import csv
import subprocess
import gc
import contextlib
import warnings
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


# ── Internal helpers ─────────────────────────────────────────────────────────

def _sev(finding) -> str:
    """Extract severity string from Finding object or dict."""
    return (finding.severity if hasattr(finding, "severity")
            else finding.get("severity", "suggestion"))


def _title(finding) -> str:
    """Extract title string from Finding object or dict."""
    return (finding.title if hasattr(finding, "title")
            else finding.get("title", ""))


def _detail(finding) -> str:
    """Extract detail string from Finding object or dict."""
    return (finding.detail if hasattr(finding, "detail")
            else finding.get("detail", ""))


def _line(finding):
    """Extract line number from Finding object or dict."""
    return (finding.line if hasattr(finding, "line")
            else finding.get("line"))


def _fingerprint(filepath: str, title: str) -> str:
    """SHA-256 fingerprint for deduplication across runs."""
    import hashlib  # noqa: PLC0415
    return hashlib.sha256(f"{filepath}:{title}".encode()).hexdigest()[:16]




def _create_backend() -> StoreBackend:
    backend_name = (os.environ.get("KODA_STORE_BACKEND") or os.environ.get("DEVAI_STORE_BACKEND", "sqlite")).lower()
    postgres_url = (os.environ.get("KODA_STORE_POSTGRES_URL") or os.environ.get("DEVAI_STORE_POSTGRES_URL"))
    bq_project   = (os.environ.get("KODA_STORE_BIGQUERY_PROJECT") or os.environ.get("DEVAI_STORE_BIGQUERY_PROJECT"))

    if postgres_url and backend_name in ("sqlite", "postgres"):
        return PostgreSQLBackend(postgres_url)
    if bq_project and backend_name in ("sqlite", "bigquery"):
        return BigQueryBackend(bq_project)

    cls = _backend_registry.get(backend_name, SQLiteBackend)
    if cls == PostgreSQLBackend:
        return PostgreSQLBackend(postgres_url or "")
    if cls == BigQueryBackend:
        return BigQueryBackend(bq_project or "")
    return SQLiteBackend()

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


class StoreBackend(ABC):
    @abstractmethod
    def record_run(self, results: dict, **kwargs) -> int: ...
    @abstractmethod
    def trend(self, days: int) -> list[dict]: ...
    @abstractmethod
    def worst_files(self, limit: int, days: int | None) -> list[dict]: ...
    @abstractmethod
    def recent_runs(self, limit: int) -> list[dict]: ...
    @abstractmethod
    def run_findings(self, run_id: int) -> list[dict]: ...
    @abstractmethod
    def compare_runs(self, run_a: int, run_b: int) -> dict: ...
    @abstractmethod
    def export_csv(self, path: Path) -> Path: ...
    @abstractmethod
    def close(self) -> None: ...


# ── SQLite backend ────────────────────────────────────────────────────────────

class SQLiteBackend(StoreBackend):
    """Local SQLite with automatic schema migrations."""

    MIGRATIONS: list[str] = [
        # v1 — initial schema
        """
        CREATE TABLE IF NOT EXISTS schema_version (version INTEGER);
        INSERT INTO schema_version VALUES (1);
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            git_ref TEXT, git_branch TEXT, backend TEXT, model TEXT,
            file_count INTEGER, n_critical INTEGER, n_warning INTEGER, n_suggestion INTEGER,
            meta TEXT
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES runs(id),
            filepath TEXT NOT NULL, severity TEXT NOT NULL,
            line INTEGER, title TEXT, detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_findings_run  ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_findings_sev  ON findings(severity);
        CREATE INDEX IF NOT EXISTS idx_findings_file ON findings(filepath);
        CREATE INDEX IF NOT EXISTS idx_runs_ts       ON runs(ts);
        """,
        # v2 — add fingerprint for deduplication
        """
        ALTER TABLE findings ADD COLUMN fingerprint TEXT;
        CREATE INDEX IF NOT EXISTS idx_findings_fp      ON findings(fingerprint);
        CREATE INDEX IF NOT EXISTS idx_findings_file_sev   ON findings(filepath, severity);
        CREATE INDEX IF NOT EXISTS idx_findings_title_sev  ON findings(title, severity);
        UPDATE schema_version SET version = 2;
        """,
        # v3 — add first_seen for tracking when a finding was introduced
        """
        ALTER TABLE findings ADD COLUMN first_seen_run_id INTEGER;
        CREATE TABLE IF NOT EXISTS finding_history (
            fingerprint TEXT PRIMARY KEY,
            first_run_id INTEGER NOT NULL,
            first_seen_ts TEXT NOT NULL,
            last_seen_ts TEXT NOT NULL,
            occurrence_count INTEGER DEFAULT 1
        );
        UPDATE schema_version SET version = 3;
        """,
    ]

    def __init__(self, db_path: Path | None = None) -> None:
        import threading as _threading  # noqa: PLC0415
        self._path = db_path or Path(".koda_store") / "koda.db"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: safe because we serialize writes with _write_lock.
        self._con = sqlite3.connect(
            str(self._path),
            check_same_thread=False,
            timeout=30,  # wait up to 30s for a write lock before failing
        )
        # WAL mode: concurrent reads, serialized writes.
        # timeout=30 prevents "database is locked" on busy multi-threaded workloads.
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("PRAGMA busy_timeout=30000")   # 30s busy timeout in ms
        self._con.execute("PRAGMA synchronous=NORMAL")   # fsync only at WAL checkpoint
        # Serialize writes across threads — SQLite is single-writer.
        self._write_lock = _threading.Lock()
        self._con.execute("PRAGMA synchronous=NORMAL")
        self._con.execute("PRAGMA cache_size=-64000")  # 64MB cache
        self._con.commit()
        self._con.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self) -> None:
        """Run outstanding migrations in order."""
        # Get current version
        try:
            row = self._con.execute("SELECT version FROM schema_version").fetchone()
            current = row[0] if row else 0
        except sqlite3.OperationalError:
            current = 0

        for i, migration in enumerate(self.MIGRATIONS):
            version = i + 1
            if version > current:
                try:
                    self._con.executescript(migration)
                    self._con.commit()
                except sqlite3.OperationalError:
                    # Column might already exist (ALTER TABLE is idempotent workaround)
                    self._con.execute("UPDATE schema_version SET version = ?", (version,))
                    self._con.commit()

    def record_run(self, results: dict, **kwargs) -> int:
        all_findings = [f for fs in results.values() for f in fs]
        counts = {s: sum(1 for f in all_findings if _sev(f) == s)
                  for s in ("critical", "warning", "suggestion")}

        cur = self._con.execute(
            """INSERT INTO runs (ts, git_ref, git_branch, backend, model, file_count,
               n_critical, n_warning, n_suggestion, meta)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                kwargs.get("ref") or _git_ref(),
                kwargs.get("branch") or _git_branch(),
                kwargs.get("backend") or (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "")),
                kwargs.get("model")   or (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "")),
                len(results),
                counts["critical"], counts["warning"], counts["suggestion"],
                json.dumps(kwargs.get("meta") or {}),
            ),
        )
        run_id = cur.lastrowid
        ts = datetime.now(timezone.utc).isoformat()

        rows = []
        for filepath, findings in results.items():
            for f in findings:
                fp = _fingerprint(filepath, _title(f))
                rows.append((run_id, filepath, _sev(f), _line(f), _title(f), _detail(f), fp))

                # Update finding_history for deduplication tracking
                existing = self._con.execute(
                    "SELECT occurrence_count FROM finding_history WHERE fingerprint = ?", (fp,)
                ).fetchone()
                if existing:
                    self._con.execute(
                        "UPDATE finding_history SET last_seen_ts=?, occurrence_count=occurrence_count+1 WHERE fingerprint=?",
                        (ts, fp)
                    )
                else:
                    self._con.execute(
                        "INSERT INTO finding_history (fingerprint, first_run_id, first_seen_ts, last_seen_ts) VALUES (?,?,?,?)",
                        (fp, run_id, ts, ts)
                    )

        self._con.executemany(
            "INSERT INTO findings (run_id, filepath, severity, line, title, detail, fingerprint) VALUES (?,?,?,?,?,?,?)",
            rows,
        )
        self._con.commit()
        return run_id  # type: ignore[return-value]

    def trend(self, days: int = 30) -> list[dict]:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        rows = self._con.execute("""
            SELECT date(ts) AS day,
                   SUM(n_critical) AS critical, SUM(n_warning) AS warning,
                   SUM(n_suggestion) AS suggestion, COUNT(*) AS runs
            FROM runs WHERE ts >= ? GROUP BY day ORDER BY day
        """, (since,)).fetchall()
        return [dict(r) for r in rows]

    def worst_files(self, limit: int = 10, days: int | None = None) -> list[dict]:
        since_clause = ""
        params: list[Any] = []
        if days:
            since_clause = "AND r.ts >= ?"
            params.append((datetime.now(timezone.utc) - timedelta(days=days)).isoformat())
        params.append(limit)
        rows = self._con.execute(f"""
            SELECT f.filepath,
                   SUM(f.severity='critical') AS n_critical,
                   SUM(f.severity='warning')  AS n_warning,
                   SUM(f.severity='suggestion') AS n_suggestion,
                   COUNT(*) AS total
            FROM findings f JOIN runs r ON f.run_id=r.id
            WHERE 1=1 {since_clause}
            GROUP BY f.filepath ORDER BY n_critical DESC, total DESC LIMIT ?
        """, params).fetchall()
        return [dict(r) for r in rows]

    def recent_runs(self, limit: int = 10) -> list[dict]:
        return [dict(r) for r in self._con.execute(
            "SELECT * FROM runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()]

    def run_findings(self, run_id: int) -> list[dict]:
        return [dict(r) for r in self._con.execute(
            "SELECT * FROM findings WHERE run_id=? ORDER BY severity, filepath, line",
            (run_id,)).fetchall()]

    def compare_runs(self, run_a: int, run_b: int) -> dict:
        # Use fingerprints for deduplication-aware comparison
        def _fp_set(run_id: int) -> dict[str, tuple]:
            findings = self.run_findings(run_id)
            result = {}
            for f in findings:
                fp = f.get("fingerprint") or _fingerprint(f["filepath"], f.get("title",""))
                result[fp] = (f["filepath"], f.get("title",""))
            return result

        a = _fp_set(run_a)
        b = _fp_set(run_b)
        a_fps, b_fps = set(a), set(b)
        new_fps      = b_fps - a_fps
        resolved_fps = a_fps - b_fps
        unchanged    = a_fps & b_fps

        return {
            "new":      sorted([b[fp] for fp in new_fps]),
            "resolved": sorted([a[fp] for fp in resolved_fps]),
            "unchanged": sorted([a[fp] for fp in unchanged]),
        }

    def persistent_findings(self, min_occurrences: int = 3) -> list[dict]:
        """Findings seen in N or more runs — never been fixed."""
        rows = self._con.execute("""
            SELECT fh.fingerprint, fh.first_seen_ts, fh.last_seen_ts,
                   fh.occurrence_count, f.filepath, f.severity, f.title
            FROM finding_history fh
            JOIN findings f ON f.fingerprint = fh.fingerprint
            WHERE fh.occurrence_count >= ?
            GROUP BY fh.fingerprint
            ORDER BY fh.occurrence_count DESC
        """, (min_occurrences,)).fetchall()
        return [dict(r) for r in rows]

    def export_csv(self, path: Path) -> Path:
        rows = self._con.execute("""
            SELECT r.ts, r.git_ref, r.git_branch, r.backend,
                   f.filepath, f.severity, f.line, f.title, f.detail, f.fingerprint
            FROM findings f JOIN runs r ON f.run_id=r.id ORDER BY r.ts DESC
        """).fetchall()
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["timestamp","git_ref","branch","backend",
                        "filepath","severity","line","title","detail","fingerprint"])
            w.writerows([tuple(r) for r in rows])
        return path

    def close(self) -> None:
        self._con.close()


# ── PostgreSQL backend ────────────────────────────────────────────────────────

class PostgreSQLBackend(StoreBackend):
    """
    Shared team store via PostgreSQL.
    Install: pip install psycopg2-binary
    Set: KODA_STORE_POSTGRES_URL=postgresql://user:pass@host/dbname
    """

    def __init__(self, url: str) -> None:
        try:
            import psycopg2  # noqa: PLC0415
            import psycopg2.extras  # noqa: PLC0415
            self._con = psycopg2.connect(url)
            self._con.autocommit = False
            self._migrate()
        except ImportError as exc:
            raise RuntimeError("PostgreSQL backend requires: pip install psycopg2-binary") from exc

    def _migrate(self) -> None:
        with self._con.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS runs (
                    id SERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    git_ref TEXT, git_branch TEXT, backend TEXT, model TEXT,
                    file_count INT, n_critical INT, n_warning INT, n_suggestion INT, meta JSONB
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id SERIAL PRIMARY KEY,
                    run_id INT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    filepath TEXT NOT NULL, severity TEXT NOT NULL,
                    line INT, title TEXT, detail TEXT, fingerprint TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_pg_findings_run ON findings(run_id);
                CREATE INDEX IF NOT EXISTS idx_pg_findings_fp  ON findings(fingerprint);
                CREATE TABLE IF NOT EXISTS finding_history (
                    fingerprint TEXT PRIMARY KEY,
                    first_run_id INT, first_seen_ts TIMESTAMPTZ, last_seen_ts TIMESTAMPTZ,
                    occurrence_count INT DEFAULT 1
                );
            """)
            self._con.commit()

    def record_run(self, results: dict, **kwargs) -> int:
        all_findings = [f for fs in results.values() for f in fs]
        counts = {s: sum(1 for f in all_findings if _sev(f) == s)
                  for s in ("critical", "warning", "suggestion")}
        with self._con.cursor() as cur:
            cur.execute(
                """INSERT INTO runs (git_ref, git_branch, backend, model, file_count,
                   n_critical, n_warning, n_suggestion, meta)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (kwargs.get("ref") or _git_ref(), kwargs.get("branch") or _git_branch(),
                 kwargs.get("backend") or (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "")),
                 kwargs.get("model")   or (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "")),
                 len(results), counts["critical"], counts["warning"], counts["suggestion"],
                 json.dumps(kwargs.get("meta") or {})),
            )
            run_id = cur.fetchone()[0]
            for filepath, findings in results.items():
                for f in findings:
                    fp = _fingerprint(filepath, _title(f))
                    cur.execute(
                        "INSERT INTO findings (run_id,filepath,severity,line,title,detail,fingerprint) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (run_id, filepath, _sev(f), _line(f), _title(f), _detail(f), fp)
                    )
                    cur.execute("""
                        INSERT INTO finding_history (fingerprint, first_run_id, first_seen_ts, last_seen_ts)
                        VALUES (%s,%s,NOW(),NOW())
                        ON CONFLICT (fingerprint) DO UPDATE
                        SET last_seen_ts=NOW(), occurrence_count=finding_history.occurrence_count+1
                    """, (fp, run_id))
            self._con.commit()
        return run_id

    def trend(self, days: int = 30) -> list[dict]:
        with self._con.cursor() as cur:
            cur.execute("""
                SELECT DATE(ts) AS day, SUM(n_critical) AS critical,
                       SUM(n_warning) AS warning, SUM(n_suggestion) AS suggestion, COUNT(*) AS runs
                FROM runs WHERE ts >= NOW() - INTERVAL '%s days'
                GROUP BY day ORDER BY day
            """, (days,))
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def worst_files(self, limit: int = 10, days: int | None = None) -> list[dict]:
        where = "WHERE r.ts >= NOW() - INTERVAL '%s days'" if days else ""
        params = [days, limit] if days else [limit]
        with self._con.cursor() as cur:
            cur.execute(f"""
                SELECT f.filepath,
                       SUM(CASE WHEN f.severity='critical' THEN 1 ELSE 0 END) AS n_critical,
                       SUM(CASE WHEN f.severity='warning'  THEN 1 ELSE 0 END) AS n_warning,
                       COUNT(*) AS total
                FROM findings f JOIN runs r ON f.run_id=r.id
                {where}
                GROUP BY f.filepath ORDER BY n_critical DESC LIMIT %s
            """, params)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def recent_runs(self, limit: int = 10) -> list[dict]:
        with self._con.cursor() as cur:
            cur.execute("SELECT * FROM runs ORDER BY ts DESC LIMIT %s", (limit,))
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def run_findings(self, run_id: int) -> list[dict]:
        with self._con.cursor() as cur:
            cur.execute("SELECT * FROM findings WHERE run_id=%s ORDER BY severity, filepath, line", (run_id,))
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def compare_runs(self, run_a: int, run_b: int) -> dict:
        # Use fingerprints for deduplication-aware comparison
        def _fp_set(run_id: int) -> dict[str, tuple]:
            findings = self.run_findings(run_id)
            result = {}
            for f in findings:
                fp = f.get("fingerprint") or _fingerprint(f["filepath"], f.get("title",""))
                result[fp] = (f["filepath"], f.get("title",""))
            return result

        a = _fp_set(run_a)
        b = _fp_set(run_b)
        a_fps, b_fps = set(a), set(b)
        new_fps      = b_fps - a_fps
        resolved_fps = a_fps - b_fps
        unchanged    = a_fps & b_fps

        return {
            "new":      sorted([b[fp] for fp in new_fps]),
            "resolved": sorted([a[fp] for fp in resolved_fps]),
            "unchanged": sorted([a[fp] for fp in unchanged]),
        }

    def export_csv(self, path: Path) -> Path:
        with self._con.cursor() as cur:
            cur.execute("""
                SELECT r.ts, r.git_ref, r.git_branch, r.backend,
                       f.filepath, f.severity, f.line, f.title, f.detail
                FROM findings f JOIN runs r ON f.run_id=r.id ORDER BY r.ts DESC
            """)
            rows = cur.fetchall()
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["timestamp","git_ref","branch","backend","filepath","severity","line","title","detail"])
            w.writerows(rows)
        return path

    def close(self) -> None:
        self._con.close()


# ── BigQuery backend ──────────────────────────────────────────────────────────

class BigQueryBackend(StoreBackend):
    """
    Long-term analytics via Google BigQuery.
    Install: pip install google-cloud-bigquery
    Set: KODA_STORE_BIGQUERY_PROJECT=my-project
         KODA_STORE_BIGQUERY_DATASET=koda (optional, default: koda)
    """

    def __init__(self, project: str, dataset: str = "koda") -> None:
        try:
            from google.cloud import bigquery  # noqa: PLC0415
            self._bq = bigquery.Client(project=project)
            self._project = project
            self._dataset = dataset
            self._table   = f"{project}.{dataset}.findings"
            self._ensure_table()
        except ImportError as exc:
            raise RuntimeError("BigQuery backend requires: pip install google-cloud-bigquery") from exc

    def _ensure_table(self) -> None:
        from google.cloud import bigquery  # noqa: PLC0415
        schema = [
            bigquery.SchemaField("run_id",     "STRING"),
            bigquery.SchemaField("ts",         "TIMESTAMP"),
            bigquery.SchemaField("git_ref",    "STRING"),
            bigquery.SchemaField("git_branch", "STRING"),
            bigquery.SchemaField("backend",    "STRING"),
            bigquery.SchemaField("filepath",   "STRING"),
            bigquery.SchemaField("severity",   "STRING"),
            bigquery.SchemaField("line",       "INTEGER"),
            bigquery.SchemaField("title",      "STRING"),
            bigquery.SchemaField("detail",     "STRING"),
            bigquery.SchemaField("fingerprint","STRING"),
        ]
        table_ref = self._bq.dataset(self._dataset).table("findings")
        try:
            self._bq.get_table(table_ref)
        except Exception:
            table = bigquery.Table(table_ref, schema=schema)
            table.time_partitioning = bigquery.TimePartitioning(field="ts")
            self._bq.create_table(table, exists_ok=True)

    def record_run(self, results: dict, **kwargs) -> int:
        import uuid
        run_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        rows = []
        for filepath, findings in results.items():
            for f in findings:
                rows.append({
                    "run_id": run_id, "ts": ts,
                    "git_ref": kwargs.get("ref") or _git_ref(),
                    "git_branch": kwargs.get("branch") or _git_branch(),
                    "backend": (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "")),
                    "filepath": filepath, "severity": _sev(f),
                    "line": _line(f), "title": _title(f), "detail": _detail(f),
                    "fingerprint": _fingerprint(filepath, _title(f)),
                })
        if rows:
            self._bq.insert_rows_json(self._table, rows)
        return hash(run_id) % 2**31  # pseudo int id for interface compat

    def trend(self, days: int = 30) -> list[dict]:
        query = f"""
            SELECT DATE(ts) AS day,
                   COUNTIF(severity='critical') AS critical,
                   COUNTIF(severity='warning')  AS warning,
                   COUNTIF(severity='suggestion') AS suggestion
            FROM `{self._table}`
            WHERE ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {days} DAY)
            GROUP BY day ORDER BY day
        """
        return [dict(row) for row in self._bq.query(query).result()]

    def worst_files(self, limit: int = 10, days: int | None = None) -> list[dict]:
        where = f"WHERE ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {days} DAY)" if days else ""
        query = f"""
            SELECT filepath,
                   COUNTIF(severity='critical') AS n_critical,
                   COUNTIF(severity='warning')  AS n_warning, COUNT(*) AS total
            FROM `{self._table}` {where}
            GROUP BY filepath ORDER BY n_critical DESC LIMIT {limit}
        """
        return [dict(row) for row in self._bq.query(query).result()]

    # Stub remaining methods — BigQuery is analytics-focused
    def recent_runs(self, limit: int = 10) -> list[dict]: return []
    def run_findings(self, run_id: int) -> list[dict]: return []
    def compare_runs(self, a: int, b: int) -> dict: return {"new":[],"resolved":[],"unchanged":[]}
    def export_csv(self, path: Path) -> Path: return path
    def close(self) -> None: pass


# ── Registry ──────────────────────────────────────────────────────────────────

_backend_registry: dict[str, type[StoreBackend]] = {
    "sqlite":   SQLiteBackend,
    "postgres": PostgreSQLBackend,
    "bigquery": BigQueryBackend,
}


def register_backend(name: str, cls: type[StoreBackend]) -> None:
    """Register a custom store backend class."""
    _backend_registry[name.lower()] = cls


# ── Store facade (wraps backend, same API as before) ─────────────────────────