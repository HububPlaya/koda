"""
koda.audit
───────────
Structured audit log: who ran koda review, when, on what, with what results.
Answers compliance questions: "What code was reviewed before release 2.1.0?"

The audit log is append-only SQLite, separate from the findings store.
It records: timestamp, user, branch, commit, files reviewed, finding counts.

Usage:
    from koda.audit import get_audit_log
    get_audit_log().record_run(
        files=["src/auth.py"], n_critical=2, n_warning=5,
        branch="feature/oauth", commit="abc1234"
    )
    events = get_audit_log().query(since_days=30)
"""
from __future__ import annotations
import os, sqlite3, time, getpass
from dataclasses import dataclass
from pathlib import Path


@dataclass
class AuditEvent:
    id:          int
    ts:          str
    user:        str
    branch:      str
    commit:      str
    n_files:     int
    n_critical:  int
    n_warning:   int
    n_suggestion:int
    backend:     str
    model:       str
    duration_s:  float


class AuditLog:
    def __init__(self, path: Path | None = None) -> None:
        _path = path or Path((os.environ.get("KODA_STORE_PATH") or os.environ.get("DEVAI_STORE_PATH", ".koda_store"))) / "audit.db"
        _path.parent.mkdir(parents=True, exist_ok=True)
        self._con = sqlite3.connect(str(_path), check_same_thread=False)
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("""
            CREATE TABLE IF NOT EXISTS audit (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ts           TEXT    NOT NULL,
                user         TEXT    DEFAULT '',
                branch       TEXT    DEFAULT '',
                commit_sha   TEXT    DEFAULT '',
                n_files      INTEGER DEFAULT 0,
                n_critical   INTEGER DEFAULT 0,
                n_warning    INTEGER DEFAULT 0,
                n_suggestion INTEGER DEFAULT 0,
                backend      TEXT    DEFAULT '',
                model        TEXT    DEFAULT '',
                duration_s   REAL    DEFAULT 0.0
            )
        """)
        self._con.commit()

    def record_run(
        self,
        files: list[str],
        n_critical: int,
        n_warning: int,
        n_suggestion: int = 0,
        branch: str = "",
        commit: str = "",
        duration_s: float = 0.0,
    ) -> int:
        import subprocess
        _branch = branch or _git("rev-parse --abbrev-ref HEAD")
        _commit = commit or _git("rev-parse --short HEAD")
        _user   = (os.environ.get("KODA_USER") or os.environ.get("DEVAI_USER")) or os.environ.get("USER") or getpass.getuser()
        _backend= (os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic"))
        _model  = (os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", ""))
        _ts     = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        cur = self._con.execute(
            """INSERT INTO audit
               (ts,user,branch,commit_sha,n_files,n_critical,n_warning,n_suggestion,backend,model,duration_s)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (_ts,_user,_branch,_commit,len(files),n_critical,n_warning,n_suggestion,_backend,_model,duration_s)
        )
        self._con.commit()
        return cur.lastrowid

    def query(self, since_days: int = 30, user: str | None = None) -> list[AuditEvent]:
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                               time.gmtime(time.time() - since_days * 86400))
        sql = "SELECT * FROM audit WHERE ts >= ?"
        params: list = [cutoff]
        if user:
            sql += " AND user = ?"
            params.append(user)
        sql += " ORDER BY ts DESC"
        rows = self._con.execute(sql, params).fetchall()
        return [AuditEvent(*row) for row in rows]

    def summary(self, since_days: int = 30) -> dict:
        rows = self.query(since_days=since_days)
        return {
            "total_runs":   len(rows),
            "unique_users": len({r.user for r in rows}),
            "total_critical": sum(r.n_critical for r in rows),
            "total_warning":  sum(r.n_warning  for r in rows),
        }

    def record_suppression(
        self,
        filepath:  str,
        line:      int,
        title:     str,
        severity:  str,
        marker:    str,
        line_text: str = "",
        user:      str = "",
    ) -> None:
        """Record an inline suppression for the compliance audit trail."""
        _user = user or os.environ.get("GIT_AUTHOR_NAME", os.environ.get("USER", ""))
        try:
            self._con.execute("""
                CREATE TABLE IF NOT EXISTS suppressions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL, filepath TEXT NOT NULL,
                    line INTEGER, title TEXT, severity TEXT,
                    marker TEXT, line_text TEXT, user TEXT
                )
            """)
            self._con.execute(
                "INSERT INTO suppressions "
                "(ts, filepath, line, title, severity, marker, line_text, user) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 filepath, line, title, severity, marker, line_text[:120], _user),
            )
            self._con.commit()
        except Exception as exc:
            log.debug("record_suppression failed: %s", exc)

    def query_suppressions(
        self,
        since_days: int = 90,
        filepath:   str | None = None,
        user:       str | None = None,
    ) -> list[dict]:
        """Query the suppression audit trail for compliance reporting."""
        try:
            cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                   time.gmtime(time.time() - since_days * 86400))
            sql  = ("SELECT ts,filepath,line,title,severity,marker,line_text,user "
                    "FROM suppressions WHERE ts >= ?")
            args: list = [cutoff]
            if filepath:
                sql += " AND filepath = ?"; args.append(filepath)
            if user:
                sql += " AND user = ?"; args.append(user)
            sql += " ORDER BY ts DESC LIMIT 500"
            rows = self._con.execute(sql, args).fetchall()
            return [{"ts":r[0],"filepath":r[1],"line":r[2],"title":r[3],
                     "severity":r[4],"marker":r[5],"line_text":r[6],"user":r[7]}
                    for r in rows]
        except Exception as exc:
            log.debug("query_suppressions: %s", exc)
            return []


def _git(args: str) -> str:
    import subprocess
    try:
        return subprocess.run(
            ["git"] + args.split(), capture_output=True, text=True
        ).stdout.strip() or ""
    except Exception:
        return ""
_log: AuditLog | None = None

def get_audit_log() -> AuditLog:
    global _log
    if _log is None:
        _log = AuditLog()
    return _log