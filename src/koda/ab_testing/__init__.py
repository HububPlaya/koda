"""
koda.ab_testing
───────────────
A/B testing for review configurations.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.ab_testing
────────────────
A/B testing for prompts, natural language rule authoring,
Excel/Google Sheets export, shell completion, and data retention.
"""


import json
import os
import random
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable


# ══════════════════════════════════════════════════════════════════════════════
# A/B PROMPT TESTING
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class PromptVariant:
    name: str
    system_prompt: str
    weight: float = 1.0   # relative weight for traffic split


@dataclass
class ABResult:
    variant_name: str
    filepath: str
    findings_count: int
    critical_count: int
    elapsed_ms: float
    prompt_hash: str


class ABTester:
    """
    Shadow-mode A/B testing for review prompts.
    Runs the incumbent and challenger prompts on a sample of files
    and stores results for comparison.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        self._path = db_path or Path(".koda_store") / "ab_test.db"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._con  = sqlite3.connect(str(self._path), check_same_thread=False)
        self._con.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self) -> None:
        self._con.executescript("""
            CREATE TABLE IF NOT EXISTS ab_runs (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ts           TEXT NOT NULL,
                experiment   TEXT NOT NULL,
                variant      TEXT NOT NULL,
                filepath     TEXT NOT NULL,
                findings     INTEGER DEFAULT 0,
                criticals    INTEGER DEFAULT 0,
                elapsed_ms   REAL DEFAULT 0,
                prompt_hash  TEXT
            );
        """)
        self._con.commit()

    def record(self, experiment: str, result: ABResult) -> None:
        import hashlib
        self._con.execute(
            """INSERT INTO ab_runs (ts, experiment, variant, filepath, findings, criticals, elapsed_ms, prompt_hash)
               VALUES (?,?,?,?,?,?,?,?)""",
            (datetime.now(timezone.utc).isoformat(), experiment, result.variant_name,
             result.filepath, result.findings_count, result.critical_count,
             result.elapsed_ms, result.prompt_hash),
        )
        self._con.commit()

    def compare(self, experiment: str) -> dict:
        """Compare variants for an experiment."""
        rows = self._con.execute("""
            SELECT variant,
                   AVG(findings)  AS avg_findings,
                   AVG(criticals) AS avg_criticals,
                   AVG(elapsed_ms) AS avg_ms,
                   COUNT(*) AS samples
            FROM ab_runs WHERE experiment=?
            GROUP BY variant
        """, (experiment,)).fetchall()
        return {r["variant"]: dict(r) for r in rows}

    def pick_variant(self, variants: list[PromptVariant]) -> PromptVariant:
        """Weighted random selection of a prompt variant."""
        total = sum(v.weight for v in variants)
        r = random.uniform(0, total)
        running = 0
        for v in variants:
            running += v.weight
            if r <= running:
                return v
        return variants[-1]


async def shadow_review(
    filepath: Path,
    incumbent: str,
    challenger: str,
    experiment: str = "default",
    sample_rate: float = 0.1,
) -> dict | None:
    """
    Run both prompts on a file (sample_rate fraction of files).
    Stores results for comparison. Non-blocking — doesn't affect the main review.
    """
    if random.random() > sample_rate:
        return None

    import time, hashlib, asyncio
    from koda.async_ai import async_ask

    model   = os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "claude-sonnet-4-20250514")
    tester  = ABTester()

    try:
        source  = filepath.read_text(errors="replace")[:6000]
        prompt  = f"File: {filepath}\n\n```\n{source}\n```"

        results = {}
        for name, system in [("incumbent", incumbent), ("challenger", challenger)]:
            t0 = time.perf_counter()
            try:
                resp = await async_ask(system, prompt, model=model)
                elapsed = (time.perf_counter() - t0) * 1000
                try:
                    findings = json.loads(resp.text) if resp.text.startswith("[") else []
                except Exception:
                    findings = []
                n_crit = sum(1 for f in findings if f.get("severity") == "critical")
                ph = hashlib.md5(system.encode()).hexdigest()[:8]
                result = ABResult(
                    variant_name=name, filepath=str(filepath),
                    findings_count=len(findings), critical_count=n_crit,
                    elapsed_ms=elapsed, prompt_hash=ph,
                )
                tester.record(experiment, result)
                log.debug("%s:151: suppressed", exc)  # was: pass
            except Exception as exc:
                log.debug("Suppressed at __init__.py:153: %s", exc)

        return {k: vars(v) for k, v in results.items()}
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# NATURAL LANGUAGE RULE AUTHORING
# ══════════════════════════════════════════════════════════════════════════════

async def nl_to_rule(description: str, rule_type: str = "ai") -> dict:
    """
    Convert a natural language description to a koda rule.

    Example:
        rule = await nl_to_rule("Flag any function that makes an HTTP call without a timeout")
        # Returns: {"name": "http-without-timeout", "type": "ai", "prompt": "..."}
    """
    from koda.async_ai import async_ask

    SYSTEM = """\
You are a koda rule author. Convert a plain-English description into a koda rule.
Return ONLY valid JSON with exactly these fields:
{
  "name":     "kebab-case-rule-name",
  "type":     "ai" or "regex",
  "prompt":   "instruction for AI (if type=ai)",
  "pattern":  "regex pattern (if type=regex)",
  "severity": "critical" or "warning" or "suggestion",
  "title":    "Short finding title",
  "detail":   "What to tell the developer"
}
Return raw JSON only, no fences.
"""
    from koda.ai import ask
    try:
        raw  = ask(SYSTEM, f"Rule description: {description}")
        rule = json.loads(raw) if raw.strip().startswith("{") else {}
        return rule
    except Exception:
        return {"name": "custom-rule", "type": "ai", "prompt": description,
                "severity": "warning"}


# ══════════════════════════════════════════════════════════════════════════════
# EXCEL / GOOGLE SHEETS EXPORT
# ══════════════════════════════════════════════════════════════════════════════

def export_excel(
    results: dict[str, list],
    output: Path,
    run_metadata: dict | None = None,
) -> Path:
    """Export findings to Excel (.xlsx) with formatting."""
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError:
        raise RuntimeError("Excel export requires: pip install openpyxl")

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Findings"

    # Colors
    FILLS = {
        "critical":   PatternFill("solid", fgColor="FFEF4444"),
        "warning":    PatternFill("solid", fgColor="FFF59E0B"),
        "suggestion": PatternFill("solid", fgColor="FF3B82F6"),
        "header":     PatternFill("solid", fgColor="FF0F1117"),
    }

    # Header
    headers = ["Severity", "File", "Line", "Title", "Detail", "Fingerprint"]
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font      = Font(bold=True, color="FFF5C842")
        cell.fill      = FILLS["header"]
        cell.alignment = Alignment(horizontal="center")

    # Data
    row = 2
    _sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")
    for filepath, findings in results.items():
        for f in findings:
            sev   = _sev(f)
            title = f.title  if hasattr(f,"title")  else f.get("title","")
            detail= f.detail if hasattr(f,"detail") else f.get("detail","")
            line  = f.line   if hasattr(f,"line")   else f.get("line","")
            fp    = getattr(f, "fingerprint", "") or (f.get("fingerprint","") if isinstance(f, dict) else "")

            for col, val in enumerate([sev, filepath, line, title, detail, fp], 1):
                cell      = ws.cell(row=row, column=col, value=val)
                cell.fill = FILLS.get(sev, FILLS["suggestion"])

            row += 1

    # Auto-width
    for col in range(1, len(headers)+1):
        max_len = max((len(str(ws.cell(r, col).value or "")) for r in range(1, row)), default=10)
        ws.column_dimensions[get_column_letter(col)].width = min(max_len + 2, 60)

    # Summary sheet
    ws2 = wb.create_sheet("Summary")
    all_f = [f for fs in results.values() for f in fs]
    for s_row, (label, val) in enumerate([
        ("Total findings", len(all_f)),
        ("Critical",       sum(1 for f in all_f if _sev(f) == "critical")),
        ("Warning",        sum(1 for f in all_f if _sev(f) == "warning")),
        ("Suggestion",     sum(1 for f in all_f if _sev(f) == "suggestion")),
        ("Files scanned",  len(results)),
        ("Generated",      datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
    ], 1):
        ws2.cell(row=s_row, column=1, value=label).font = Font(bold=True)
        ws2.cell(row=s_row, column=2, value=val)

    wb.save(str(output))
    return output


def export_google_sheets(
    results: dict[str, list],
    spreadsheet_id: str,
    sheet_name: str = "koda Findings",
    credentials_path: str | None = None,
) -> bool:
    """
    Export findings to Google Sheets.
    Requires: pip install gspread google-auth
    """
    try:
        import gspread
        from google.oauth2.service_account import Credentials
    except ImportError:
        raise RuntimeError("Google Sheets export requires: pip install gspread google-auth")

    cred_path = credentials_path or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not cred_path:
        raise RuntimeError("Set GOOGLE_APPLICATION_CREDENTIALS to your service account JSON")

    scopes = ["https://spreadsheets.google.com/feeds",
              "https://www.googleapis.com/auth/drive"]
    creds  = Credentials.from_service_account_file(cred_path, scopes=scopes)
    client = gspread.authorize(creds)

    try:
        sh = client.open_by_key(spreadsheet_id)
        try:
            ws = sh.worksheet(sheet_name)
            ws.clear()
        except Exception:
            ws = sh.add_worksheet(title=sheet_name, rows=1000, cols=6)

        _sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")
        rows = [["Severity","File","Line","Title","Detail"]]
        for filepath, findings in results.items():
            for f in findings:
                rows.append([
                    _sev(f),
                    filepath,
                    str(f.line if hasattr(f,"line") else f.get("line","")),
                    f.title  if hasattr(f,"title")  else f.get("title",""),
                    f.detail if hasattr(f,"detail") else f.get("detail",""),
                ])

        ws.update("A1", rows)
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# DATA RETENTION
# ══════════════════════════════════════════════════════════════════════════════

def prune_store(retain_days: int = 90, db_path: Path | None = None) -> int:
    """
    Delete store records older than retain_days. Returns rows deleted.
    Run this on a schedule to prevent unbounded growth.
    """
    from koda.store import SQLiteBackend
    path   = db_path or Path(".koda_store") / "koda.db"
    if not path.exists():
        return 0

    con    = sqlite3.connect(str(path))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retain_days)).isoformat()

    # Get run IDs to delete
    old_runs = [r[0] for r in con.execute(
        "SELECT id FROM runs WHERE ts < ?", (cutoff,)
    ).fetchall()]

    if not old_runs:
        con.close()
        return 0

    placeholders = ",".join("?" * len(old_runs))
    deleted_findings = con.execute(
        f"DELETE FROM findings WHERE run_id IN ({placeholders})", old_runs
    ).rowcount
    con.execute(f"DELETE FROM runs WHERE id IN ({placeholders})", old_runs)
    con.commit()
    con.execute("VACUUM")
    con.commit()
    con.close()
    return deleted_findings


# ══════════════════════════════════════════════════════════════════════════════
# DATA PIPELINE INTEGRATIONS
# ══════════════════════════════════════════════════════════════════════════════

def publish_to_kafka(
    results: dict[str, list],
    topic: str | None = None,
    bootstrap_servers: str | None = None,
) -> int:
    """
    Publish findings to a Kafka topic.
    Each finding is a separate message with filepath as key.
    Requires: pip install kafka-python
    """
    try:
        from kafka import KafkaProducer
    except ImportError:
        raise RuntimeError("Kafka integration requires: pip install kafka-python")

    servers = (bootstrap_servers or os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")).split(",")
    t       = topic or os.environ.get("KAFKA_TOPIC", "koda-findings")

    _sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")

    producer = KafkaProducer(
        bootstrap_servers=servers,
        value_serializer=lambda v: json.dumps(v).encode(),
        key_serializer=lambda k: k.encode() if isinstance(k, str) else k,
    )

    count = 0
    for filepath, findings in results.items():
        for f in findings:
            msg = {
                "filepath": filepath,
                "severity": _sev(f),
                "title":    f.title  if hasattr(f,"title")  else f.get("title",""),
                "detail":   f.detail if hasattr(f,"detail") else f.get("detail",""),
                "line":     f.line   if hasattr(f,"line")   else f.get("line"),
                "ts":       datetime.now(timezone.utc).isoformat(),
            }
            producer.send(t, key=filepath, value=msg)
            count += 1

    producer.flush()
    producer.close()
    return count


# ══════════════════════════════════════════════════════════════════════════════
# SHELL COMPLETION
# ══════════════════════════════════════════════════════════════════════════════

COMPLETION_SCRIPT_BASH = '''\
_koda_completion() {
    local IFS=$'\\n'
    local response

    response=$(env COMP_WORDS="${COMP_WORDS[*]}" COMP_CWORD=$COMP_CWORD _KODA_COMPLETE=bash_complete $1)

    for completion in $response; do
        IFS='' read -r type value <<< "$completion"
        if [[ $type == 'dir' ]]; then
            COMPREPLY=()
            compopt -o dirnames
        elif [[ $type == 'file' ]]; then
            COMPREPLY=()
            compopt -o default
        else
            COMPREPLY+=($value)
        fi
    done
    return 0
}
_koda_completion_setup() {
    complete -o nosort -F _koda_completion koda
}
_koda_completion_setup;
'''

COMPLETION_SCRIPT_ZSH = '''\
#compdef koda
_koda_completion() {
    local -a completions
    local -a completions_with_descriptions
    local -a response
    response=("${(@f)$(env COMP_WORDS="${words[*]}" COMP_CWORD=$((CURRENT-1)) _KODA_COMPLETE=zsh_complete koda)}")
    for type message in ${(ps:\\n:)response}; do
        if [[ $type == 'plain' ]]; then
            completions+=($message)
        elif [[ $type == 'dir' ]]; then
            _path_files -/
        elif [[ $type == 'file' ]]; then
            _path_files -f
        fi
    done
    if [ -n "$completions" ]; then
        compadd -V unsorted -a completions
    fi
}
compdef _koda_completion koda;
'''

COMPLETION_SCRIPT_FISH = '''\
function __koda_completion;
    set -l response (env _KODA_COMPLETE=fish_complete COMP_WORDS=(commandline -cp) COMP_CWORD=(commandline -t) koda);
    for completion in $response;
        set -l metadata (string split "," $completion);
        if test $metadata[1] = "dir";
            __fish_complete_directories $metadata[2];
        else if test $metadata[1] = "file";
            __fish_complete_path $metadata[2];
        else if test $metadata[1] = "plain";
            echo $metadata[2];
        end;
    end;
end;
complete --no-files --command koda --arguments "(__koda_completion)";
'''


def get_completion_script(shell: str) -> str:
    """Get shell completion script for bash, zsh, or fish."""
    scripts = {
        "bash": COMPLETION_SCRIPT_BASH,
        "zsh":  COMPLETION_SCRIPT_ZSH,
        "fish": COMPLETION_SCRIPT_FISH,
    }
    return scripts.get(shell, COMPLETION_SCRIPT_BASH)


def install_completion(shell: str) -> str:
    """Return the command to install completion for the given shell."""
    cmds = {
        "bash": 'eval "$(koda completion bash)"',
        "zsh":  'eval "$(koda completion zsh)"',
        "fish": "koda completion fish | source",
    }
    return cmds.get(shell, "")