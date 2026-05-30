"""
koda.rules_lab
───────────────
Backend for the Semgrep Rule Authoring UI (Rules Lab).

Serves the /rules-lab web interface from koda serve/api.
Provides WebSocket for live rule matching and REST endpoints
for validate, AST dump, AI docs, and registry integration.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# Templates library — 20+ patterns for common issues
RULE_TEMPLATES: list[dict] = [
    # ── Security ─────────────────────────────────────────────────────────────
    {
        "category": "Security",
        "name": "SQL Injection",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: sql-injection-risk
    message: >
      Possible SQL injection. User input is concatenated into a SQL query.
      Use parameterized queries: cursor.execute(sql, (param,))
    severity: ERROR
    languages: [python]
    patterns:
      - pattern: $CUR.execute($SQL + $X)
      - pattern: $CUR.execute(f"... {$X} ...")
      - pattern: $CUR.execute("..." % $X)
""",
    },
    {
        "category": "Security",
        "name": "Command Injection (os.system)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: command-injection-os-system
    message: >
      os.system() with user input enables command injection.
      Use subprocess.run([...], shell=False) with a list of arguments.
    severity: ERROR
    languages: [python]
    pattern: os.system($X + $USER_INPUT)
""",
    },
    {
        "category": "Security",
        "name": "Hardcoded Password",
        "languages": ["python", "javascript"],
        "yaml": """\
rules:
  - id: hardcoded-password
    message: >
      Hardcoded password detected. Store secrets in environment variables
      or a secrets manager (AWS Secrets Manager, HashiCorp Vault, etc.)
    severity: ERROR
    languages: [python, javascript]
    patterns:
      - pattern: password = "$VALUE"
      - pattern: passwd = "$VALUE"
      - pattern: secret = "$VALUE"
      - pattern: api_key = "$VALUE"
""",
    },
    {
        "category": "Security",
        "name": "Unsafe Deserialization (pickle)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: unsafe-pickle-deserialization
    message: >
      pickle.loads() on untrusted data enables remote code execution.
      Use JSON or other safe serialization formats for untrusted input.
    severity: ERROR
    languages: [python]
    patterns:
      - pattern: pickle.loads($X)
      - pattern: pickle.load($X)
      - pattern: cPickle.loads($X)
""",
    },
    {
        "category": "Security",
        "name": "Eval/Exec of User Input",
        "languages": ["python", "javascript"],
        "yaml": """\
rules:
  - id: eval-user-input
    message: >
      eval() or exec() with user-controlled input enables code injection.
      Find an alternative approach that does not execute arbitrary code.
    severity: ERROR
    languages: [python, javascript]
    patterns:
      - pattern: eval($X)
      - pattern: exec($X)
""",
    },
    {
        "category": "Security",
        "name": "Path Traversal",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: path-traversal
    message: >
      User input used in file path without validation.
      Validate and sanitize path components, or use pathlib.Path.resolve()
      to ensure the path stays within the intended directory.
    severity: ERROR
    languages: [python]
    patterns:
      - pattern: open($REQUEST.args.get(...))
      - pattern: open($PATH + $USER_INPUT)
      - pattern: Path($USER_INPUT)
""",
    },
    {
        "category": "Security",
        "name": "SSRF (Server-Side Request Forgery)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: ssrf-risk
    message: >
      URL from user input passed to requests.get() enables SSRF.
      Validate the URL against an allowlist before making the request.
    severity: ERROR
    languages: [python]
    patterns:
      - pattern: requests.get($URL)
        where:
          - metavariable-regex:
              metavariable: $URL
              regex: ".*(request|user|input|param|arg).*"
""",
    },
    {
        "category": "Security",
        "name": "Open Redirect",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: open-redirect
    message: >
      Redirect to URL from user input enables open redirect attacks.
      Validate the redirect URL against an allowlist before redirecting.
    severity: WARNING
    languages: [python]
    patterns:
      - pattern: redirect($REQUEST.args.get(...))
      - pattern: redirect($REQUEST.form.get(...))
""",
    },
    # ── Code Quality ──────────────────────────────────────────────────────────
    {
        "category": "Quality",
        "name": "Mutable Default Argument",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: mutable-default-argument
    message: >
      Mutable default argument is shared across all calls to this function.
      Use None as the default and initialize inside the function body.
    severity: WARNING
    languages: [python]
    patterns:
      - pattern: def $F(..., $X = [], ...): ...
      - pattern: def $F(..., $X = {}, ...): ...
      - pattern: def $F(..., $X = set(), ...): ...
    fix: def $F(..., $X = None, ...): ...
""",
    },
    {
        "category": "Quality",
        "name": "Exception Swallowed Silently",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: exception-swallowed
    message: >
      Exception caught and silently ignored. At minimum, log the exception
      so failures are visible: except Exception as exc: log.debug(..., exc)
    severity: WARNING
    languages: [python]
    pattern: |
      try:
          ...
      except Exception:
          pass
""",
    },
    {
        "category": "Quality",
        "name": "Print in Library Code",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: print-in-library
    message: >
      print() in library code. Use logging instead:
      log = logging.getLogger(__name__); log.info(...)
    severity: WARNING
    languages: [python]
    pattern: print(...)
    fix: log.debug(...)
""",
    },
    {
        "category": "Quality",
        "name": "TODO/FIXME Comment",
        "languages": ["python", "javascript", "go", "java"],
        "yaml": """\
rules:
  - id: todo-fixme-comment
    message: TODO/FIXME comment found — track this in your issue tracker instead.
    severity: INFO
    languages: [python, javascript, go, java]
    pattern: "# TODO: ..."
""",
    },
    {
        "category": "Quality",
        "name": "Bare Assert (production code)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: bare-assert-production
    message: >
      assert statements are stripped by Python when run with -O flag.
      Use explicit if/raise for production validation.
    severity: WARNING
    languages: [python]
    pattern: assert $X == $Y
""",
    },
    # ── Performance ──────────────────────────────────────────────────────────
    {
        "category": "Performance",
        "name": "N+1 Query in Loop",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: n-plus-one-query
    message: >
      Database query inside a loop causes N+1 query problem.
      Batch the queries outside the loop using filter(id__in=[...]).
    severity: WARNING
    languages: [python]
    patterns:
      - pattern: |
          for $X in $LIST:
              ...
              $MODEL.objects.get(...)
              ...
      - pattern: |
          for $X in $LIST:
              ...
              $MODEL.objects.filter(...)
              ...
""",
    },
    {
        "category": "Performance",
        "name": "String Concatenation in Loop",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: string-concat-loop
    message: >
      String concatenation in a loop is O(n²). 
      Collect strings in a list and use ''.join(parts) after the loop.
    severity: WARNING
    languages: [python]
    pattern: |
      for $X in $ITER:
          $STR += $VAL
""",
    },
    # ── Custom templates ─────────────────────────────────────────────────────
    {
        "category": "Custom",
        "name": "Empty Rule (start here)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: my-custom-rule
    message: Describe what this rule catches and why it matters.
    severity: WARNING
    languages: [python]
    pattern: your_pattern_here($X)
""",
    },
    {
        "category": "Custom",
        "name": "Rule with Autofix",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: rule-with-fix
    message: Unsafe function — use safe_alternative() instead.
    severity: WARNING
    languages: [python]
    pattern: unsafe_function($X)
    fix: safe_alternative($X)
""",
    },
    {
        "category": "Custom",
        "name": "Pattern with Conditions (metavariable-regex)",
        "languages": ["python"],
        "yaml": """\
rules:
  - id: flagged-function-calls
    message: Call to flagged function detected.
    severity: WARNING
    languages: [python]
    patterns:
      - pattern: $FUNC($X)
        where:
          - metavariable-regex:
              metavariable: $FUNC
              regex: "(dangerous|unsafe|deprecated)_.*"
""",
    },
]


async def run_semgrep_ws(rule_yaml: str, test_code: str, language: str) -> dict:
    """
    Run Semgrep with a rule against test code. Returns match results + errors.
    Called by the WebSocket handler for live matching.
    """
    result: dict = {"matches": [], "errors": [], "ast": None, "elapsed_ms": 0}
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path  = Path(tmpdir)
        rule_file    = tmpdir_path / "rule.yaml"
        ext          = {"python":"py","javascript":"js","typescript":"ts",
                        "go":"go","rust":"rs","java":"java","ruby":"rb"}.get(language,"py")
        test_file    = tmpdir_path / f"test.{ext}"

        rule_file.write_text(rule_yaml)
        test_file.write_text(test_code)

        # ── Run semgrep match ─────────────────────────────────────────────
        try:
            proc = await asyncio.create_subprocess_exec(
                "semgrep", "--config", str(rule_file),
                "--json", "--no-git-ignore", str(test_file),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15.0)

            if stdout:
                try:
                    data    = json.loads(stdout.decode())
                    matches = data.get("results", [])
                    result["matches"] = [
                        {
                            "line":       m["start"]["line"],
                            "col":        m["start"]["col"],
                            "end_line":   m["end"]["line"],
                            "end_col":    m["end"]["col"],
                            "message":    m.get("extra", {}).get("message", ""),
                            "severity":   m.get("extra", {}).get("severity", "WARNING"),
                            "rule_id":    m.get("check_id", ""),
                            "snippet":    m.get("extra", {}).get("lines", ""),
                            "metavars":   {
                                k: v.get("abstract_content", "")
                                for k, v in m.get("extra", {}).get("metavars", {}).items()
                            },
                        }
                        for m in matches
                    ]
                    errs = data.get("errors", [])
                    result["errors"] = [e.get("message", str(e)) for e in errs]
                except json.JSONDecodeError:
                    if stderr:
                        result["errors"] = [stderr.decode()[:500]]

            elif stderr:
                err_text = stderr.decode()
                if "Error" in err_text or "Invalid" in err_text:
                    result["errors"] = [err_text[:500]]

        except FileNotFoundError:
            result["errors"] = ["semgrep not found. Install: pip install semgrep"]
        except asyncio.TimeoutError:
            result["errors"] = ["Semgrep timed out (15s). Simplify your pattern."]
        except Exception as exc:
            result["errors"] = [str(exc)]

        # ── Run AST dump ──────────────────────────────────────────────────
        try:
            ast_proc = await asyncio.create_subprocess_exec(
                "semgrep", "--dump-ast", "--lang", language, str(test_file),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            ast_out, _ = await asyncio.wait_for(ast_proc.communicate(), timeout=10.0)
            if ast_out:
                raw = ast_out.decode()
                result["ast"] = _parse_ast_output(raw)
        except Exception:
            pass  # AST is supplementary, failure is OK

    result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000)
    return result


def validate_rule(rule_yaml: str) -> dict:
    """Validate rule YAML with semgrep --validate. Returns {valid, errors}."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        f.write(rule_yaml)
        fname = f.name
    try:
        r = subprocess.run(
            ["semgrep", "--validate", "--config", fname],
            capture_output=True, text=True, timeout=10,
        )
        valid  = r.returncode == 0
        errors = []
        if not valid:
            for line in (r.stderr or r.stdout).splitlines():
                if line.strip():
                    errors.append(line.strip())
        return {"valid": valid, "errors": errors[:10]}
    except FileNotFoundError:
        return {"valid": False, "errors": ["semgrep not installed: pip install semgrep"]}
    except Exception as exc:
        return {"valid": False, "errors": [str(exc)]}
    finally:
        Path(fname).unlink(missing_ok=True)


def generate_rule_docs(rule_yaml: str) -> str:
    """Use AI to generate documentation for a Semgrep rule."""
    try:
        from koda.ai import ask  # noqa: PLC0415
        return ask(
            "You are a security engineer writing documentation for a Semgrep rule. "
            "Write a clear, concise explanation (3-5 sentences) covering: "
            "what the rule detects, why it's a problem, and how to fix it. "
            "Be specific and actionable.",
            f"Rule YAML:\n```yaml\n{rule_yaml[:2000]}\n```",
            max_tokens=300,
        )
    except Exception as exc:
        return f"AI documentation generation failed: {exc}"


def _parse_ast_output(raw: str) -> dict:
    """
    Parse semgrep --dump-ast output into a nested tree structure
    suitable for rendering as a collapsible tree in the UI.
    """
    lines   = raw.strip().splitlines()
    root    = {"type": "Program", "children": [], "line": 0}
    stack   = [(0, root)]
    node_re = __import__("re").compile(r"^(\s*)([\w.]+)(?:\s+\[(\d+)-(\d+)\])?(?:\s*:\s*(.+))?$")

    for raw_line in lines[:200]:  # cap to avoid huge trees
        m = node_re.match(raw_line)
        if not m:
            continue
        indent   = len(m.group(1))
        node_type= m.group(2)
        start    = int(m.group(3)) if m.group(3) else 0
        end      = int(m.group(4)) if m.group(4) else 0
        value    = m.group(5) or ""

        node = {"type": node_type, "line": start, "end": end,
                "value": value[:80], "children": []}

        # Pop stack to find parent at correct indent level
        while len(stack) > 1 and stack[-1][0] >= indent:
            stack.pop()

        if stack:
            stack[-1][1]["children"].append(node)
        stack.append((indent, node))

    return root


def get_templates() -> list[dict]:
    """Return all rule templates grouped by category."""
    return RULE_TEMPLATES


def save_false_positive(rule_id: str, match: dict, reason: str = "") -> None:
    """Record a false positive in the local SQLite store."""
    try:
        import sqlite3, time  # noqa: PLC0415
        db_path = Path(os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser() / "false_positives.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(db_path))
        con.execute("""
            CREATE TABLE IF NOT EXISTS false_positives
            (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, match_json TEXT,
             reason TEXT, ts TEXT)
        """)
        con.execute(
            "INSERT INTO false_positives (rule_id, match_json, reason, ts) VALUES (?,?,?,?)",
            (rule_id, json.dumps(match), reason, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        )
        con.commit()
        con.close()
    except Exception as exc:
        log.debug("save_false_positive: %s", exc)


def get_false_positives(rule_id: str | None = None) -> list[dict]:
    """Retrieve recorded false positives."""
    try:
        import sqlite3  # noqa: PLC0415
        db_path = Path(os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser() / "false_positives.db"
        if not db_path.exists():
            return []
        con  = sqlite3.connect(str(db_path))
        sql  = "SELECT rule_id, match_json, reason, ts FROM false_positives"
        args = []
        if rule_id:
            sql += " WHERE rule_id = ?"
            args.append(rule_id)
        rows = con.execute(sql + " ORDER BY ts DESC LIMIT 100", args).fetchall()
        con.close()
        return [{"rule_id": r[0], "match": json.loads(r[1]), "reason": r[2], "ts": r[3]} for r in rows]
    except Exception:
        return []