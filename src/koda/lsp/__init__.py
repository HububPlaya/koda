"""
koda.lsp
─────────
Outputs findings in LSP (Language Server Protocol) diagnostic format.
This allows koda findings to appear as inline squiggles/diagnostics
in VS Code, Neovim, or any LSP-compatible editor — without an extension.

Two modes:

1. File output (--lsp flag on review):
   Writes diagnostics.json that editors/tools can consume.

2. stdio LSP server (koda lsp serve):
   A minimal LSP server that responds to textDocument/diagnostic requests.
   Add to VS Code settings.json:
       "languageServerExample.serverPath": "koda lsp serve"

LSP diagnostic format reference:
https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#diagnostic

VS Code tasks.json integration:
    {
      "type": "shell",
      "command": "koda review ${workspaceFolder} --lsp --lsp-output .koda/diagnostics.json",
      "group": "build",
      "problemMatcher": {
        "pattern": { ... }  // see docs/vscode_problem_matcher.json
      }
    }
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SEVERITY_LSP = {
    "critical":   1,   # DiagnosticSeverity.Error
    "warning":    2,   # DiagnosticSeverity.Warning
    "suggestion": 3,   # DiagnosticSeverity.Information
}

SEVERITY_VSCODE = {
    "critical":   "error",
    "warning":    "warning",
    "suggestion": "info",
}


def _sev(f: Any)   -> str: return f.severity if hasattr(f,"severity") else f.get("severity","suggestion")
def _line(f: Any)  -> int: return max(0, int(f.line if hasattr(f,"line") else f.get("line") or 1) - 1)
def _title(f: Any) -> str: return f.title    if hasattr(f,"title")    else f.get("title","")
def _detail(f: Any)-> str: return f.detail   if hasattr(f,"detail")   else f.get("detail","")


def write_lsp_diagnostics(
    results: dict[str, list[Any]],
    output: Path,
) -> Path:
    """
    Write LSP-format diagnostics JSON.

    Format:
    {
      "uri": "file:///path/to/file.py",
      "diagnostics": [
        {
          "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 999}},
          "severity": 1,
          "source": "koda",
          "message": "title: detail",
          "code": "koda/finding"
        }
      ]
    }
    """
    output_data = []
    for filepath, findings in results.items():
        path = Path(filepath)
        diags = []
        for f in findings:
            line = _line(f)
            diags.append({
                "range": {
                    "start": {"line": line, "character": 0},
                    "end":   {"line": line, "character": 999},
                },
                "severity": SEVERITY_LSP.get(_sev(f), 3),
                "source":   "koda",
                "message":  f"{_title(f)}: {_detail(f)}",
                "code":     f"koda/{_sev(f)}",
            })
        output_data.append({
            "uri":         path.resolve().as_uri(),
            "diagnostics": diags,
        })

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(output_data, indent=2))
    return output


def write_vscode_problem_format(
    results: dict[str, list[Any]],
    output: Path,
) -> Path:
    """
    Write findings in VS Code problemMatcher format (one line per finding).
    Consumable by VS Code tasks with a matching problemMatcher pattern.

    Pattern: filepath:line:severity:title
    """
    lines = []
    for filepath, findings in results.items():
        for f in findings:
            lines.append(
                f"{filepath}:{(_line(f)+1)}:{SEVERITY_VSCODE.get(_sev(f),'info')}:{_title(f)}"
            )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    return output


def serve_lsp() -> None:
    """
    Minimal LSP server over stdio.
    Responds to initialize, textDocument/diagnostic, and shutdown.
    """
    import threading

    def _read_message() -> dict | None:
        header = b""
        while not header.endswith(b"\r\n\r\n"):
            ch = sys.stdin.buffer.read(1)
            if not ch:
                return None
            header += ch
        length = 0
        for line in header.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1].strip())
        body = sys.stdin.buffer.read(length)
        return json.loads(body)

    def _send_message(data: dict) -> None:
        body = json.dumps(data).encode()
        header = f"Content-Length: {len(body)}\r\n\r\n".encode()
        sys.stdout.buffer.write(header + body)
        sys.stdout.buffer.flush()

    def _handle(msg: dict) -> dict | None:
        method  = msg.get("method", "")
        msg_id  = msg.get("id")

        if method == "initialize":
            return {
                "jsonrpc": "2.0", "id": msg_id,
                "result": {
                    "capabilities": {
                        "diagnosticProvider": {
                            "interFileDependencies": False,
                            "workspaceDiagnostics": False,
                        }
                    }
                }
            }

        if method == "textDocument/diagnostic":
            uri = msg.get("params", {}).get("textDocument", {}).get("uri", "")
            filepath = Path(uri.replace("file://", ""))
            diagnostics = []
            if filepath.exists():
                from koda.reviewer.core import _review_file  # noqa: PLC0415
                findings = _review_file(filepath)
                for f in findings:
                    line = _line(f)
                    diagnostics.append({
                        "range": {"start": {"line": line, "character": 0},
                                  "end":   {"line": line, "character": 999}},
                        "severity": SEVERITY_LSP.get(_sev(f), 3),
                        "source":   "koda",
                        "message":  f"{_title(f)}: {_detail(f)}",
                    })
            return {
                "jsonrpc": "2.0", "id": msg_id,
                "result":  {"kind": "full", "items": diagnostics},
            }

        if method == "shutdown":
            return {"jsonrpc": "2.0", "id": msg_id, "result": None}

        if method == "exit":
            sys.exit(0)

        return None

    while True:
        try:
            msg = _read_message()
            if msg is None:
                break
            response = _handle(msg)
            if response:
                _send_message(response)
        except (json.JSONDecodeError, KeyError, BrokenPipeError):
            break