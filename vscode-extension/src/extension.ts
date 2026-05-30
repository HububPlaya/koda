/**
 * koda VS Code Extension
 * 
 * Connects to the koda REST API server (koda api serve) to provide:
 * - Inline diagnostics (squiggles) for findings
 * - Commands for review, fix, secrets scan, explain, chat
 * - Sidebar panel with findings, history, and budget
 * - Status bar showing finding counts
 * - Auto-review on save (optional)
 */

import * as vscode from "vscode";

// ── Types ─────────────────────────────────────────────────────────────────────

interface Finding {
  severity: "critical" | "warning" | "suggestion";
  line: number | null;
  title: string;
  detail: string;
}

interface ReviewResponse {
  findings: Record<string, Finding[]>;
  summary: { critical: number; warning: number; suggestion: number; files: number };
}

interface BudgetStatus {
  daily_budget: number | null;
  daily_spent: number;
  daily_pct: number | null;
  weekly_budget: number | null;
  weekly_spent: number;
}

// ── Severity mappings ─────────────────────────────────────────────────────────

const SEV_TO_DIAGNOSTIC: Record<string, vscode.DiagnosticSeverity> = {
  critical:   vscode.DiagnosticSeverity.Error,
  warning:    vscode.DiagnosticSeverity.Warning,
  suggestion: vscode.DiagnosticSeverity.Information,
};

// ── API client ────────────────────────────────────────────────────────────────

function apiUrl(): string {
  return vscode.workspace.getConfiguration("koda").get("apiUrl", "http://localhost:8000");
}

async function apiPost<T>(path: string, body: object): Promise<T> {
  const resp = await fetch(`${apiUrl()}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`koda API error ${resp.status}: ${text}`);
  }
  return resp.json() as Promise<T>;
}

async function apiGet<T>(path: string): Promise<T> {
  const resp = await fetch(`${apiUrl()}${path}`);
  if (!resp.ok) throw new Error(`koda API ${resp.status}: ${path}`);
  return resp.json() as Promise<T>;
}

async function isApiReachable(): Promise<boolean> {
  try {
    const resp = await fetch(`${apiUrl()}/health`, { signal: AbortSignal.timeout(2000) });
    return resp.ok;
  } catch {
    return false;
  }
}

// ── Diagnostic collection ─────────────────────────────────────────────────────

let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;

function applyDiagnostics(findings: Record<string, Finding[]>): void {
  diagnosticCollection.clear();
  const config   = vscode.workspace.getConfiguration("koda");
  const minSev   = config.get<string>("minSeverityDiagnostic", "warning");
  const sevRank  = { critical: 0, warning: 1, suggestion: 2 };
  const minRank  = sevRank[minSev as keyof typeof sevRank] ?? 1;

  let totalCrit = 0, totalWarn = 0;

  for (const [filepath, filefindings] of Object.entries(findings)) {
    const uri  = vscode.Uri.file(filepath);
    const diags: vscode.Diagnostic[] = [];

    for (const f of filefindings) {
      if ((sevRank[f.severity] ?? 2) > minRank) continue;
      const line = Math.max(0, (f.line ?? 1) - 1);
      const range = new vscode.Range(line, 0, line, 999);
      const diag  = new vscode.Diagnostic(
        range,
        `${f.title}: ${f.detail}`,
        SEV_TO_DIAGNOSTIC[f.severity] ?? vscode.DiagnosticSeverity.Information,
      );
      diag.source = "koda";
      diag.code   = f.severity;
      diags.push(diag);

      if (f.severity === "critical") totalCrit++;
      else if (f.severity === "warning") totalWarn++;
    }

    diagnosticCollection.set(uri, diags);
  }

  // Update status bar
  if (totalCrit > 0) {
    statusBarItem.text   = `$(error) koda: ${totalCrit} critical`;
    statusBarItem.color  = new vscode.ThemeColor("statusBarItem.errorBackground");
  } else if (totalWarn > 0) {
    statusBarItem.text   = `$(warning) koda: ${totalWarn} warnings`;
    statusBarItem.color  = new vscode.ThemeColor("statusBarItem.warningBackground");
  } else {
    statusBarItem.text   = `$(check) koda: clean`;
    statusBarItem.color  = undefined;
  }
}

// ── Commands ──────────────────────────────────────────────────────────────────

async function reviewFile(uri?: vscode.Uri): Promise<void> {
  const target = uri ?? vscode.window.activeTextEditor?.document.uri;
  if (!target) {
    vscode.window.showWarningMessage("koda: no file selected");
    return;
  }

  const config  = vscode.workspace.getConfiguration("koda");
  statusBarItem.text = "$(sync~spin) koda: reviewing…";

  try {
    const result = await apiPost<ReviewResponse>("/review", {
      path:    target.fsPath,
      backend: config.get("backend"),
      model:   config.get("model") || undefined,
    });
    applyDiagnostics(result.findings);
    vscode.window.showInformationMessage(
      `koda: ${result.summary.critical} critical, ${result.summary.warning} warnings`
    );
  } catch (err) {
    vscode.window.showErrorMessage(`koda: ${err}`);
    statusBarItem.text = "$(error) koda: error";
  }
}

async function reviewWorkspace(): Promise<void> {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders?.length) {
    vscode.window.showWarningMessage("koda: no workspace open");
    return;
  }

  const config = vscode.workspace.getConfiguration("koda");
  statusBarItem.text = "$(sync~spin) koda: reviewing workspace…";

  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "koda reviewing…", cancellable: false },
    async () => {
      try {
        const result = await apiPost<ReviewResponse>("/review", {
          path:     folders[0].uri.fsPath,
          parallel: 4,
          backend:  config.get("backend"),
          model:    config.get("model") || undefined,
        });
        applyDiagnostics(result.findings);
        vscode.window.showInformationMessage(
          `koda: ${result.summary.critical} critical, ${result.summary.warning} warnings across ${result.summary.files} files`
        );
      } catch (err) {
        vscode.window.showErrorMessage(`koda workspace review failed: ${err}`);
      }
    }
  );
}

async function fixFile(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;

  const answer = await vscode.window.showQuickPick(["Dry run (show diffs)", "Apply fixes"], {
    placeHolder: "How would you like to apply fixes?"
  });
  if (!answer) return;

  const dryRun = answer.startsWith("Dry");
  const config = vscode.workspace.getConfiguration("koda");

  try {
    const result = await apiPost<{ applied: number; skipped: number; diffs: string[]; dry_run: boolean }>("/fix", {
      path:     editor.document.uri.fsPath,
      dry_run:  dryRun,
      backend:  config.get("backend"),
    });

    if (dryRun && result.diffs.length > 0) {
      const doc = await vscode.workspace.openTextDocument({
        content: result.diffs.join("\n\n---\n\n"),
        language: "diff",
      });
      vscode.window.showTextDocument(doc);
    } else if (!dryRun) {
      vscode.window.showInformationMessage(`koda: ${result.applied} fixes applied`);
      await reviewFile(editor.document.uri);   // re-review to update diagnostics
    }
  } catch (err) {
    vscode.window.showErrorMessage(`koda fix failed: ${err}`);
  }
}

async function scanSecrets(): Promise<void> {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders?.length) return;

  try {
    const result = await apiPost<{ total: number; has_critical: boolean; findings: Record<string, unknown[]> }>(
      "/secrets", { path: folders[0].uri.fsPath }
    );

    if (result.total === 0) {
      vscode.window.showInformationMessage("koda: No secrets detected ✓");
    } else {
      vscode.window.showWarningMessage(
        `koda: ${result.total} potential secrets found!`,
        "Show Details"
      ).then(action => {
        if (action === "Show Details") {
          vscode.commands.executeCommand("koda.findings.focus");
        }
      });
    }
  } catch (err) {
    vscode.window.showErrorMessage(`koda secrets scan failed: ${err}`);
  }
}

async function explainFile(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;

  const config = vscode.workspace.getConfiguration("koda");
  statusBarItem.text = "$(sync~spin) koda: explaining…";

  try {
    const result = await apiPost<{ explanation: string }>("/explain", {
      path:    editor.document.uri.fsPath,
      backend: config.get("backend"),
    });

    const panel = vscode.window.createWebviewPanel(
      "koda.explanation", `koda: ${editor.document.fileName.split("/").pop()}`,
      vscode.ViewColumn.Beside,
      {}
    );
    panel.webview.html = `<!DOCTYPE html><html><body style="font-family:sans-serif;padding:1rem;max-width:800px">
      <h2>koda Explanation</h2>
      <pre style="white-space:pre-wrap;background:#1e1e1e;color:#d4d4d4;padding:1rem;border-radius:4px">${result.explanation.replace(/</g,"&lt;")}</pre>
    </body></html>`;
    statusBarItem.text = "$(check) koda";
  } catch (err) {
    vscode.window.showErrorMessage(`koda explain failed: ${err}`);
    statusBarItem.text = "$(error) koda: error";
  }
}

async function showBudget(): Promise<void> {
  try {
    const budget = await apiGet<BudgetStatus>("/budget");
    const lines  = [];
    if (budget.daily_budget) {
      lines.push(`Daily: $${budget.daily_spent.toFixed(4)} / $${budget.daily_budget.toFixed(2)} (${(budget.daily_pct ?? 0).toFixed(0)}%)`);
    }
    if (budget.weekly_budget) {
      lines.push(`Weekly: $${budget.weekly_spent.toFixed(4)} / $${budget.weekly_budget.toFixed(2)}`);
    }
    if (!lines.length) lines.push("No budget configured");
    vscode.window.showInformationMessage(`koda Budget: ${lines.join(" | ")}`);
  } catch {
    vscode.window.showWarningMessage("koda: API server not reachable. Run: koda api serve");
  }
}

// ── Extension lifecycle ───────────────────────────────────────────────────────

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("koda");
  context.subscriptions.push(diagnosticCollection);

  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBarItem.command = "koda.reviewWorkspace";
  statusBarItem.text    = "$(shield) koda";
  statusBarItem.tooltip = "Click to run koda review";
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  // Register commands
  context.subscriptions.push(
    vscode.commands.registerCommand("koda.reviewFile",     () => reviewFile()),
    vscode.commands.registerCommand("koda.reviewWorkspace",() => reviewWorkspace()),
    vscode.commands.registerCommand("koda.fixFile",        () => fixFile()),
    vscode.commands.registerCommand("koda.scanSecrets",    () => scanSecrets()),
    vscode.commands.registerCommand("koda.explainFile",    () => explainFile()),
    vscode.commands.registerCommand("koda.chat",           () => {
      vscode.window.showInformationMessage("Open a terminal and run: koda chat");
    }),
    vscode.commands.registerCommand("koda.showBudget",     () => showBudget()),
  );

  // Auto-review on save
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      const config = vscode.workspace.getConfiguration("koda");
      if (config.get("autoReviewOnSave") && await isApiReachable()) {
        await reviewFile(doc.uri);
      }
    })
  );

  // Check API reachability on startup
  isApiReachable().then(reachable => {
    if (!reachable) {
      statusBarItem.text    = "$(warning) koda: offline";
      statusBarItem.tooltip = "koda API not running. Start with: koda api serve";
    }
  });
}

export function deactivate(): void {
  diagnosticCollection?.dispose();
  statusBarItem?.dispose();
}
