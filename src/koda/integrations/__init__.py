"""
koda.integrations.issues
─────────────────────────
Create issues in Jira, Linear, and GitHub Issues for critical findings.

Environment:
    JIRA_URL / JIRA_TOKEN / JIRA_PROJECT_KEY / JIRA_USER_EMAIL
    LINEAR_API_KEY / LINEAR_TEAM_ID
    GITHUB_TOKEN / GITHUB_REPOSITORY
"""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from typing import Any


def _sev(f: Any) -> str:
    return f.severity if hasattr(f, "severity") else f.get("severity", "")
def _title(f: Any) -> str:
    return f.title if hasattr(f, "title") else f.get("title", "")
def _detail(f: Any) -> str:
    return f.detail if hasattr(f, "detail") else f.get("detail", "")
def _line(f: Any) -> Any:
    return f.line if hasattr(f, "line") else f.get("line")


def _post_json(url: str, body: dict, headers: dict) -> dict | None:
    data = json.dumps(body).encode()
    req  = urllib.request.Request(url, data=data,
                                   headers={**headers, "Content-Type": "application/json"},
                                   method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.URLError:
        return None


# ── Jira ──────────────────────────────────────────────────────────────────────

def create_jira_issues(
    results: dict[str, list],
    jira_url: str | None = None,
    project_key: str | None = None,
    api_token: str | None = None,
    email: str | None = None,
    severity_filter: list[str] | None = None,
) -> list[str]:
    """Create Jira issues for findings. Returns list of created issue keys."""
    import base64
    url     = (jira_url     or os.environ.get("JIRA_URL", "")).rstrip("/")
    project = project_key  or os.environ.get("JIRA_PROJECT_KEY", "")
    token   = api_token    or os.environ.get("JIRA_TOKEN", "")
    em      = email        or os.environ.get("JIRA_USER_EMAIL", "")
    filter_ = set(severity_filter or ["critical"])

    if not all([url, project, token, em]):
        return []

    creds   = base64.b64encode(f"{em}:{token}".encode()).decode()
    headers = {"Authorization": f"Basic {creds}"}

    PRIORITY = {"critical": "Highest", "warning": "High", "suggestion": "Medium"}
    created  = []

    for filepath, findings in results.items():
        for f in findings:
            if _sev(f) not in filter_:
                continue
            body = {
                "fields": {
                    "project":     {"key": project},
                    "summary":     f"[koda] {_title(f)} — {filepath}",
                    "description": {
                        "version": 1, "type": "doc",
                        "content": [{"type": "paragraph", "content": [
                            {"type": "text", "text": f"{_detail(f)}\n\nFile: {filepath}, Line: {_line(f)}"}
                        ]}]
                    },
                    "issuetype":   {"name": "Bug"},
                    "priority":    {"name": PRIORITY.get(_sev(f), "Medium")},
                    "labels":      ["koda", f"koda-{_sev(f)}"],
                }
            }
            result = _post_json(f"{url}/rest/api/3/issue", body, headers)
            if result and "key" in result:
                created.append(result["key"])

    return created


# ── Linear ────────────────────────────────────────────────────────────────────

def create_linear_issues(
    results: dict[str, list],
    api_key: str | None = None,
    team_id: str | None = None,
    severity_filter: list[str] | None = None,
) -> list[str]:
    """Create Linear issues for findings. Returns list of created issue IDs."""
    key    = api_key  or os.environ.get("LINEAR_API_KEY", "")
    team   = team_id  or os.environ.get("LINEAR_TEAM_ID", "")
    filter_= set(severity_filter or ["critical"])

    if not all([key, team]):
        return []

    PRIORITY = {"critical": 1, "warning": 2, "suggestion": 3}
    created  = []

    for filepath, findings in results.items():
        for f in findings:
            if _sev(f) not in filter_:
                continue
            mutation = """
            mutation CreateIssue($input: IssueCreateInput!) {
                issueCreate(input: $input) { success issue { id } }
            }"""
            variables = {
                "input": {
                    "teamId":      team,
                    "title":       f"[koda] {_title(f)} — {filepath}",
                    "description": f"{_detail(f)}\n\nFile: `{filepath}`, Line: {_line(f)}",
                    "priority":    PRIORITY.get(_sev(f), 3),
                    "labelIds":    [],
                }
            }
            result = _post_json(
                "https://api.linear.app/graphql",
                {"query": mutation, "variables": variables},
                {"Authorization": key},
            )
            if result:
                issue_id = (result.get("data", {}).get("issueCreate", {})
                            .get("issue", {}).get("id", ""))
                if issue_id:
                    created.append(issue_id)

    return created


# ── GitHub Issues ─────────────────────────────────────────────────────────────

def create_github_issues(
    results: dict[str, list],
    repo: str | None = None,
    token: str | None = None,
    severity_filter: list[str] | None = None,
    deduplicate: bool = True,
) -> list[int]:
    """
    Create GitHub Issues for persistent findings.
    With deduplicate=True, skips findings that already have an open issue.
    """
    repository = repo  or os.environ.get("GITHUB_REPOSITORY", "")
    gh_token   = token or os.environ.get("GITHUB_TOKEN", "")
    filter_    = set(severity_filter or ["critical"])

    if not all([repository, gh_token]):
        return []

    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept":        "application/vnd.github.v3+json",
        "User-Agent":    "koda/1.0",
    }

    # Get existing open issues labeled koda to avoid duplicates
    existing_titles: set[str] = set()
    if deduplicate:
        try:
            req = urllib.request.Request(
                f"https://api.github.com/repos/{repository}/issues?labels=koda&state=open&per_page=100",
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                issues = json.loads(resp.read())
                existing_titles = {i["title"] for i in issues}
        except Exception as exc:
            log.debug("%s:184: suppressed", exc)  # was: pass

    created = []
    LABELS  = {"critical": ["koda", "bug", "koda-critical"],
                "warning":  ["koda", "koda-warning"]}

    for filepath, findings in results.items():
        for f in findings:
            if _sev(f) not in filter_:
                continue
            title = f"[koda] {_title(f)} in {filepath}"
            if title in existing_titles:
                continue
            body_text = (f"## koda Finding\n\n"
                         f"**Severity**: {_sev(f)}\n"
                         f"**File**: `{filepath}`\n"
                         f"**Line**: {_line(f) or 'unknown'}\n\n"
                         f"### Detail\n{_detail(f)}\n\n"
                         f"---\n*Opened automatically by koda*")
            result = _post_json(
                f"https://api.github.com/repos/{repository}/issues",
                {"title": title, "body": body_text,
                 "labels": LABELS.get(_sev(f), ["koda"])},
                headers,
            )
            if result and "number" in result:
                created.append(result["number"])

    return created


# ── Linear webhook listener ───────────────────────────────────────────────────

def handle_linear_webhook(payload: dict, secret: str | None = None) -> dict:
    """
    Handle incoming Linear webhook events.
    When an issue linked to a koda finding is closed, mark the finding resolved.

    Setup in Linear:
      Team Settings → API → Webhooks → Add webhook
      URL: https://your-koda-server.com/webhooks/linear
      Events: Issue updated, Issue removed

    Returns {"action": "resolved"|"ignored", "fingerprint": str|None}
    """
    import os, hmac as _hmac, hashlib as _hs, json as _json

    # Verify signature if secret provided
    hook_secret = secret or os.environ.get("LINEAR_WEBHOOK_SECRET", "")
    if hook_secret and "signature" in payload:
        # Linear signs with HMAC-SHA256
        body_str = _json.dumps(payload, separators=(",",":"))
        expected = _hmac.new(hook_secret.encode(), body_str.encode(), _hs.sha256).hexdigest()
        if not _hmac.compare_digest(expected, payload.get("signature", "")):
            return {"action": "rejected", "fingerprint": None}

    action = payload.get("action", "")
    issue  = payload.get("data", {})

    if action in ("update", "remove") and issue.get("state", {}).get("type") == "completed":
        # Issue closed — look for koda fingerprint in issue labels or description
        description = issue.get("description", "")
        import re
        m = re.search(r"koda-fingerprint:([a-f0-9]{16})", description)
        if m:
            fingerprint = m.group(1)
            try:
                from koda.sla import get_sla_manager
                get_sla_manager()._store.resolve(fingerprint)
            except Exception as exc:
                log.debug("%s:254: suppressed", exc)  # was: pass
            return {"action": "resolved", "fingerprint": fingerprint}

    return {"action": "ignored", "fingerprint": None}


# ── Notion integration ────────────────────────────────────────────────────────

def send_to_notion_database(
    results: dict,
    database_id: str | None = None,
    token: str | None = None,
    severity_filter: list[str] | None = None,
) -> int:
    """
    Create Notion database entries for koda findings.

    Setup:
      1. Create a Notion integration: https://www.notion.so/my-integrations
      2. Share your database with the integration
      3. Set NOTION_TOKEN and NOTION_DATABASE_ID

    Database schema (create these properties):
      Name (title), Severity (select), File (text), Line (number),
      Detail (text), Status (select: Open/Resolved)

    Returns number of entries created.
    """
    import os, json as _json, urllib.request, urllib.error

    _token = token       or os.environ.get("NOTION_TOKEN", "")
    _db_id = database_id or os.environ.get("NOTION_DATABASE_ID", "")
    if not _token or not _db_id:
        raise ValueError("Notion requires NOTION_TOKEN and NOTION_DATABASE_ID")

    severity_filter = severity_filter or ["critical", "warning"]
    created = 0

    for filepath, findings in results.items():
        for f in findings:
            sev = f.severity if hasattr(f,"severity") else f.get("severity","")
            if sev not in severity_filter:
                continue
            title = f.title if hasattr(f,"title") else f.get("title","")
            detail= f.detail if hasattr(f,"detail") else f.get("detail","")
            line  = f.line   if hasattr(f,"line")   else f.get("line")

            page = {
                "parent":     {"database_id": _db_id},
                "properties": {
                    "Name":     {"title":  [{"text": {"content": title[:100]}}]},
                    "Severity": {"select": {"name": sev.title()}},
                    "File":     {"rich_text": [{"text": {"content": filepath[-200:]}}]},
                    "Line":     {"number": line or 0},
                    "Detail":   {"rich_text": [{"text": {"content": detail[:1000]}}]},
                    "Status":   {"select": {"name": "Open"}},
                }
            }
            body = _json.dumps(page).encode()
            req  = urllib.request.Request(
                "https://api.notion.com/v1/pages",
                data=body,
                headers={
                    "Authorization":    f"Bearer {_token}",
                    "Notion-Version":   "2022-06-28",
                    "Content-Type":     "application/json",
                },
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=10)
                created += 1
            except urllib.error.HTTPError as exc:
                import logging as _log
                _log.getLogger(__name__).warning("Notion API error: %s", exc.code)
    return created


# ── Confluence integration ────────────────────────────────────────────────────

def update_confluence_page(
    results: dict,
    page_id: str | None = None,
    space_key: str | None = None,
    title: str = "koda Code Review",
    base_url: str | None = None,
    username: str | None = None,
    api_token: str | None = None,
) -> bool:
    """
    Update a Confluence page with koda review results.

    Creates an HTML table of findings on a Confluence page.
    Config:
        CONFLUENCE_URL       e.g. https://yourcompany.atlassian.net
        CONFLUENCE_PAGE_ID   Page ID (from URL)
        CONFLUENCE_USERNAME  Your Atlassian email
        CONFLUENCE_API_TOKEN API token from id.atlassian.com
    """
    import os, json as _json, urllib.request, urllib.error, base64

    _url     = base_url  or os.environ.get("CONFLUENCE_URL", "")
    _page_id = page_id   or os.environ.get("CONFLUENCE_PAGE_ID", "")
    _user    = username  or os.environ.get("CONFLUENCE_USERNAME", "")
    _token   = api_token or os.environ.get("CONFLUENCE_API_TOKEN", "")
    if not all([_url, _page_id, _user, _token]):
        raise ValueError("Confluence requires CONFLUENCE_URL, CONFLUENCE_PAGE_ID, CONFLUENCE_USERNAME, CONFLUENCE_API_TOKEN")

    all_findings = [(fp, f) for fp, findings in results.items() for f in findings]
    n_crit = sum(1 for _, f in all_findings if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "critical")
    n_warn = sum(1 for _, f in all_findings if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "warning")

    rows = ""
    for filepath, f in sorted(all_findings, key=lambda x: (x[1].severity if hasattr(x[1],"severity") else x[1].get("severity",""))):
        sev   = f.severity if hasattr(f,"severity") else f.get("severity","")
        title_ = f.title   if hasattr(f,"title")   else f.get("title","")
        color  = {"critical": "#FF4444", "warning": "#FFAA00"}.get(sev, "#0066CC")
        rows += f'<tr><td><span style="color:{color}"><strong>{sev}</strong></span></td><td>{filepath.split("/")[-1]}</td><td>{title_[:80]}</td></tr>\n'

    html_content = f"""<h2>koda Review Summary</h2>
<p>🔴 <strong>{n_crit} critical</strong> &nbsp; 🟡 <strong>{n_warn} warnings</strong> &nbsp; across {len(results)} files</p>
<table><tr><th>Severity</th><th>File</th><th>Finding</th></tr>{rows}</table>
<p><em>Generated by koda</em></p>"""

    # Get current page version
    creds = base64.b64encode(f"{_user}:{_token}".encode()).decode()
    headers = {"Authorization": f"Basic {creds}", "Content-Type": "application/json"}

    get_req = urllib.request.Request(f"{_url}/wiki/rest/api/content/{_page_id}?expand=version", headers=headers)
    try:
        with urllib.request.urlopen(get_req, timeout=10) as resp:
            page_data = _json.loads(resp.read())
        version = page_data["version"]["number"] + 1
    except Exception:
        version = 1

    update = _json.dumps({
        "version": {"number": version},
        "title":   title,
        "type":    "page",
        "body":    {"storage": {"value": html_content, "representation": "storage"}},
    }).encode()

    put_req = urllib.request.Request(
        f"{_url}/wiki/rest/api/content/{_page_id}",
        data=update, headers=headers, method="PUT",
    )
    try:
        urllib.request.urlopen(put_req, timeout=15)
        return True
    except Exception as exc:
        import logging as _log
        _log.getLogger(__name__).warning("Confluence update failed: %s", exc)
        return False