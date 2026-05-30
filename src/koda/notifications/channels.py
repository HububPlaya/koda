"""
koda.notifications.channels
────────────────────────────
Communication channels: Slack (via sinks), Teams, Discord, Email, SMS.
Plus VCS PR comment helpers (GitLab, Bitbucket).
"""
from __future__ import annotations

import json
import logging
import os
import urllib.request
from typing import Any

from koda.notifications import _counts, _sev, _post  # shared helpers

log = logging.getLogger(__name__)

def send_teams(
    results: dict[str, list],
    webhook_url: str | None = None,
) -> bool:
    """
    Post findings to Microsoft Teams via Adaptive Card webhook.
    Set up a Teams incoming webhook and pass the URL.
    """
    url = webhook_url or os.environ.get("KODA_TEAMS_WEBHOOK_URL") or os.environ.get("DEVAI_TEAMS_WEBHOOK_URL", "")
    if not url:
        return False

    c = _counts(results)
    color = "attention" if c["critical"] > 0 else "warning" if c["warning"] > 0 else "good"

    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type":    "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {
                        "type": "TextBlock",
                        "size": "Medium",
                        "weight": "Bolder",
                        "text": f"koda Review — {c['critical']} critical, {c['warning']} warnings",
                        "color": color,
                    },
                    {
                        "type": "FactSet",
                        "facts": [
                            {"title": "Critical",   "value": str(c["critical"])},
                            {"title": "Warnings",   "value": str(c["warning"])},
                            {"title": "Suggestions","value": str(c["suggestion"])},
                            {"title": "Files",      "value": str(len(results))},
                        ]
                    },
                    {
                        "type": "TextBlock",
                        "text": "Top critical findings:",
                        "wrap": True,
                        "isVisible": c["critical"] > 0,
                    },
                    *[
                        {
                            "type": "TextBlock",
                            "text": f"• {fp}: {f.title if hasattr(f,'title') else f.get('title','')}",
                            "wrap": True,
                            "color": "attention",
                        }
                        for fp, findings in results.items()
                        for f in findings
                        if _sev(f) == "critical"
                    ][:5],
                ],
            }
        }]
    }
    return _post(url, card) is not None


# ── Discord ───────────────────────────────────────────────────────────────────

def send_discord(
    results: dict[str, list],
    webhook_url: str | None = None,
) -> bool:
    """Post findings to Discord via webhook embed."""
    url = webhook_url or os.environ.get("KODA_DISCORD_WEBHOOK_URL") or os.environ.get("DEVAI_DISCORD_WEBHOOK_URL", "")
    if not url:
        return False

    c     = _counts(results)
    color = 0xef4444 if c["critical"] > 0 else 0xf59e0b if c["warning"] > 0 else 0x10b981

    # Top critical findings as embed fields
    fields = []
    for fp, findings in results.items():
        for f in findings:
            if _sev(f) == "critical":
                title = f.title if hasattr(f, "title") else f.get("title", "")
                fields.append({"name": f"🔴 {fp}", "value": title, "inline": False})
            if len(fields) >= 5:
                break
        if len(fields) >= 5:
            break

    payload = {
        "embeds": [{
            "title":       f"koda Review — {c['critical']} critical",
            "description": f"**{c['critical']}** critical  **{c['warning']}** warnings  **{c['suggestion']}** suggestions\nScanned {len(results)} file(s)",
            "color":       color,
            "fields":      fields,
            "footer":      {"text": "koda code review"},
        }]
    }
    return _post(url, payload) is not None


# ── Email ─────────────────────────────────────────────────────────────────────

def send_email(
    results: dict[str, list],
    to: str | list[str] | None = None,
    from_addr: str | None = None,
    smtp_host: str | None = None,
    smtp_port: int | None = None,
    smtp_user: str | None = None,
    smtp_pass: str | None = None,
    subject: str | None = None,
) -> bool:
    """Send findings digest via SMTP email."""
    recipients = to or os.environ.get("KODA_EMAIL_TO") or os.environ.get("DEVAI_EMAIL_TO", "")
    if not recipients:
        return False
    if isinstance(recipients, str):
        recipients = [r.strip() for r in recipients.split(",")]

    host = smtp_host or os.environ.get("KODA_SMTP_HOST") or os.environ.get("DEVAI_SMTP_HOST", "localhost")
    port = smtp_port or int(os.environ.get("KODA_SMTP_PORT") or os.environ.get("DEVAI_SMTP_PORT", "587"))
    user = smtp_user or os.environ.get("KODA_SMTP_USER") or os.environ.get("DEVAI_SMTP_USER", "")
    pwd  = smtp_pass or os.environ.get("KODA_SMTP_PASS") or os.environ.get("DEVAI_SMTP_PASS", "")
    frm  = from_addr or os.environ.get("KODA_EMAIL_FROM") or os.environ.get("DEVAI_EMAIL_FROM", user or "koda@localhost")
    c    = _counts(results)

    subj = subject or f"koda Review: {c['critical']} critical, {c['warning']} warnings"

    # Build HTML body
    rows = []
    for fp, findings in results.items():
        for f in findings:
            sev   = _sev(f)
            title = f.title  if hasattr(f,"title")  else f.get("title","")
            detail= f.detail if hasattr(f,"detail") else f.get("detail","")
            line  = f.line   if hasattr(f,"line")   else f.get("line","")
            color = {"critical":"#ef4444","warning":"#f59e0b","suggestion":"#3b82f6"}.get(sev,"#6b7280")
            rows.append(f"<tr><td><span style='color:{color}'>{sev}</span></td>"
                        f"<td>{fp}:{line}</td><td><b>{title}</b><br>{detail}</td></tr>")

    html = f"""<html><body style='font-family:monospace;background:#0f1117;color:#e8eaf0;padding:1rem'>
<h2 style='color:#f5c842'>koda Review</h2>
<p>Critical: <b style='color:#ef4444'>{c['critical']}</b> &nbsp;
   Warnings: <b style='color:#f59e0b'>{c['warning']}</b> &nbsp;
   Suggestions: <b style='color:#3b82f6'>{c['suggestion']}</b></p>
<table border='0' cellpadding='6' style='width:100%;border-collapse:collapse'>
<tr style='border-bottom:1px solid #2e3250'><th>Sev</th><th>Location</th><th>Finding</th></tr>
{''.join(rows[:50])}
</table>
</body></html>"""

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subj
    msg["From"]    = frm
    msg["To"]      = ", ".join(recipients)
    msg.attach(MIMEText(html, "html"))

    try:
        with smtplib.SMTP(host, port) as server:
            server.ehlo()
            if port in (587, 465):
                server.starttls()
            if user and pwd:
                server.login(user, pwd)
            server.sendmail(frm, recipients, msg.as_string())
        return True
    except Exception:
        return False


# ── SMS via Twilio ────────────────────────────────────────────────────────────

def send_sms(
    results: dict[str, list],
    to: str | None = None,
    from_number: str | None = None,
    account_sid: str | None = None,
    auth_token: str | None = None,
    only_critical: bool = True,
) -> bool:
    """
    Send SMS alert via Twilio for critical findings.
    Install: pip install twilio
    """
    c = _counts(results)
    if only_critical and c["critical"] == 0:
        return True   # nothing to send

    sid   = account_sid  or os.environ.get("TWILIO_ACCOUNT_SID", "")
    token = auth_token   or os.environ.get("TWILIO_AUTH_TOKEN", "")
    to_   = to           or os.environ.get("TWILIO_TO", "")
    frm   = from_number  or os.environ.get("TWILIO_FROM", "")

    if not all([sid, token, to_, frm]):
        return False

    message = (f"koda alert: {c['critical']} critical, {c['warning']} warnings "
               f"across {len(results)} files.")

    try:
        from twilio.rest import Client
        Client(sid, token).messages.create(body=message, from_=frm, to=to_)
        return True
    except ImportError:
        # Fallback via urllib
        import base64
        import urllib.parse
        creds  = base64.b64encode(f"{sid}:{token}".encode()).decode()
        data   = urllib.parse.urlencode({"Body": message, "From": frm, "To": to_}).encode()
        req    = urllib.request.Request(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            data=data,
            headers={"Authorization": f"Basic {creds}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10):
                return True
        except urllib.error.URLError:
            return False
    except Exception:
        return False


# ── CI/CD platform integrations ───────────────────────────────────────────────

def post_gitlab_mr_comment(
    results: dict[str, list],
    project_id: str | int | None = None,
    mr_iid: int | None = None,
    gitlab_token: str | None = None,
    gitlab_url: str = "https://gitlab.com",
) -> bool:
    """Post findings summary as a GitLab MR comment."""
    pid   = project_id or os.environ.get("CI_PROJECT_ID", "")
    iid   = mr_iid or int(os.environ.get("CI_MERGE_REQUEST_IID", "0") or 0)
    token = gitlab_token or os.environ.get("GITLAB_TOKEN", os.environ.get("CI_JOB_TOKEN", ""))
    if not all([pid, iid, token]):
        return False

    c    = _counts(results)
    body = (f"## koda Review\n\n"
            f"🔴 {c['critical']} critical  🟡 {c['warning']} warnings  "
            f"🔵 {c['suggestion']} suggestions\n\n"
            f"Scanned {len(results)} file(s).\n\n"
            f"*Generated by koda*")

    url  = f"{gitlab_url}/api/v4/projects/{pid}/merge_requests/{iid}/notes"
    data = json.dumps({"body": body}).encode()
    req  = urllib.request.Request(
        url, data=data,
        headers={"PRIVATE-TOKEN": token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except urllib.error.URLError:
        return False


def post_bitbucket_pr_comment(
    results: dict[str, list],
    workspace: str | None = None,
    repo_slug: str | None = None,
    pr_id: int | None = None,
    username: str | None = None,
    app_password: str | None = None,
) -> bool:
    """Post findings summary to a Bitbucket PR."""
    import base64
    ws   = workspace  or os.environ.get("BITBUCKET_WORKSPACE", "")
    repo = repo_slug  or os.environ.get("BITBUCKET_REPO_SLUG", "")
    pr   = pr_id      or int(os.environ.get("BITBUCKET_PR_ID", "0") or 0)
    user = username   or os.environ.get("BITBUCKET_USERNAME", "")
    pwd  = app_password or os.environ.get("BITBUCKET_APP_PASSWORD", "")

    if not all([ws, repo, pr, user, pwd]):
        return False

    c    = _counts(results)
    body = (f"**koda Review**: 🔴 {c['critical']} critical, 🟡 {c['warning']} warnings, "
            f"🔵 {c['suggestion']} suggestions across {len(results)} files.")

    creds = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    url   = f"https://api.bitbucket.org/2.0/repositories/{ws}/{repo}/pullrequests/{pr}/comments"
    data  = json.dumps({"content": {"raw": body}}).encode()
    req   = urllib.request.Request(
        url, data=data,
        headers={"Authorization": f"Basic {creds}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except urllib.error.URLError:
        return False


# ── PagerDuty integration ─────────────────────────────────────────────────────