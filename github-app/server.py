"""
koda GitHub App
───────────────
Self-hosted GitHub App that automatically reviews PRs and posts comments.

Setup:
    1. Create a GitHub App at https://github.com/settings/apps/new
       - Webhook URL: https://yourserver.com/webhook
       - Permissions: Pull requests (read/write), Contents (read)
       - Events: Pull request

    2. Set environment variables:
       GITHUB_APP_ID          App ID from GitHub
       GITHUB_APP_PRIVATE_KEY Path to .pem private key file
       GITHUB_WEBHOOK_SECRET  Webhook secret for HMAC verification
       KODA_BACKEND           AI backend to use
       KODA_MODEL             Model name (optional)

    3. Run:
       koda github-app serve --port 3000

The app will:
    - Review changed files on every PR open/sync
    - Post line-specific comments for critical and warning findings
    - Post a summary comment with finding counts
    - Update a commit check status (pass/fail based on criticals)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import subprocess
import tempfile
import time
from pathlib import Path

logger = logging.getLogger("koda.github_app")


def _verify_signature(payload: bytes, signature: str, secret: str) -> bool:
    """
    Verify GitHub webhook HMAC-SHA256 signature.
    Uses hmac.compare_digest for timing-safe comparison (prevents timing attacks).
    """
    if not signature or not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    # compare_digest is constant-time — prevents byte-by-byte timing attacks
    try:
        return hmac.compare_digest(expected.encode(), signature.encode())
    except (TypeError, AttributeError):
        return False


def _github_api(method: str, path: str, token: str, body: dict | None = None) -> dict | list | None:
    import urllib.request, urllib.error
    data = json.dumps(body).encode() if body else None
    req  = urllib.request.Request(
        f"https://api.github.com{path}",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
            "User-Agent": "koda-app/1.0",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        logger.error(f"GitHub API {method} {path} → {exc.code}: {exc.read().decode()}")
        return None


def _get_installation_token(app_id: str, private_key_path: str, installation_id: int) -> str:
    """Get an installation access token using JWT authentication."""
    try:
        import jwt as pyjwt  # PyJWT
    except ImportError:
        raise RuntimeError("GitHub App requires: pip install PyJWT cryptography")

    now     = int(time.time())
    payload = {"iat": now - 60, "exp": now + 600, "iss": app_id}
    private_key = Path(private_key_path).read_text()
    jwt_token   = pyjwt.encode(payload, private_key, algorithm="RS256")

    result = _github_api(
        "POST",
        f"/app/installations/{installation_id}/access_tokens",
        token=jwt_token,
    )
    if not result:
        raise RuntimeError("Failed to get installation token")
    return result["token"]  # type: ignore[index]


def _clone_pr_files(repo_full_name: str, base_sha: str, head_sha: str,
                    token: str) -> tuple[Path, list[str]]:
    """Shallow clone changed files from the PR into a temp directory."""
    tmp = tempfile.mkdtemp(prefix="koda_pr_")
    clone_url = f"https://x-access-token:{token}@github.com/{repo_full_name}.git"
    subprocess.run(
        ["git", "clone", "--depth=1", f"--branch={head_sha[:7]}", clone_url, tmp],
        capture_output=True, check=False
    )

    # Get changed files
    result = _github_api(
        "GET",
        f"/repos/{repo_full_name}/compare/{base_sha}...{head_sha}",
        token=token,
    )
    changed = []
    if result and "files" in result:
        changed = [f["filename"] for f in result["files"]  # type: ignore[index]
                   if f["status"] != "removed"]

    return Path(tmp), changed


def handle_pull_request(event: dict, token: str) -> None:
    """Process a pull_request webhook event."""
    action   = event.get("action", "")
    if action not in ("opened", "synchronize", "reopened"):
        return

    pr       = event["pull_request"]
    repo     = event["repository"]
    pr_num   = pr["number"]
    head_sha = pr["head"]["sha"]
    base_sha = pr["base"]["sha"]
    repo_name= repo["full_name"]

    logger.info(f"Processing PR #{pr_num} on {repo_name}")

    # Set commit status to pending
    _github_api("POST", f"/repos/{repo_name}/statuses/{head_sha}", token, {
        "state": "pending",
        "context": "koda / code-review",
        "description": "koda is reviewing your code…",
    })

    try:
        # Clone changed files
        tmp_dir, changed_files = _clone_pr_files(repo_name, base_sha, head_sha, token)

        if not changed_files:
            _github_api("POST", f"/repos/{repo_name}/statuses/{head_sha}", token, {
                "state": "success",
                "context": "koda / code-review",
                "description": "No files to review.",
            })
            return

        # Run review on changed files
        from koda.reviewer.core import review
        results = review(path=tmp_dir)

        # Post line comments
        from koda.github_pr import post_pr_comments, post_pr_summary
        os.environ["GITHUB_REPOSITORY"]  = repo_name
        os.environ["GITHUB_PR_NUMBER"]   = str(pr_num)
        os.environ["GITHUB_SHA"]         = head_sha
        os.environ["GITHUB_TOKEN"]       = token

        n_comments = post_pr_comments(results, min_severity="warning")
        post_pr_summary(results)

        # Set final commit status
        all_f   = [f for fs in results.values() for f in fs]
        n_crit  = sum(1 for f in all_f if f.severity == "critical")
        state   = "failure" if n_crit > 0 else "success"
        desc    = f"{n_crit} critical issues" if n_crit > 0 else "No critical issues"

        _github_api("POST", f"/repos/{repo_name}/statuses/{head_sha}", token, {
            "state":       state,
            "context":     "koda / code-review",
            "description": desc,
        })

        logger.info(f"PR #{pr_num}: posted {n_comments} comments, {n_crit} criticals, status={state}")

    except Exception as exc:
        logger.error(f"Error processing PR #{pr_num}: {exc}")
        _github_api("POST", f"/repos/{repo_name}/statuses/{head_sha}", token, {
            "state": "error",
            "context": "koda / code-review",
            "description": f"koda error: {str(exc)[:100]}",
        })


def create_app() -> object:
    """Create Flask webhook server for GitHub App."""
    try:
        from flask import Flask, request, abort, Response  # noqa: PLC0415
    except ImportError:
        raise RuntimeError("GitHub App requires: pip install flask")

    app        = Flask(__name__)
    app_id     = os.environ.get("GITHUB_APP_ID", "")
    pkey_path  = os.environ.get("GITHUB_APP_PRIVATE_KEY", "")
    wh_secret  = os.environ.get("GITHUB_WEBHOOK_SECRET", "")

    @app.route("/webhook", methods=["POST"])
    def webhook():
        payload   = request.get_data()
        signature = request.headers.get("X-Hub-Signature-256", "")

        if wh_secret and not _verify_signature(payload, signature, wh_secret):
            abort(401, "Invalid signature")

        event_type     = request.headers.get("X-GitHub-Event", "")
        installation_id = request.json.get("installation", {}).get("id") if request.json else None

        if event_type == "pull_request" and installation_id and app_id and pkey_path:
            try:
                token = _get_installation_token(app_id, pkey_path, installation_id)
                import threading
                t = threading.Thread(
                    target=handle_pull_request,
                    args=(request.json, token),
                    daemon=True,
                )
                t.start()
            except Exception as exc:
                logger.error(f"Webhook error: {exc}")

        return Response("OK", status=200)

    @app.route("/health")
    def health():
        return {"status": "ok", "app_id": app_id or "not configured"}

    return app


def serve(port: int = 3000) -> None:
    """Start the GitHub App webhook server."""
    app = create_app()
    logger.info(f"koda GitHub App listening on :{port}/webhook")
    app.run(host="0.0.0.0", port=port, debug=False)  # type: ignore[union-attr]
