"""GitHub-backed rule registry: repos, releases, and GitHub search."""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from koda.rule_registry.base import RuleRegistryBackend, RulePackage, SearchResult

log = logging.getLogger(__name__)



class GitHubBackend(RuleRegistryBackend):
    """
    GitHub-backed registry. Rules stored in GitHub repos as release assets.

    Source format: ``github:owner/repo`` or ``github:owner/repo@v1.2.3``

    - Publishing: creates a GitHub release with ``koda-rules.json`` asset.
    - Discovery:  searches repos with the ``koda-rules`` topic.
    - Versioning: uses git tags (e.g. ``v1.2.3``).
    - Auth:       ``GITHUB_TOKEN`` environment variable.
    """
    BASE = "https://api.github.com"

    def _h(self, token: str | None) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tok = token or os.environ.get("GITHUB_TOKEN", "")
        if tok:
            h["Authorization"] = f"token {tok}"
        return h

    def _get(self, path: str, token: str | None = None) -> Any:
        req = urllib.request.Request(f"{self.BASE}{path}", headers=self._h(token))
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())

    def _post(self, path: str, body: dict, token: str | None = None) -> Any:
        req = urllib.request.Request(
            f"{self.BASE}{path}", data=json.dumps(body).encode(),
            headers={**self._h(token), "Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())

    def push(self, package: RulePackage, version: str, token: str | None = None) -> str:
        tok  = token or os.environ.get("GITHUB_TOKEN", "")
        repo = package.source.removeprefix("github:").removeprefix("//")
        tag  = version if version.startswith("v") else f"v{version}"
        try:
            release = self._post(f"/repos/{repo}/releases", {
                "tag_name": tag, "name": f"{package.name} {tag}",
                "body": package.description or f"koda rules {tag}", "draft": False,
            }, token=tok)
        except urllib.error.HTTPError as exc:
            if exc.code == 422:
                release = self._get(f"/repos/{repo}/releases/tags/{tag}", token=tok)
            else:
                raise
        upload_url = release["upload_url"].split("{")[0]
        bundle = json.dumps(package.to_dict(), indent=2).encode()
        req = urllib.request.Request(
            f"{upload_url}?name=koda-rules.json", data=bundle,
            headers={**self._h(tok), "Content-Type": "application/json"}, method="POST",
        )
        urllib.request.urlopen(req, timeout=30)
        return f"github:{repo}@{tag}"

    def pull(self, source: str, version: str | None = None, token: str | None = None) -> RulePackage:
        repo = source.removeprefix("github:").removeprefix("//")
        if "@" in repo:
            repo, version = repo.rsplit("@", 1)
        try:
            release = (
                self._get(f"/repos/{repo}/releases/tags/{version}", token)
                if (version and version != "latest")
                else self._get(f"/repos/{repo}/releases/latest", token)
            )
        except urllib.error.HTTPError:
            release = {"assets": [], "tag_name": version or "HEAD"}

        for asset in release.get("assets", []):
            if asset["name"] == "koda-rules.json":
                req = urllib.request.Request(asset["browser_download_url"], headers=self._h(token))
                with urllib.request.urlopen(req, timeout=15) as r:
                    pkg = RulePackage.from_dict(json.loads(r.read()))
                pkg.source = f"github:{repo}"
                pkg.version = release["tag_name"]
                return pkg

        # Fallback: load TOML files directly from repo tree
        ref = release.get("tag_name", "HEAD")
        try:
            tree     = self._get(f"/repos/{repo}/git/trees/{ref}?recursive=1", token)
            toml_files = [f for f in tree.get("tree", []) if f["path"].endswith(".toml")]
        except Exception:
            toml_files = []
        rules = []
        for f in toml_files[:50]:
            url = f"https://raw.githubusercontent.com/{repo}/{ref}/{f['path']}"
            try:
                with urllib.request.urlopen(url, timeout=10) as r:
                    rules.append({"path": f["path"], "content": r.read().decode()})
            except Exception as exc:
                log.debug("Could not fetch rule file %s from %s: %s", f["path"], repo, exc)
        try:
            info = self._get(f"/repos/{repo}", token)
        except Exception:
            info = {}
        return RulePackage(
            name=repo.split("/")[-1], version=ref,
            description=info.get("description", ""), author=repo.split("/")[0],
            homepage=info.get("html_url", ""), source=f"github:{repo}", rules=rules,
        )

    def search(self, query: str, token: str | None = None) -> list[SearchResult]:
        q = f"{query} topic:koda-rules" if query else "topic:koda-rules"
        try:
            data = self._get(
                f"/search/repositories?q={urllib.parse.quote(q)}&sort=stars&per_page=20", token
            )
            return [SearchResult(
                name=i["full_name"], source=f"github:{i['full_name']}",
                description=i.get("description") or "", stars=i.get("stargazers_count", 0),
                tags=i.get("topics", []),
            ) for i in data.get("items", [])]
        except Exception as exc:
            log.debug("GitHub search: %s", exc)
            return []

    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        repo = source.removeprefix("github:").removeprefix("//").split("@")[0]
        try:
            return [r["tag_name"] for r in self._get(f"/repos/{repo}/releases?per_page=30", token)]
        except Exception:
            return []

    def validate_connection(self, token: str | None = None) -> bool:
        try:
            self._get("/rate_limit", token)
            return True
        except Exception:
            return False