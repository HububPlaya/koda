"""GitLab Generic Packages rule registry (supports self-hosted)."""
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



class GitLabBackend(RuleRegistryBackend):
    """
    GitLab-backed registry using Generic Packages API.

    Source format: ``gitlab:owner/repo`` or ``gitlab:owner/repo@v1.0``

    Config:
      - ``KODA_GITLAB_URL``   — base URL (default: https://gitlab.com)
      - ``KODA_GITLAB_TOKEN`` — personal access token
    """

    def __init__(self, base_url: str | None = None) -> None:
        self.base = (
            base_url or os.environ.get("KODA_GITLAB_URL") or os.environ.get("DEVAI_GITLAB_URL", "https://gitlab.com")
        ).rstrip("/")

    def _h(self, token: str | None) -> dict:
        h: dict = {"Content-Type": "application/json"}
        tok = token or os.environ.get("KODA_GITLAB_TOKEN") or os.environ.get("DEVAI_GITLAB_TOKEN", "")
        if tok:
            h["PRIVATE-TOKEN"] = tok
        return h

    def _get(self, path: str, token: str | None = None) -> Any:
        req = urllib.request.Request(f"{self.base}/api/v4{path}", headers=self._h(token))
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())

    def _pid(self, repo: str) -> str:
        return urllib.parse.quote(repo, safe="")

    def push(self, package: RulePackage, version: str, token: str | None = None) -> str:
        repo = package.source.removeprefix("gitlab:").removeprefix("//")
        tag  = version if version.startswith("v") else f"v{version}"
        url  = (
            f"{self.base}/api/v4/projects/{self._pid(repo)}"
            f"/packages/generic/koda-rules/{tag}/koda-rules.json"
        )
        req = urllib.request.Request(
            url, data=json.dumps(package.to_dict(), indent=2).encode(),
            headers=self._h(token), method="PUT",
        )
        urllib.request.urlopen(req, timeout=30)
        return f"gitlab:{repo}@{tag}"

    def pull(self, source: str, version: str | None = None, token: str | None = None) -> RulePackage:
        repo = source.removeprefix("gitlab:").removeprefix("//")
        if "@" in repo:
            repo, version = repo.rsplit("@", 1)
        tag = version or "latest"
        url = (
            f"{self.base}/api/v4/projects/{self._pid(repo)}"
            f"/packages/generic/koda-rules/{tag}/koda-rules.json"
        )
        req = urllib.request.Request(url, headers=self._h(token))
        with urllib.request.urlopen(req, timeout=15) as r:
            pkg = RulePackage.from_dict(json.loads(r.read()))
        pkg.source = f"gitlab:{repo}"
        return pkg

    def search(self, query: str, token: str | None = None) -> list[SearchResult]:
        try:
            data = self._get(
                f"/projects?search={urllib.parse.quote(query)}&topic=koda-rules&per_page=20",
                token,
            )
            return [SearchResult(
                name=i["path_with_namespace"],
                source=f"gitlab:{i['path_with_namespace']}",
                description=i.get("description") or "",
                stars=i.get("star_count", 0),
            ) for i in data]
        except Exception as exc:
            log.debug("GitLab search: %s", exc)
            return []

    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        repo = source.removeprefix("gitlab:").removeprefix("//").split("@")[0]
        try:
            pkgs = self._get(
                f"/projects/{self._pid(repo)}/packages?package_name=koda-rules&per_page=30",
                token,
            )
            return [p["version"] for p in pkgs]
        except Exception:
            return []