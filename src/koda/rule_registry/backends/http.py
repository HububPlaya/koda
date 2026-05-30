"""Generic HTTP rule registry for self-hosted rule endpoints."""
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



class HTTPBackend(RuleRegistryBackend):
    """
    Generic HTTP rule registry.

    Expects a REST API with these conventions::

        GET  /rules/{name}/{version}/koda-rules.json  → bundle JSON
        GET  /rules/{name}/versions                    → ["v1.0", "v1.1"]
        GET  /rules/search?q=query                     → [{name, source, ...}]
        POST /rules/{name}/{version}                   → upload (with auth)

    A static file server only needs to support GET.

    Config:
      - ``KODA_HTTP_TOKEN`` — Bearer token for authenticated requests
    """

    def __init__(self, base_url: str = "") -> None:
        self.base = base_url.rstrip("/")

    def _h(self, token: str | None) -> dict:
        h: dict = {"Content-Type": "application/json"}
        tok = token or os.environ.get("KODA_HTTP_TOKEN") or os.environ.get("DEVAI_HTTP_TOKEN", "")
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        return h

    def push(self, package: RulePackage, version: str, token: str | None = None) -> str:
        url = f"{self.base}/rules/{package.name}/{version}"
        req = urllib.request.Request(
            url, data=json.dumps(package.to_dict(), indent=2).encode(),
            headers=self._h(token), method="POST",
        )
        urllib.request.urlopen(req, timeout=30)
        return f"{url}/koda-rules.json"

    def pull(self, source: str, version: str | None = None, token: str | None = None) -> RulePackage:
        url = (
            source if source.startswith("http")
            else f"{self.base}/rules/{source}/{version or 'latest'}/koda-rules.json"
        )
        req = urllib.request.Request(url, headers=self._h(token))
        with urllib.request.urlopen(req, timeout=15) as r:
            return RulePackage.from_dict(json.loads(r.read()))

    def search(self, query: str, token: str | None = None) -> list[SearchResult]:
        try:
            req = urllib.request.Request(
                f"{self.base}/rules/search?q={urllib.parse.quote(query)}",
                headers=self._h(token),
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return [SearchResult(**i) for i in json.loads(r.read())]
        except Exception as exc:
            log.debug("HTTP search: %s", exc)
            return []

    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        name = source.split("@")[0]
        try:
            req = urllib.request.Request(
                f"{self.base}/rules/{name}/versions", headers=self._h(token)
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read())
        except Exception:
            return []