"""S3-compatible rule registry (AWS S3, GCS, Cloudflare R2, MinIO)."""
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



class S3Backend(RuleRegistryBackend):
    """
    S3-compatible rule registry.

    Works with: AWS S3, Google Cloud Storage, Cloudflare R2, MinIO.

    Source format: ``s3://bucket/prefix`` or ``s3://bucket/prefix@v1.0``

    Config:
      - Standard AWS credentials (``AWS_ACCESS_KEY_ID``, etc.)
      - ``KODA_S3_ENDPOINT`` for non-AWS endpoints (MinIO, R2)

    Requires: ``pip install boto3``
    """

    def __init__(self, endpoint: str | None = None) -> None:
        self.endpoint = endpoint or os.environ.get("KODA_S3_ENDPOINT") or os.environ.get("DEVAI_S3_ENDPOINT")

    def _client(self):
        try:
            import boto3  # noqa: PLC0415
            kwargs: dict = {}
            if self.endpoint:
                kwargs["endpoint_url"] = self.endpoint
            return boto3.client("s3", **kwargs)
        except ImportError:
            raise RuntimeError("boto3 required for S3 backend: pip install boto3")

    def push(self, package: RulePackage, version: str, token: str | None = None) -> str:
        src    = package.source.removeprefix("s3://")
        bucket, _, prefix = src.partition("/")
        key    = f"{prefix}/{version}/koda-rules.json".lstrip("/")
        self._client().put_object(
            Bucket=bucket, Key=key,
            Body=json.dumps(package.to_dict(), indent=2).encode(),
            ContentType="application/json",
        )
        # Update versions manifest
        mkey = f"{prefix}/versions.json".lstrip("/")
        try:
            versions = json.loads(
                self._client().get_object(Bucket=bucket, Key=mkey)["Body"].read()
            )
        except Exception:
            versions = []
        if version not in versions:
            versions.insert(0, version)
        self._client().put_object(
            Bucket=bucket, Key=mkey,
            Body=json.dumps(versions).encode(), ContentType="application/json",
        )
        return f"s3://{src}@{version}"

    def pull(self, source: str, version: str | None = None, token: str | None = None) -> RulePackage:
        src = source.removeprefix("s3://")
        if "@" in src:
            src, version = src.rsplit("@", 1)
        bucket, _, prefix = src.partition("/")
        if not version or version == "latest":
            try:
                versions = json.loads(
                    self._client().get_object(
                        Bucket=bucket, Key=f"{prefix}/versions.json".lstrip("/")
                    )["Body"].read()
                )
                version = versions[0] if versions else "latest"
            except Exception:
                version = "latest"
        key = f"{prefix}/{version}/koda-rules.json".lstrip("/")
        pkg = RulePackage.from_dict(
            json.loads(self._client().get_object(Bucket=bucket, Key=key)["Body"].read())
        )
        pkg.source = f"s3://{src}"
        return pkg

    def search(self, query: str, token: str | None = None) -> list[SearchResult]:
        log.warning("S3 backend does not support full-text search")
        return []

    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        src    = source.removeprefix("s3://").split("@")[0]
        bucket, _, prefix = src.partition("/")
        try:
            return json.loads(
                self._client().get_object(
                    Bucket=bucket, Key=f"{prefix}/versions.json".lstrip("/")
                )["Body"].read()
            )
        except Exception:
            return []