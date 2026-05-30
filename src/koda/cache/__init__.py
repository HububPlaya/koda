"""
koda.cache
──────────────
Smart, git-aware, multi-backend cache.

Backends
--------
local   — JSON files in .koda_cache/ (default, works everywhere)
redis   — shared team cache via Redis (KODA_CACHE_REDIS_URL)
s3      — shared team cache via AWS S3 (KODA_CACHE_S3_BUCKET)

Invalidation strategy
---------------------
A cache entry is valid when ALL of the following are true:
  1. File content hash matches (detects edits)
  2. Model name matches (model upgrade = re-review)
  3. Prompt version matches (prompt change = re-review)
  4. Entry is within TTL

Git-awareness
-------------
find_changed_since_ref() uses `git diff --name-only <ref>` to return only
files that changed since a given git ref (branch, commit, tag).
review() in the reviewer uses this to skip unchanged files entirely —
no hash lookup, no API call, instant result reuse.
"""

from __future__ import annotations
import os

import hashlib
import json
import os
import subprocess
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

# Bump this when the review/profile prompts change substantially.
# All cache entries with an older version are automatically invalid.
PROMPT_VERSION = "v2"


# ── Cache backends ────────────────────────────────────────────────────────────

class CacheBackend(ABC):
    @abstractmethod
    def get(self, key: str) -> Any | None: ...
    @abstractmethod
    def set(self, key: str, value: Any, ttl_seconds: int) -> None: ...
    @abstractmethod
    def delete(self, key: str) -> None: ...
    @abstractmethod
    def clear_all(self) -> int: ...
    @abstractmethod
    def stats(self) -> dict[str, Any]: ...


class LocalBackend(CacheBackend):
    """Filesystem JSON cache — zero dependencies, works offline."""

    def __init__(self, cache_dir: Path) -> None:
        self._dir = cache_dir

    def _path(self, key: str) -> Path:
        return self._dir / key[:2] / f"{key}.json"

    def get(self, key: str) -> Any | None:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            entry = json.loads(p.read_text())
            if time.time() > entry["expires"]:
                p.unlink(missing_ok=True)
                return None
            return entry["value"]
        except (json.JSONDecodeError, KeyError):
            return None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: write to temp file then rename to avoid concurrent-write corruption.
        # os.replace() is atomic on POSIX (rename syscall). On Windows it's best-effort.
        import tempfile as _tf  # noqa: PLC0415
        data = json.dumps({"expires": time.time() + ttl_seconds, "value": value})
        try:
            fd, tmp = _tf.mkstemp(dir=p.parent, prefix=".cache-", suffix=".tmp")
            try:
                os.write(fd, data.encode())
            finally:
                os.close(fd)
            os.replace(tmp, p)  # atomic on POSIX
        except Exception:
            # Fallback to direct write if tempfile fails (e.g. permission error)
            p.write_text(data)

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def clear_all(self) -> int:
        if not self._dir.exists():
            return 0
        count = 0
        for f in self._dir.rglob("*.json"):
            f.unlink()
            count += 1
        return count

    def stats(self) -> dict[str, Any]:
        if not self._dir.exists():
            return {"backend": "local", "entries": 0, "size_kb": 0, "dir": str(self._dir)}
        files = list(self._dir.rglob("*.json"))
        return {
            "backend": "local",
            "entries": len(files),
            "size_kb": round(sum(f.stat().st_size for f in files) / 1024, 1),
            "dir": str(self._dir),
        }


class RedisBackend(CacheBackend):
    """Shared team cache via Redis. Install: pip install redis"""

    def __init__(self, url: str) -> None:
        try:
            import redis  # noqa: PLC0415
            self._r = redis.from_url(url, decode_responses=True)
            self._r.ping()
        except ImportError as exc:
            raise RuntimeError("Redis cache requires: pip install redis") from exc
        except Exception as exc:
            raise RuntimeError(f"Cannot connect to Redis at {url}: {exc}") from exc

    def get(self, key: str) -> Any | None:
        raw = self._r.get(f"koda:{key}")
        return json.loads(raw) if raw else None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        self._r.setex(f"koda:{key}", ttl_seconds, json.dumps(value))

    def delete(self, key: str) -> None:
        self._r.delete(f"koda:{key}")

    def clear_all(self) -> int:
        keys = self._r.keys("koda:*")
        if keys:
            return self._r.delete(*keys)
        return 0

    def stats(self) -> dict[str, Any]:
        keys = self._r.keys("koda:*")
        info = self._r.info("memory")
        return {
            "backend": "redis",
            "entries": len(keys),
            "used_memory_mb": round(info.get("used_memory", 0) / 1024 / 1024, 2),
        }


class S3Backend(CacheBackend):
    """Shared team cache via AWS S3. Install: pip install boto3"""

    def __init__(self, bucket: str, prefix: str = "koda-cache/") -> None:
        try:
            import boto3  # noqa: PLC0415
            self._s3 = boto3.client("s3")
            self._bucket = bucket
            self._prefix = prefix
        except ImportError as exc:
            raise RuntimeError("S3 cache requires: pip install boto3") from exc

    def _key(self, key: str) -> str:
        return f"{self._prefix}{key[:2]}/{key}"

    def get(self, key: str) -> Any | None:
        import botocore.exceptions  # noqa: PLC0415
        try:
            obj = self._s3.get_object(Bucket=self._bucket, Key=self._key(key))
            entry = json.loads(obj["Body"].read())
            if time.time() > entry["expires"]:
                self.delete(key)
                return None
            return entry["value"]
        except botocore.exceptions.ClientError:
            return None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        body = json.dumps({"expires": time.time() + ttl_seconds, "value": value})
        self._s3.put_object(Bucket=self._bucket, Key=self._key(key), Body=body)

    def delete(self, key: str) -> None:
        self._s3.delete_object(Bucket=self._bucket, Key=self._key(key))

    def clear_all(self) -> int:
        paginator = self._s3.get_paginator("list_objects_v2")
        count = 0
        for page in paginator.paginate(Bucket=self._bucket, Prefix=self._prefix):
            objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objects:
                self._s3.delete_objects(Bucket=self._bucket, Delete={"Objects": objects})
                count += len(objects)
        return count

    def stats(self) -> dict[str, Any]:
        paginator = self._s3.get_paginator("list_objects_v2")
        count, size = 0, 0
        for page in paginator.paginate(Bucket=self._bucket, Prefix=self._prefix):
            for obj in page.get("Contents", []):
                count += 1
                size += obj["Size"]
        return {"backend": "s3", "bucket": self._bucket, "entries": count,
                "size_kb": round(size / 1024, 1)}


# ── Smart Cache ───────────────────────────────────────────────────────────────

class SmartCache:
    """
    Multi-backend cache with git-awareness and compound key invalidation.

    Key = SHA256(content + namespace + model + prompt_version)
    This means any change to content, model, or prompts auto-invalidates.
    """

    def __init__(self, backend: CacheBackend, ttl_hours: int = 24) -> None:
        self._backend = backend
        self._ttl = ttl_hours * 3600

    def _make_key(self, content: str, namespace: str, model: str) -> str:
        raw = f"{PROMPT_VERSION}:{namespace}:{model}:{content}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def get(self, content: str, namespace: str, model: str = "") -> Any | None:
        data = self._backend.get(self._make_key(content, namespace, model))
        if data is None:
            return None
        # Validate cached findings before trusting (cache poisoning prevention)
        if isinstance(data, list):
            try:
                from koda.security import validate_cached_findings  # noqa: PLC0415
                if not validate_cached_findings(data):
                    self._backend.delete(self._make_key(content, namespace, model))
                    return None
            except ImportError:
                pass
        return data

    def set(self, content: str, namespace: str, value: Any, model: str = "") -> None:
        self._backend.set(self._make_key(content, namespace, model), value, self._ttl)

    def invalidate(self, content: str, namespace: str, model: str = "") -> None:
        self._backend.delete(self._make_key(content, namespace, model))

    def clear(self) -> int:
        return self._backend.clear_all()

    def stats(self) -> dict[str, Any]:
        return self._backend.stats()


# ── Git helpers ───────────────────────────────────────────────────────────────

def find_git_root(start: Path | None = None) -> Path | None:
    """Walk up from start looking for a .git directory."""
    current = (start or Path.cwd()).resolve()
    for parent in [current, *current.parents]:
        if (parent / ".git").exists():
            return parent
    return None


def changed_files_since(ref: str = "HEAD~1", root: Path | None = None) -> set[Path]:
    """
    Return the set of files changed since *ref* using git diff.
    Falls back to empty set if not in a git repo or git unavailable.
    """
    cwd = root or find_git_root() or Path.cwd()
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", ref],
            capture_output=True, text=True, cwd=cwd,
        )
        if result.returncode != 0:
            return set()
        return {cwd / p.strip() for p in result.stdout.splitlines() if p.strip()}
    except FileNotFoundError:
        return set()


def staged_files(root: Path | None = None) -> set[Path]:
    """Return files staged for the current commit."""
    cwd = root or find_git_root() or Path.cwd()
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only"],
            capture_output=True, text=True, cwd=cwd,
        )
        return {cwd / p.strip() for p in result.stdout.splitlines() if p.strip()}
    except FileNotFoundError:
        return set()


def repo_files(root: Path, extensions: set[str], ignore_paths: list[str]) -> list[Path]:
    """
    Return all tracked files in the repo matching extensions,
    excluding ignored paths. Uses git ls-files for accuracy.
    """
    try:
        result = subprocess.run(
            ["git", "ls-files"],
            capture_output=True, text=True, cwd=root,
        )
        if result.returncode == 0:
            all_files = [root / p.strip() for p in result.stdout.splitlines() if p.strip()]
            return sorted(
                f for f in all_files
                if f.suffix in extensions
                and f.exists()
                and not any(ig in str(f) for ig in ignore_paths)
            )
    except FileNotFoundError:
        pass

    # Fallback: filesystem walk
    files = []
    for ext in extensions:
        files.extend(root.rglob(f"*{ext}"))
    return sorted(
        f for f in files
        if not any(ig in str(f) for ig in ignore_paths)
    )


# ── Factory ───────────────────────────────────────────────────────────────────

_cache: SmartCache | None = None


def get_cache() -> SmartCache:
    global _cache
    if _cache is not None:
        return _cache

    from koda import config as cfg  # noqa: PLC0415
    conf = cfg.get()

    redis_url = (os.environ.get("KODA_CACHE_REDIS_URL") or os.environ.get("DEVAI_CACHE_REDIS_URL"))
    s3_bucket  = os.environ.get("KODA_CACHE_S3_BUCKET") or os.environ.get("DEVAI_CACHE_S3_BUCKET")

    if redis_url:
        backend: CacheBackend = RedisBackend(redis_url)
    elif s3_bucket:
        backend = S3Backend(s3_bucket, prefix=os.environ.get("KODA_CACHE_S3_PREFIX") or os.environ.get("DEVAI_CACHE_S3_PREFIX", "koda-cache/"))
    else:
        backend = LocalBackend(Path(conf.cache_dir))

    _cache = SmartCache(backend, ttl_hours=conf.cache_ttl_hours)
    return _cache


def reset() -> None:
    global _cache
    _cache = None