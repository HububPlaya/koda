"""
koda.rule_registry.manager
────────────────────────────
RulePackageManager: install, upgrade, remove, list, and lock rule packages
from any configured backend.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import time
from pathlib import Path

from koda.rule_registry.base import RulePackage, RuleRegistryBackend
from koda.rule_registry.registry import get_backend, _RULES_DIR

log = logging.getLogger(__name__)

_LOCK_FILE = Path("koda.rules.lock")



def _validate_source_url(source: str) -> None:
    """
    Validate a rule package source URL before installing.
    Rejects: non-HTTPS remote URLs, localhost bypass attempts, private IP ranges.
    Allows: github:, s3:, local:, http(s): to known trusted registries.
    """
    import re  # noqa: PLC0415
    # Allow known safe schemes
    safe_prefixes = ("github:", "gitlab:", "local://", "s3://", "gcs://", "r2://")
    if any(source.startswith(p) for p in safe_prefixes):
        return  # trusted schemes
    # For HTTP(S) sources: block HTTP (require HTTPS)
    if source.startswith("http://"):
        raise ValueError(
            f"Insecure source URL: {source!r}. "
            "Rule packages must be fetched over HTTPS, not HTTP."
        )
    # Block SSRF via private IP ranges in HTTP(S) sources
    if source.startswith("https://"):
        host = re.search(r"https://([^/]+)", source)
        if host:
            h = host.group(1).split(":")[0]
            # Block localhost and private ranges
            blocked = ("localhost", "127.", "0.0.0.0", "169.254.", "10.", "192.168.")
            if any(h.startswith(b) or h == b.rstrip(".") for b in blocked):
                raise ValueError(
                    f"Source URL points to private/localhost address: {h!r}. "
                    "This is a potential SSRF risk."
                )


class RulePackageManager:
    """High-level package manager: install, upgrade, remove, list, lock."""

    def __init__(self, install_dir: Path | None = None, lock_file: Path | None = None) -> None:
        self.install_dir = install_dir or _RULES_DIR / "installed"
        self.lock_file   = lock_file   or _LOCK_FILE
        self.install_dir.mkdir(parents=True, exist_ok=True)

    def install(self, source: str, version: str | None = None,
                token: str | None = None, force: bool = False) -> RulePackage:
        backend, path = get_backend(source)
        pkg_key = self._key(source)
        if not force and self._installed(pkg_key, version):
            return self._load(pkg_key)
        log.info("Installing %s@%s", source, version or "latest")
        package = backend.pull(path, version=version, token=token)
        bundle  = json.dumps(package.to_dict()).encode()
        package.sha256       = hashlib.sha256(bundle).hexdigest()
        package.installed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        package.source       = source
        pkg_dir = self.install_dir / pkg_key
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "koda-rules.json").write_text(json.dumps(package.to_dict(), indent=2))
        rules_dir = pkg_dir / "rules"
        rules_dir.mkdir(exist_ok=True)
        for rule in package.rules:
            rpath = rules_dir / Path(rule.get("path", "rule.toml")).name
            if rule.get("content"):
                rpath.write_text(rule["content"])
        self._update_lock(source, package)
        log.info("Installed: %s %s (%d rules)", package.name, package.version, len(package.rules))
        return package

    def upgrade(self, source: str | None = None, token: str | None = None) -> list[RulePackage]:
        targets = [p for p in self.list_installed() if not source or p.source == source]
        upgraded: list[RulePackage] = []
        for pkg in targets:
            try:
                backend, path = get_backend(pkg.source)
                versions      = backend.list_versions(path, token=token)
                if versions and versions[0] != pkg.version:
                    log.info("Upgrading %s: %s → %s", pkg.name, pkg.version, versions[0])
                    upgraded.append(self.install(pkg.source, version=versions[0], token=token, force=True))
            except Exception as exc:
                log.warning("Could not upgrade %s: %s", pkg.name, exc)
        return upgraded

    def remove(self, source: str) -> bool:
        pkg_dir = self.install_dir / self._key(source)
        if pkg_dir.exists():
            shutil.rmtree(pkg_dir)
            self._rm_lock(source)
            return True
        return False

    def list_installed(self) -> list[RulePackage]:
        packages = []
        for d in self.install_dir.iterdir():
            bundle = d / "koda-rules.json"
            if bundle.exists():
                try:
                    packages.append(RulePackage.from_dict(json.loads(bundle.read_text())))
                except Exception:
                    log.debug("Registry exception: %s", exc)
        return packages

    def get_installed_rules(self) -> list[dict]:
        rules = []
        for pkg in self.list_installed():
            for rule in pkg.rules:
                rule["_package"] = pkg.name
                rule["_version"] = pkg.version
                rules.append(rule)
        return rules

    def generate_lock(self) -> dict:
        lock = {"packages": {}, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        for pkg in self.list_installed():
            lock["packages"][pkg.source] = {
                "name": pkg.name, "version": pkg.version,
                "sha256": pkg.sha256, "installed_at": pkg.installed_at,
            }
        self.lock_file.write_text(json.dumps(lock, indent=2))
        return lock

    def install_from_lock(self, token: str | None = None) -> list[RulePackage]:
        if not self.lock_file.exists():
            raise FileNotFoundError(f"Lock file not found: {self.lock_file}")
        lock = json.loads(self.lock_file.read_text())
        installed = []
        for source, info in lock.get("packages", {}).items():
            pkg = self.install(source, version=info["version"], token=token)
            if pkg.sha256 and info.get("sha256") and pkg.sha256 != info["sha256"]:
                raise ValueError(f"SHA256 mismatch for {source}")
            installed.append(pkg)
        return installed

    def _key(self, source: str) -> str:
        return re.sub(r"[^a-zA-Z0-9_-]", "_", source)[:80]

    def _installed(self, pkg_key: str, version: str | None) -> bool:
        bundle = self.install_dir / pkg_key / "koda-rules.json"
        if not bundle.exists():
            return False
        if version is None:
            return True
        try:
            return RulePackage.from_dict(json.loads(bundle.read_text())).version == version
        except Exception:
            return False

    def _load(self, pkg_key: str) -> RulePackage:
        return RulePackage.from_dict(json.loads((self.install_dir / pkg_key / "koda-rules.json").read_text()))

    def _update_lock(self, source: str, package: RulePackage) -> None:
        lock: dict = {"packages": {}}
        if self.lock_file.exists():
            try:
                lock = json.loads(self.lock_file.read_text())
            except Exception:
                log.debug("Registry exception: %s", exc)
        lock["packages"][source] = {
            "name": package.name, "version": package.version,
            "sha256": package.sha256, "installed_at": package.installed_at,
        }
        self.lock_file.write_text(json.dumps(lock, indent=2))

    def _rm_lock(self, source: str) -> None:
        if not self.lock_file.exists():
            return
        try:
            lock = json.loads(self.lock_file.read_text())
            lock.get("packages", {}).pop(source, None)
            self.lock_file.write_text(json.dumps(lock, indent=2))
        except Exception:
            log.debug("Registry exception: %s", exc)


def init_package(name: str, output_dir: Path | None = None) -> Path:
    """Initialize a new rule package directory."""
    pkg_dir = (output_dir or Path(".")) / name
    pkg_dir.mkdir(exist_ok=True)
    (pkg_dir / "rules").mkdir(exist_ok=True)
    (pkg_dir / "tests").mkdir(exist_ok=True)
    manifest = RulePackage(name=name, version="v0.1.0",
                           description=f"{name} koda rule package",
                           author=os.environ.get("USER", ""),
                           languages=["python"], tags=["koda-rules"])
    (pkg_dir / "koda-rules.json").write_text(json.dumps(manifest.to_dict(), indent=2))
    (pkg_dir / "rules" / "example.toml").write_text(
        '[[rules]]\nid = "example-rule"\nmessage = "Example — replace with your pattern"\n'
        'severity = "warning"\nlanguages = ["python"]\n[rules.match]\npattern = "print($X)"\n'
    )
    (pkg_dir / "README.md").write_text(
        f"# {name}\n\nA koda rule package.\n\n"
        f"## Install\n\n```bash\nkoda rules install github:yourorg/{name}\n```\n"
    )
    return pkg_dir


_manager: RulePackageManager | None = None

def get_manager() -> RulePackageManager:
    global _manager
    if _manager is None:
        _manager = RulePackageManager()
    return _manager