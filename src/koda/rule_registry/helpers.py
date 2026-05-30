"""
koda.rule_registry.helpers
────────────────────────────
Convenience functions: init_package() and get_manager() singleton.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from koda.rule_registry.base import RulePackage

log = logging.getLogger(__name__)

_RULES_DIR = Path(os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser()


def init_package(name: str, output_dir: Path | None = None) -> Path:
    """
    Initialize a new rule package directory with example structure.

    Creates:
      {name}/koda-rules.json   — package manifest
      {name}/rules/example.toml — example rule
      {name}/tests/example.py   — example test code
      {name}/README.md           — documentation
    """
    pkg_dir = (output_dir or Path(".")) / name
    pkg_dir.mkdir(exist_ok=True)
    (pkg_dir / "rules").mkdir(exist_ok=True)
    (pkg_dir / "tests").mkdir(exist_ok=True)
    manifest = RulePackage(
        name=name, version="v0.1.0",
        description=f"{name} koda rule package",
        author=os.environ.get("USER", ""),
        languages=["python"], tags=["koda-rules"],
    )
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


_manager = None

def get_manager():
    """Return the global RulePackageManager singleton."""
    global _manager
    if _manager is None:
        from koda.rule_registry.manager import RulePackageManager  # noqa: PLC0415
        _RULES_DIR_LOC = Path(os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser()
        _manager = RulePackageManager(
            install_dir=_RULES_DIR_LOC / "installed",
            lock_file=Path("koda.rules.lock"),
        )
    return _manager