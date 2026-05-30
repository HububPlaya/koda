"""
conftest.py — shared pytest configuration for koda test suite.
"""
from __future__ import annotations
import pytest


def _reset_koda_singletons() -> None:
    """Reset module-level singletons. Safe to call multiple times."""
    import importlib

    reset_targets = [
        ("koda.ai",       None,     "_backend"),
        ("koda.config",   "reset",  None),
        ("koda.cache",    "reset",  None),
        ("koda.ignore",   "reset",  None),
        ("koda.budget",   "reset",  None),
        ("koda.sla",      "reset",  None),
        ("koda.appeals",  "reset",  None),
        ("koda.secrets",  "reset",  None),
    ]
    for modname, fn_name, attr_name in reset_targets:
        try:
            mod = importlib.import_module(modname)
            if fn_name:
                getattr(mod, fn_name)()
            elif attr_name:
                setattr(mod, attr_name, None)
        except Exception:
            pass  # Module not loaded or no reset — skip silently


@pytest.fixture(autouse=True)
def _reset_before_each_test():
    """
    Reset koda singletons BEFORE each test only.
    Does NOT reset after — let teardown_method() in old tests handle that.
    This prevents cross-test contamination without conflicting with class teardown.
    """
    _reset_koda_singletons()
    yield
    # No teardown here — old tests have teardown_method, new tests are stateless


@pytest.fixture
def harness_backend():
    """Factory for test AI backends."""
    def _make(response: str = "[]", responses: list | None = None):
        from koda.backends.harness import HarnessBackend
        import koda.ai as ai
        backend = HarnessBackend(response=response, responses=responses or [])
        ai.set_backend(backend)
        return backend
    return _make


@pytest.fixture
def source_file(tmp_path):
    """Factory for temporary source files."""
    def _make(name: str, content: str):
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
        return f
    return _make
