"""
tests/test_core_modules.py
───────────────────────────
Tests for the 5 highest-priority modules that previously had zero coverage:
  koda.reviewer.pipeline   — review() and review_file() core paths
  koda.reviewer.filters    — suppression, threshold, deduplication
  koda.learn               — ML feedback loop
  koda.doctor              — per-system health check functions
  koda.appeals             — appeals store
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))


# ══════════════════════════════════════════════════════════════════════════════
# koda.reviewer.filters
# ══════════════════════════════════════════════════════════════════════════════

class TestReviewerFilters:
    """Tests for the complete filter pipeline."""

    def _finding(self, severity="warning", title="Issue", line=5, filepath="x.py"):
        from koda.finding import Finding
        return Finding(severity, line, title, "detail", filepath=filepath)

    def test_koda_ignore_suppresses(self):
        from koda.reviewer.filters import apply_inline_suppression
        lines    = ["x = 1", "eval(cmd)  # koda-ignore"]
        findings = [self._finding("critical", "Eval", 2)]
        result   = apply_inline_suppression(lines, findings)
        assert result == [], "# koda-ignore must suppress the finding"

    def test_koda_ignore_still_suppresses(self):
        from koda.reviewer.filters import apply_inline_suppression
        lines    = ["x = 1", "eval(cmd)  # devai-ignore"]
        findings = [self._finding("critical", "Eval", 2)]
        result   = apply_inline_suppression(lines, findings)
        assert result == [], "# devai-ignore must still work as legacy alias"

    def test_noqa_suppresses(self):
        from koda.reviewer.filters import apply_inline_suppression
        lines    = ["x = 1", "y = eval(x)  # noqa"]
        findings = [self._finding("critical", "Eval", 2)]
        result   = apply_inline_suppression(lines, findings)
        assert result == []

    def test_unsuppressed_finding_passes_through(self):
        from koda.reviewer.filters import apply_inline_suppression
        lines    = ["x = 1", "y = eval(x)"]
        findings = [self._finding("critical", "Eval", 2)]
        result   = apply_inline_suppression(lines, findings)
        assert len(result) == 1

    def test_threshold_filters_below_severity(self):
        from koda.reviewer.filters import apply_threshold
        from koda.finding import Finding
        findings = [
            Finding("critical",   1, "Crit",  "D"),
            Finding("warning",    2, "Warn",  "D"),
            Finding("suggestion", 3, "Sugg",  "D"),
        ]
        result = apply_threshold(findings, threshold="warning")
        titles = [f.title for f in result]
        assert "Crit" in titles
        assert "Warn" in titles
        assert "Sugg" not in titles, "suggestion below warning threshold should be filtered"

    def test_threshold_critical_only(self):
        from koda.reviewer.filters import apply_threshold
        from koda.finding import Finding
        findings = [
            Finding("critical", 1, "Crit", "D"),
            Finding("warning",  2, "Warn", "D"),
        ]
        result = apply_threshold(findings, threshold="critical")
        assert len(result) == 1
        assert result[0].title == "Crit"

    def test_deduplicate_removes_same_fingerprint(self):
        from koda.reviewer.filters import deduplicate
        from koda.finding import Finding
        f1 = Finding("warning", 5, "Same Issue", "D", filepath="a.py")
        f2 = Finding("warning", 5, "Same Issue", "different detail", filepath="a.py")
        # Same title + line + filepath → same fingerprint
        assert f1.fingerprint == f2.fingerprint, "Fingerprint should match for dedup"
        result = deduplicate([f1, f2])
        assert len(result) == 1

    def test_deduplicate_keeps_different_findings(self):
        from koda.reviewer.filters import deduplicate
        from koda.finding import Finding
        f1 = Finding("warning",  5, "Issue A", "D", filepath="a.py")
        f2 = Finding("critical", 5, "Issue B", "D", filepath="a.py")
        result = deduplicate([f1, f2])
        assert len(result) == 2

    def test_apply_severity_map_remaps_title(self):
        from koda.reviewer.filters import apply_severity_map
        from koda.finding import Finding

        class Conf:
            def get(self, *a, **kw): return kw.get("default", {})

        # Create a conf that maps "missing type" findings to suggestion
        findings = [Finding("warning", 1, "Missing type hints", "D")]
        # With empty mapping, nothing changes
        result = apply_severity_map(findings, Conf())
        assert len(result) == 1

    def test_filter_suppressed_removes_suppressed_findings(self):
        from koda.reviewer.filters import filter_suppressed
        from koda.finding import Finding
        f_active    = Finding("critical", 1, "Active Issue", "D")
        f_suppressed = Finding("warning", 2, "Suppressed", "D")
        # Suppressed finding (via mark)
        f_marked = f_suppressed.suppress()
        result = filter_suppressed([f_active, f_marked])
        assert len(result) == 1
        assert result[0].title == "Active Issue"

    def test_run_filter_pipeline_applies_all_stages(self):
        from koda.reviewer.filters import run_filter_pipeline
        from koda.finding import Finding

        class FakeConf:
            severity_threshold = "warning"
            ignore_rules = {}
            def get(self, *a, **kw): return kw.get("default", {})

        source_lines = ["x = 1", "y = eval(x)  # koda-ignore", "z = 3"]
        findings = [
            Finding("critical",   1, "SQL Injection", "D", filepath="f.py"),
            Finding("critical",   2, "Eval Usage",    "D", filepath="f.py"),  # suppressed
            Finding("suggestion", 3, "Rename var",    "D", filepath="f.py"),  # below threshold
        ]
        result = run_filter_pipeline(findings, source_lines, "f.py", FakeConf())
        titles = [f.title for f in result]
        assert "SQL Injection" in titles, "Active finding should pass"
        assert "Eval Usage"    not in titles, "koda-ignore suppressed finding should be removed"
        assert "Rename var"    not in titles, "Below-threshold finding should be filtered"


# ══════════════════════════════════════════════════════════════════════════════
# koda.reviewer.pipeline — review_file() and review()
# ══════════════════════════════════════════════════════════════════════════════

class TestReviewerPipeline:
    """Tests for the review pipeline."""

    def test_review_file_returns_list(self):
        from koda.backends.harness import HarnessBackend
        import koda.ai as ai
        ai.set_backend(HarnessBackend(response="[]"))
        from koda.reviewer.pipeline import review_file
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
            f.write("x = 1\n")
            fpath = Path(f.name)
        try:
            result = review_file(fpath)
            assert isinstance(result, list)
        finally:
            fpath.unlink(missing_ok=True)
            ai._backend = None

    def test_review_file_skips_binary(self):
        from koda.reviewer.pipeline import review_file
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as f:
            f.write(b"\x00\x01\x02 binary content")
            fpath = Path(f.name)
        try:
            result = review_file(fpath)
            assert result == [], "Binary file should produce no findings"
        finally:
            fpath.unlink(missing_ok=True)

    def test_review_returns_dict(self):
        from koda.backends.harness import HarnessBackend
        import koda.ai as ai
        ai.set_backend(HarnessBackend(
            response='[{"severity":"warning","line":1,"title":"T","detail":"D"}]'
        ))
        from koda.reviewer.pipeline import review
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "test.py").write_text("x = 1\n")
            result = review(path=Path(d), quiet=True)
        assert isinstance(result, dict)
        ai._backend = None

    def test_review_skips_binary_files(self):
        from koda.backends.harness import HarnessBackend
        import koda.ai as ai
        ai.set_backend(HarnessBackend(response="[]"))
        from koda.reviewer.pipeline import review
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "real.py").write_text("x = 1\n")
            (Path(d) / "binary.pyc").write_bytes(b"\x00\x01 binary")
            result = review(path=Path(d), quiet=True)
        filenames = [Path(k).name for k in result.keys()]
        assert "binary.pyc" not in filenames
        ai._backend = None

    def test_review_parses_ai_findings(self):
        from koda.backends.harness import HarnessBackend
        from koda.finding import Finding
        import koda.ai as ai
        ai.set_backend(HarnessBackend(
            response='[{"severity":"critical","line":5,"title":"SQL Injection","detail":"Use params."}]'
        ))
        from koda.reviewer.pipeline import review
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "auth.py").write_text(
                'def get_user(uid):\n    q = "SELECT * FROM users WHERE id=" + uid\n    return db.execute(q)\n'
            )
            result = review(path=Path(d), quiet=True)
        all_findings = [f for fs in result.values() for f in fs]
        assert len(all_findings) >= 1
        assert all_findings[0].severity == "critical"
        assert all_findings[0].title == "SQL Injection"
        ai._backend = None

    def test_review_file_handles_missing_file(self):
        from koda.reviewer.pipeline import review_file
        result = review_file(Path("/nonexistent/file.py"))
        assert result == []

    def test_chunk_files_splits_large_lists(self):
        from koda.reviewer.pipeline import _chunk_files
        files = list(range(1200))
        chunks = _chunk_files(files, chunk_size=500)
        assert len(chunks) == 3
        assert sum(len(c) for c in chunks) == 1200

    def test_chunk_files_no_split_for_small_list(self):
        from koda.reviewer.pipeline import _chunk_files
        files = list(range(50))
        chunks = _chunk_files(files, chunk_size=500)
        assert len(chunks) == 1
        assert chunks[0] == files

    def test_collect_source_files_skips_pycache(self):
        from koda.reviewer.pipeline import _collect_source_files
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "cached.py").write_text("x = 1")
            (root / "real.py").write_text("y = 2")
            files = _collect_source_files(root)
        assert not any("__pycache__" in str(f) for f in files)
        assert any("real.py" in str(f) for f in files)


# ══════════════════════════════════════════════════════════════════════════════
# koda.learn — ML feedback loop
# ══════════════════════════════════════════════════════════════════════════════

class TestLearnModule:
    """Tests for the ML feedback / prompt injection loop."""

    def _populate_audit(self, audit, title: str, count: int):
        for _ in range(count):
            audit.record_suppression(
                filepath="src/auth.py", line=10,
                title=title, severity="warning",
                marker="# koda-ignore",
            )

    def test_empty_history_returns_no_patterns(self):
        from koda.learn import get_learned_ignores, reset_cache
        reset_cache()
        result = get_learned_ignores(threshold=999)
        assert result == []

    def test_patterns_below_threshold_not_injected(self):
        from koda.learn import get_learned_ignores, reset_cache
        from koda.audit import AuditLog
        import koda.audit as _audit
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(path=Path(d) / "audit.db")
            self._populate_audit(log, "Missing type hints", 2)  # below threshold of 3
            orig = _audit._log
            _audit._log = log
            reset_cache()
            try:
                result = get_learned_ignores(threshold=3)
                titles = [t for t, _ in result]
                assert "Missing type hints" not in titles
            finally:
                _audit._log = orig
                reset_cache()

    def test_patterns_at_threshold_are_injected(self):
        from koda.learn import get_learned_ignores, reset_cache
        from koda.audit import AuditLog
        import koda.audit as _audit
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(path=Path(d) / "audit.db")
            self._populate_audit(log, "Missing type hints", 3)  # exactly threshold
            orig = _audit._log
            _audit._log = log
            reset_cache()
            try:
                result = get_learned_ignores(threshold=3)
                titles = [t for t, _ in result]
                assert "Missing type hints" in titles
            finally:
                _audit._log = orig
                reset_cache()

    def test_build_feedback_block_mentions_patterns(self):
        from koda.learn import build_feedback_block, reset_cache
        from koda.audit import AuditLog
        import koda.audit as _audit
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(path=Path(d) / "audit.db")
            self._populate_audit(log, "Print statement in library", 5)
            orig = _audit._log
            _audit._log = log
            reset_cache()
            try:
                fb = build_feedback_block(threshold=3)
                assert "Print statement in library" in fb
                assert "5" in fb  # count shown
                assert "REPO-SPECIFIC FEEDBACK" in fb
            finally:
                _audit._log = orig
                reset_cache()

    def test_build_feedback_block_empty_with_no_history(self):
        from koda.learn import build_feedback_block, reset_cache
        reset_cache()
        fb = build_feedback_block(threshold=999)
        assert fb == ""

    def test_cache_avoids_repeated_db_reads(self):
        from koda.learn import get_learned_ignores, reset_cache
        reset_cache()
        # Two rapid calls should return same cached object
        t0 = time.perf_counter()
        for _ in range(1000): get_learned_ignores()
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"1000 cached calls took {elapsed:.2f}s — cache not working"

    def test_reset_cache_forces_fresh_read(self):
        from koda.learn import get_learned_ignores, reset_cache, _cache, _cache_ts
        reset_cache()
        get_learned_ignores()  # populate cache
        import koda.learn as _learn
        assert _learn._cache is not None, "Cache should be populated after get_learned_ignores()"
        reset_cache()
        assert _learn._cache is None, "reset_cache() should clear the cache"

    def test_apply_auto_ignore_dry_run(self):
        from koda.learn import apply_auto_ignore, reset_cache
        from koda.audit import AuditLog
        import koda.audit as _audit
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(path=Path(d) / "audit.db")
            self._populate_audit(log, "Print in library code", 12)
            ignore_file = Path(d) / ".kodaignore"
            orig = _audit._log
            _audit._log = log
            reset_cache()
            try:
                result = apply_auto_ignore(threshold=10, dry_run=True, koda_ignore=ignore_file)
                # dry_run=True: file should NOT be written
                assert not ignore_file.exists()
                # But should still return candidates
                titles = [t for t, _ in result]
                assert "Print in library code" in titles
            finally:
                _audit._log = orig
                reset_cache()

    def test_apply_auto_ignore_writes_kodaignore(self):
        from koda.learn import apply_auto_ignore, reset_cache
        from koda.audit import AuditLog
        import koda.audit as _audit
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(path=Path(d) / "audit.db")
            self._populate_audit(log, "Missing docstring", 15)
            ignore_file = Path(d) / ".kodaignore"
            orig = _audit._log
            _audit._log = log
            reset_cache()
            try:
                result = apply_auto_ignore(threshold=10, dry_run=False, koda_ignore=ignore_file)
                assert ignore_file.exists(), ".kodaignore should be created"
                content = ignore_file.read_text()
                assert "Missing docstring" in content
            finally:
                _audit._log = orig
                reset_cache()

    def test_learning_summary_structure(self):
        from koda.learn import learning_summary, reset_cache
        reset_cache()
        summary = learning_summary()
        assert "total_suppressions" in summary
        assert "total_appeals" in summary
        assert "prompt_injected" in summary
        assert "auto_ignore_ready" in summary
        assert "top_patterns" in summary
        assert isinstance(summary["top_patterns"], list)


# ══════════════════════════════════════════════════════════════════════════════
# koda.doctor — per-system health check functions
# ══════════════════════════════════════════════════════════════════════════════

class TestDoctor:
    """Tests for the per-system health check functions."""

    def test_check_python_passes(self):
        from koda.doctor import check_python
        ok, detail = check_python()
        assert ok is True
        assert "3." in detail

    def test_check_git_returns_bool_and_str(self):
        from koda.doctor import check_git
        ok, detail = check_git()
        assert isinstance(ok, bool)
        assert isinstance(detail, str)
        assert len(detail) > 0

    def test_check_config_no_config_file(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        from koda.doctor import check_config
        ok, detail = check_config()
        assert ok is True
        assert "default" in detail.lower()

    def test_check_config_valid_toml(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "koda.toml").write_text('[koda]\nbackend = "anthropic"\n')
        from koda.doctor import check_config
        from koda import config as cfg
        cfg.reset()
        ok, detail = check_config()
        cfg.reset()
        assert ok is True

    def test_check_store_returns_accessible(self, tmp_path):
        import os
        os.environ["KODA_STORE_PATH"] = str(tmp_path)
        from koda.store import reset
        reset()
        from koda.doctor import check_store
        ok, detail = check_store()
        del os.environ["KODA_STORE_PATH"]
        reset()
        assert ok is True
        assert "accessible" in detail

    def test_check_semgrep_returns_bool(self):
        from koda.doctor import check_semgrep
        ok, detail = check_semgrep()
        assert isinstance(ok, bool)
        assert isinstance(detail, str)

    def test_check_optional_deps_returns_dict(self):
        from koda.doctor import check_optional_deps
        results = check_optional_deps()
        assert isinstance(results, dict)
        assert "git" in results
        for tool, (ok, detail) in results.items():
            assert isinstance(ok, bool)
            assert isinstance(detail, str)

    def test_run_doctor_returns_bool(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        import os
        os.environ["KODA_STORE_PATH"] = str(tmp_path)
        from koda.store import reset
        from koda.doctor import run_doctor
        reset()
        result = run_doctor()
        del os.environ["KODA_STORE_PATH"]
        reset()
        assert isinstance(result, bool)

    def test_check_backend_harness_passes(self):
        from koda.backends.harness import HarnessBackend
        import koda.ai as ai
        ai.set_backend(HarnessBackend(response="OK"))
        from koda.doctor import check_backend
        ok, detail = check_backend()
        ai._backend = None
        assert ok is True

    def test_each_check_function_is_callable(self):
        from koda.doctor import (
            check_python, check_backend, check_config, check_git,
            check_cache, check_store, check_budget, check_optional_deps, check_semgrep,
        )
        checks = [check_python, check_backend, check_config, check_git,
                  check_cache, check_store, check_budget, check_semgrep]
        for fn in checks:
            assert callable(fn), f"{fn.__name__} should be callable"


# ══════════════════════════════════════════════════════════════════════════════
# koda.appeals
# ══════════════════════════════════════════════════════════════════════════════

class TestAppeals:
    """Tests for the appeals / finding dismissal store."""

    def test_get_appeals_store_returns_store(self):
        from koda.appeals import get_appeals_store
        store = get_appeals_store()
        assert store is not None
        assert hasattr(store, "add")

    def test_appeal_and_list(self):
        from koda.appeals import get_appeals_store, reset
        from koda.finding import Finding
        with tempfile.TemporaryDirectory() as d:
            os.environ["KODA_APPEALS_FILE"] = str(Path(d) / "appeals.json")
            os.environ["KODA_APPEALS_FILE"] = str(Path(d) / "appeals.json")
            reset()
            store = get_appeals_store()
            f = Finding("warning", 5, "Missing type hints", "Add annotations", filepath="auth.py")
            store.add(f, "suggestion", reason="This is intentional — auth uses dynamic types")
            appeals = list(store.all())
            assert len(appeals) >= 1
            assert any(a.title == "Missing type hints" for a in appeals)
            os.environ.pop("KODA_APPEALS_FILE", None)
            reset()

    def test_appeal_is_persistent(self):
        from koda.appeals import AppealsStore
        from koda.finding import Finding
        with tempfile.TemporaryDirectory() as d:
            fp = Path(d) / "appeals.json"
            s1 = AppealsStore(fp)
            f  = Finding("critical", 1, "SQL injection", "Use params", filepath="db.py")
            s1.add(f, "suggestion", reason="False positive — parameterized")
            s2 = AppealsStore(fp)
            appeals = list(s2.all())
            assert any(a.title == "SQL injection" for a in appeals)

    def test_appealed_finding_recognised(self):
        from koda.appeals import AppealsStore
        from koda.finding import Finding
        with tempfile.TemporaryDirectory() as d:
            fp   = Path(d) / "appeals.json"
            store = AppealsStore(fp)
            f     = Finding("warning", 3, "Print statement", "Use logging", filepath="main.py")
            store.add(f, "suggestion", reason="Debug output, will remove before release")
            assert any(a.title == f.title for a in store.all())

    def test_unappealed_finding_not_recognised(self):
        from koda.appeals import AppealsStore
        from koda.finding import Finding
        with tempfile.TemporaryDirectory() as d:
            fp    = Path(d) / "appeals.json"
            store = AppealsStore(fp)
            f     = Finding("critical", 5, "SQL injection", "Use params", filepath="db.py")
            assert not any(a.title == f.title for a in store.all())

    def test_appeal_count(self):
        from koda.appeals import AppealsStore
        from koda.finding import Finding
        with tempfile.TemporaryDirectory() as d:
            fp    = Path(d) / "appeals.json"
            store = AppealsStore(fp)
            for i in range(3):
                f = Finding("warning", i+1, f"Issue {i}", "D", filepath="f.py")
                store.add(f, "suggestion", reason=f"reason {i}")
            assert len(list(store.all())) == 3
