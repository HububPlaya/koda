# Contributing to koda

Thank you for contributing! This guide covers everything you need to get started.

## Quick start

```bash
git clone https://github.com/yourorg/koda
cd koda
pip install -e ".[dev]"
export ANTHROPIC_API_KEY=sk-ant-...   # or any supported provider
koda doctor                           # verify setup
```

## API documentation

Docs are generated from Python docstrings — **never edit `docs/api/` by hand**.

```bash
# Rebuild docs after changing docstrings
make docs          # writes to docs/api/

# Live-reload server at http://localhost:8080
make docs-serve
```

To change the look or structure, edit the docstrings in the source files under `src/koda/`.
To change the styling, pass a `--template-directory` to pdoc with custom templates — see `make docs` in the Makefile.

## Running tests

```bash
# Fast: unit + integration (no real AI calls — uses harness backend)
python -m pytest tests/ koda-monorepo/tests/ -q

# With fuzz tests (slower)
python -m pytest tests/test_fuzz.py -v

# Single test
python -m pytest tests/test_finding_store_auth.py::TestFinding::test_immutable -v

# Coverage
python -m pytest --cov=koda --cov-report=term-missing
```

**All tests use the `harness` backend by default — they never hit a real API and cost nothing.**

## Project structure

```
src/
  koda/              # Main package
    cli/              # CLI commands (one file per domain)
    reviewer/         # Core review pipeline (9 stages)
    backends/         # AI provider adapters
    sinks/            # Output destinations (Slack, Kafka, SARIF...)
    integrations/     # Third-party integrations (Jira, Linear, Notion...)
  koda/               # Core package
  koda/secrets/       # Secrets manager providers
koda-monorepo/
  tests/              # Integration and behavioral tests
  docs/               # Architecture docs
```

## Adding a new AI backend

1. Create `src/koda/backends/myprovider.py`:

```python
from koda.backends.base import Backend, BackendError

class MyProviderBackend:
    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str:
        try:
            response = my_sdk.complete(system=system, prompt=user,
                                        max_tokens=max_tokens, timeout=timeout)
            return response.text.strip()
        except Exception as exc:
            raise BackendError("myprovider", str(exc), cause=exc)
```

2. Register in `src/koda/backends/registry.py`:

```python
from koda.backends.myprovider import MyProviderBackend
_registry["myprovider"] = MyProviderBackend
```

3. Add to `cli/main.py` choices: `type=click.Choice([..., "myprovider"])`

4. Write a test:
```python
def test_myprovider_backend():
    from koda.backends.myprovider import MyProviderBackend
    b = MyProviderBackend()
    with patch("my_sdk.complete", return_value=MagicMock(text="[]")):
        result = b.ask("sys", "user")
    assert result == "[]"
```

## Adding a new CLI command

Commands live in `src/koda/cli/`. Each file covers one domain:

- `review.py` — review, diff
- `system.py` — doctor, upgrade, budget, audit, tech-debt
- `store.py` — store, cache, compare, worst-files
- `workflow.py` — chat, ask, watch, schedule, multirepo
- `integrations.py` — secrets, iac, issue, notify

Add to the relevant file:

```python
@main.command("mycommand")
@click.argument("path", type=click.Path(path_type=Path), default=".")
@click.pass_context
def cmd_mycommand(ctx, path):
    """One-line description shown in --help."""
    _configure_backend(ctx.obj["backend"], ctx.obj["model"])
    from koda.mymodule import do_thing  # lazy import
    result = do_thing(Path(path))
    console.print(result)
```

## Code conventions

- **Library code never prints** — use `log = logging.getLogger(__name__)` and `log.warning()`
- **Never `except Exception: pass`** — use `except Exception as exc: log.debug("...: %s", exc)`
- **Finding is immutable** — use `finding.with_appeal(...)` not `finding.severity = ...`
- **Lazy imports in CLI** — `from koda.x import y` inside the command function, not at module top
- **Type hints everywhere** — return types, parameter types, dataclass fields
- **Functions under 80 lines** — split if longer (except REPL loops and route registrations)

## Adding a test

Tests live in `tests/` (unit) and `koda-monorepo/tests/` (behavioral).

```python
# tests/test_myfeature.py
import pytest

class TestMyFeature:
    def test_happy_path(self, tmp_path):
        from koda.mymodule import MyThing
        t = MyThing(path=tmp_path)
        result = t.run()
        assert result.count == 3
        assert result.severity == "warning"
    
    def test_error_path_returns_empty(self, tmp_path):
        from koda.mymodule import MyThing
        result = MyThing(path=tmp_path / "nonexistent").run()
        assert result == []  # never raises
    
    def test_with_harness_backend(self, harness_backend):
        harness_backend('[{"severity":"critical","line":1,"title":"T","detail":"D"}]')
        from koda.reviewer.core import review_file
        from pathlib import Path
        # ... test with AI stubbed
```

## Submitting a PR

1. Fork and create a branch: `git checkout -b feature/my-thing`
2. Write code + tests (all tests must pass)
3. Run the linter: `ruff check src/ && mypy src/koda/`
4. Open a PR — describe what, why, and how to test it

## Release process

Releases are triggered by pushing a version tag:

```bash
git tag v0.2.0
git push origin v0.2.0
```

GitHub Actions runs tests, builds the package, and publishes to PyPI automatically.
