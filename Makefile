# ─────────────────────────────────────────────
#  koda – developer shortcuts
# ─────────────────────────────────────────────
.PHONY: help docs docs-serve test lint clean

help:
	@echo ""
	@echo "  make docs        Regenerate API docs  → docs/api/"
	@echo "  make docs-serve  Regenerate + open in browser"
	@echo "  make test        Run test suite"
	@echo "  make lint        Run ruff linter"
	@echo "  make clean       Remove runtime artifacts"
	@echo ""

# ── Documentation ────────────────────────────
# Docs are generated from Python docstrings via pdoc.
# Never edit docs/api/ by hand — edit the source, then run `make docs`.
#
# Install pdoc:  pip install pdoc
docs:
	@echo "→ Generating API docs..."
	@mkdir -p docs/api
	pdoc src/koda \
		--output-dir docs/api \
		--docformat google \
		--no-include-undocumented
	@echo "✅  Docs written to docs/api/"

docs-serve:
	@echo "→ Serving live docs at http://localhost:8080 ..."
	pdoc src/koda \
		--docformat google \
		--no-include-undocumented

# ── Quality ───────────────────────────────────
test:
	PYTHONPATH=src python -m pytest tests/ -v

lint:
	ruff check src/koda

# ── Cleanup ───────────────────────────────────
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .hypothesis .mutmut-cache
	@echo "✅  Cleaned"
