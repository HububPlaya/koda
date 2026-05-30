"""
koda.__main__
──────────────
Enables `python -m koda` as an entry point.
Equivalent to running the `koda` CLI command directly.

Usage:
    python -m koda --help
    python -m koda review src/
    python -m koda doctor
"""
from koda.cli import main

if __name__ == "__main__":
    main()