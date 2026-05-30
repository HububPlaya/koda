"""
koda.backends.constants
────────────────────────
Canonical backend name constants. Import from here instead of using strings.
"""

ANTHROPIC  = "anthropic"
OPENAI     = "openai"
OLLAMA     = "ollama"
HARNESS    = "harness"   # test backend, never hits real API

ALL_BACKENDS = (ANTHROPIC, OPENAI, OLLAMA, HARNESS)