"""
koda.errors
────────────
Structured error types with actionable "what to do" messages.
Every koda error tells you exactly how to fix it.
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel

console = Console()


class KodaError(RuntimeError):
    """Base koda error with an actionable fix message."""

    def __init__(self, message: str, fix: str = "", code: str = "") -> None:
        super().__init__(message)
        self.fix  = fix
        self.code = code

    def render(self) -> None:
        """Print a rich error panel with the fix suggestion."""
        body = str(self)
        if self.fix:
            body += f"\n\n[bold]What to do:[/bold] {self.fix}"
        if self.code:
            body += f"\n[dim]Error code: {self.code}[/dim]"
        console.print(Panel(body, title="[bold red]koda error[/bold red]", border_style="red"))


class APIKeyError(KodaError):
    def __init__(self, backend: str = "anthropic") -> None:
        key_map = {
            "anthropic": "ANTHROPIC_API_KEY",
            "openai":    "OPENAI_API_KEY",
            "ollama":    None,
        }
        env_var = key_map.get(backend, f"{backend.upper()}_API_KEY")
        if env_var:
            fix = (f"Run: export {env_var}=<your-key>\n"
                   f"       Or add it to your shell profile (~/.zshrc or ~/.bashrc)\n"
                   f"       Or use a secrets manager: KODA_SECRETS_PROVIDER=aws koda review")
        else:
            fix = "Start Ollama: ollama serve && ollama pull llama3"
        super().__init__(
            f"API key not found for backend '{backend}'.",
            fix=fix,
            code="E001",
        )


class BudgetExceededError(KodaError):
    def __init__(self, budget: float, spent: float, estimated: float) -> None:
        super().__init__(
            f"Budget cap exceeded: estimated ${estimated:.4f} but only ${budget - spent:.4f} remaining.",
            fix=(f"Options:\n"
                 f"  1. Increase budget: set koda.toml [budget] daily_usd = {budget * 2:.2f}\n"
                 f"  2. Reduce scope: koda review --changed-only\n"
                 f"  3. Use cheaper model: koda --model claude-haiku-4-5-20251001 review\n"
                 f"  4. Use local model (free): koda --backend ollama review"),
            code="E002",
        )


class PathValidationError(KodaError):
    def __init__(self, path: str, workspace: str) -> None:
        super().__init__(
            f"Path '{path}' is outside the allowed workspace '{workspace}'.",
            fix=(f"Only files within the workspace can be reviewed for security.\n"
                 f"  • Set KODA_WORKSPACE to a broader path\n"
                 f"  • Or use the CLI directly (workspace restriction only applies to the API server)"),
            code="E003",
        )


class BackendConnectionError(KodaError):
    def __init__(self, backend: str, original_error: str = "") -> None:
        fixes = {
            "ollama":    "Ensure Ollama is running: ollama serve",
            "anthropic": "Check your API key and network connection",
            "openai":    "Check your API key and network connection",
        }
        fix = fixes.get(backend, f"Check the {backend} service is reachable")
        if original_error:
            fix += f"\n  Error detail: {original_error}"
        super().__init__(
            f"Could not connect to backend '{backend}'.",
            fix=fix,
            code="E004",
        )


class ConfigError(KodaError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__(
            "koda.toml has validation errors:",
            fix="\n".join(f"  • {e}" for e in errors) +
                "\n  Run 'koda init' to regenerate a valid config.",
            code="E005",
        )


class RateLimitError(KodaError):
    def __init__(self, retry_after: int = 60) -> None:
        super().__init__(
            f"API rate limit exceeded.",
            fix=(f"Wait {retry_after} seconds and retry.\n"
                 f"  To avoid rate limits:\n"
                 f"  • Reduce parallelism: koda review --parallel 2\n"
                 f"  • Use batch mode (50% cheaper): set KODA_USE_BATCH=1"),
            code="E006",
        )


def handle_error(exc: Exception) -> None:
    """
    Convert any exception to a structured koda error and render it.
    Used as the top-level exception handler in CLI commands.
    """
    if isinstance(exc, KodaError):
        exc.render()
        return

    # Map known exception types to structured errors
    exc_str = str(exc).lower()

    if "api key" in exc_str or "authentication" in exc_str or "401" in exc_str:
        backend = "anthropic"
        for b in ("openai", "anthropic", "ollama"):
            if b in exc_str:
                backend = b
        APIKeyError(backend).render()

    elif "rate limit" in exc_str or "429" in exc_str:
        RateLimitError().render()

    elif "connection refused" in exc_str or "cannot connect" in exc_str:
        backend = "unknown"
        for b in ("ollama", "openai", "anthropic"):
            if b in exc_str:
                backend = b
        BackendConnectionError(backend, str(exc)).render()

    else:
        console.print(Panel(
            f"{type(exc).__name__}: {exc}\n\n"
            f"[bold]What to do:[/bold] Run with --debug for full traceback, "
            f"or open an issue at github.com/yourname/koda/issues",
            title="[bold red]koda error[/bold red]",
            border_style="red",
        ))