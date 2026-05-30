"""koda.cli.server — Serve, API, GitHub App commands."""
from koda.cli.main import main, console
import click


@main.command("serve")
@click.option("--port", default=7777, show_default=True)
@click.option("--host", default="127.0.0.1", show_default=True)
def cmd_serve(port, host) -> None:
    """Start the team analytics web dashboard."""
    from koda.dashboard_server import serve
    try:
        serve(port=port, host=host)
    except OSError as exc:
        if "address already in use" in str(exc).lower() or exc.errno == 98 or exc.errno == 10048:
            console.print(
                f"[bold red]✗ Port {port} is already in use.[/bold red]\n"
                f"  Try: [bold]koda serve --port {port + 1}[/bold]\n"
                f"  Or find the process: [dim]lsof -i :{port}[/dim]"
            )
            raise SystemExit(1)
        raise


@main.group("api")
def cmd_api() -> None:
    """REST API server."""


@cmd_api.command("serve")
@click.option("--port", default=8000)
@click.option("--host", default="0.0.0.0")
@click.option("--reload", is_flag=True, default=False)
def api_serve(port, host, reload):
    from koda.api import serve
    serve(port=port, host=host, reload=reload)


@cmd_api.command("docs")
@click.option("--port", default=8000)
def api_docs(port):
    import webbrowser
    webbrowser.open(f"http://localhost:{port}/docs")


@main.group("github-app")
def cmd_github_app() -> None:
    """GitHub App webhook server."""


@cmd_github_app.command("serve")
@click.option("--port", default=3000)
def github_app_serve(port):
    from koda.github_app.server import serve
    serve(port=port)