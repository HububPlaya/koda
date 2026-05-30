"""
koda.cli.rules
───────────────
Enterprise rule registry CLI commands.

koda rules init            Initialize a new rule package
koda rules add             Add a rule to the current package
koda rules test            Run rules against test fixtures
koda rules validate        Validate rule YAML/TOML syntax
koda rules install         Install a rule package
koda rules search          Search for rule packages
koda rules list            List installed packages
koda rules remove          Uninstall a package
koda rules upgrade         Upgrade installed packages
koda rules publish         Push package to a registry backend
koda rules info            Show package details
koda rules lock            Generate lock file
koda rules install --lock  Install from lock file (CI)
koda rules export          Export to Semgrep YAML format
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import click
from rich.table  import Table
from rich        import box
from rich.syntax import Syntax

from koda.cli.main import main, console


@main.group("rules")
def cmd_rules() -> None:
    """Enterprise rule registry: install, publish, share koda/Semgrep rules."""


# ── init ──────────────────────────────────────────────────────────────────────

@cmd_rules.command("init")
@click.argument("name")
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None)
def rules_init(name, output):
    """Initialize a new rule package with example structure.

    \b
    Creates:
      {name}/koda-rules.json   — package manifest
      {name}/rules/example.toml — example rule
      {name}/tests/example.py   — example test code
      {name}/README.md           — documentation
    """
    from koda.rule_registry import init_package
    pkg_dir = init_package(name, output_dir=output)
    console.print(f"[green]✓[/green] Created rule package: [bold]{pkg_dir}[/bold]")
    console.print(f"  Edit [cyan]{pkg_dir}/rules/[/cyan] to add your rules")
    console.print(f"  Run  [cyan]koda rules validate {pkg_dir}[/cyan] to check syntax")
    console.print(f"  Run  [cyan]koda rules publish github:yourorg/{name}[/cyan] to share")


# ── add ───────────────────────────────────────────────────────────────────────

@cmd_rules.command("add")
@click.argument("rule_id")
@click.option("--message",  "-m", default="", help="Rule message shown when triggered.")
@click.option("--severity", "-s", default="warning",
              type=click.Choice(["critical","hotspot","warning","suggestion"]))
@click.option("--language", "-l", default="python",
              type=click.Choice(["python","javascript","typescript","go","rust","java","ruby","c","cpp"]))
@click.option("--pattern",  "-p", default="", help="Semgrep pattern (e.g. 'eval($X)').")
@click.option("--fix",      "-f", default="", help="Suggested fix pattern (Semgrep fix).")
@click.option("--package",  default=".", type=click.Path(path_type=Path))
def rules_add(rule_id, message, severity, language, pattern, fix, package):
    """Add a new rule to the current rule package."""
    pkg_dir  = Path(package)
    rules_dir= pkg_dir / "rules"
    rules_dir.mkdir(exist_ok=True)

    rule_file = rules_dir / f"{rule_id}.toml"
    content   = (
        f'[[rules]]\n'
        f'id       = "{rule_id}"\n'
        f'message  = "{message or rule_id}"\n'
        f'severity = "{severity}"\n'
        f'languages= ["{language}"]\n'
        f'\n'
        f'[rules.match]\n'
        f'pattern = "{pattern or "..."}"\n'
    )
    if fix:
        content += f'\n[rules.fix]\npattern = "{fix}"\n'

    rule_file.write_text(content)
    console.print(f"[green]✓[/green] Added rule: [bold]{rule_id}[/bold] → {rule_file}")

    if not pattern:
        console.print(f"[yellow]  Edit {rule_file} to set the Semgrep pattern.[/yellow]")
        console.print("  Open koda serve and use the Rules Lab to test it interactively.")


# ── validate ──────────────────────────────────────────────────────────────────

@cmd_rules.command("validate")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
def rules_validate(path):
    """Validate rule syntax using semgrep --validate."""
    pkg_dir   = path if path.is_dir() else path.parent
    rules_dir = pkg_dir / "rules"
    if not rules_dir.exists():
        rules_dir = pkg_dir  # rules might be in root

    toml_files = list(rules_dir.rglob("*.toml"))
    if not toml_files:
        console.print("[yellow]No .toml rule files found.[/yellow]")
        return

    errors = []
    for f in toml_files:
        try:
            r = subprocess.run(
                ["semgrep", "--validate", "--config", str(f)],
                capture_output=True, text=True, timeout=15,
            )
            if r.returncode == 0:
                console.print(f"  [green]✓[/green] {f.name}")
            else:
                errors.append((f.name, r.stderr or r.stdout))
                console.print(f"  [red]✗[/red] {f.name}")
        except FileNotFoundError:
            console.print("[yellow]semgrep not found — install with: pip install semgrep[/yellow]")
            return
        except Exception as exc:
            errors.append((f.name, str(exc)))

    if errors:
        console.print("\n[bold red]Validation errors:[/bold red]")
        for name, err in errors:
            console.print(f"  [red]{name}:[/red] {err[:200]}")
        raise SystemExit(1)
    else:
        console.print(f"\n[green]✓[/green] All {len(toml_files)} rule(s) valid")


# ── test ──────────────────────────────────────────────────────────────────────

@cmd_rules.command("test")
@click.argument("path", type=click.Path(exists=True, path_type=Path), default=".")
@click.option("--verbose", "-v", is_flag=True, default=False)
@click.option("--fixtures/--no-fixtures", default=True,
              help="Run .koda-test.toml fixtures (expected match/no-match).")
def rules_test(path, verbose, fixtures):
    """Run rules against test fixtures and report pass/fail.

    \b
    Fixture mode reads tests/*.koda-test.toml and validates expected matches.
    See: koda rules test --help for the fixture format.
    """
    pkg_dir   = path if path.is_dir() else path.parent
    rules_dir = pkg_dir / "rules"
    tests_dir = pkg_dir / "tests"

    # ── Fixture mode (.koda-test.toml) ───────────────────────────────────────
    if fixtures and tests_dir.exists():
        from koda.rule_registry.fixtures import load_fixtures, run_fixtures  # noqa: PLC0415
        fixture_list = load_fixtures(tests_dir)
        if fixture_list:
            console.print(f"[dim]Running {len(fixture_list)} fixture(s)...[/dim]")
            results = run_fixtures(fixture_list, rules_dir)
            passed  = sum(1 for r in results if r.passed)
            failed  = sum(1 for r in results if not r.passed)
            for r in results:
                icon = "[green]✓[/green]" if r.passed else "[red]✗[/red]"
                console.print(f"  {icon} {r.fixture.rule_id}: expect={r.fixture.expect} got={r.got}")
                if not r.passed and r.error:
                    console.print(f"     [red]{r.error}[/red]")
            console.print(f"\n  {passed} passed, {failed} failed")
            if failed:
                raise SystemExit(1)
            return

    if not tests_dir.exists() or not rules_dir.exists():
        console.print("[yellow]No tests/ or rules/ directory found.[/yellow]")
        return

    test_files = list(tests_dir.rglob("*"))
    test_files = [f for f in test_files if f.is_file() and not f.name.startswith(".")]

    if not test_files:
        console.print("[yellow]No test files found in tests/.[/yellow]")
        return

    passed = failed = 0
    for test_file in test_files:
        try:
            r = subprocess.run(
                ["semgrep", "--config", str(rules_dir), "--json", str(test_file)],
                capture_output=True, text=True, timeout=30,
            )
            if r.returncode == 0:
                data    = json.loads(r.stdout) if r.stdout.strip() else {}
                matches = len(data.get("results", []))
                if matches > 0:
                    passed += 1
                    icon = "[green]✓[/green]"
                    detail = f"{matches} match(es)"
                else:
                    # No matches might be expected — check for "no-match" marker
                    if "no-match" in test_file.name or "negative" in test_file.name:
                        passed += 1
                        icon, detail = "[green]✓[/green]", "correctly no matches"
                    else:
                        failed += 1
                        icon, detail = "[yellow]?[/yellow]", "0 matches (expected some?)"
                console.print(f"  {icon} {test_file.name}: {detail}")
                if verbose and matches:
                    for res in data.get("results", [])[:3]:
                        console.print(f"     line {res['start']['line']}: {res.get('extra',{}).get('message','')[:60]}")
            else:
                failed += 1
                console.print(f"  [red]✗[/red] {test_file.name}: semgrep error")
        except FileNotFoundError:
            console.print("[yellow]semgrep not found: pip install semgrep[/yellow]")
            return
        except Exception as exc:
            failed += 1
            console.print(f"  [red]✗[/red] {test_file.name}: {exc}")

    console.print(f"\n  {passed} passed, {failed} failed")
    if failed:
        raise SystemExit(1)


# ── install ───────────────────────────────────────────────────────────────────

@cmd_rules.command("install")
@click.argument("source", required=False)
@click.option("--version",  "-v", default=None, help="Specific version tag (default: latest).")
@click.option("--token",    "-t", default=None, help="Auth token for private registries.")
@click.option("--force",    "-f", is_flag=True, default=False, help="Reinstall even if up to date.")
@click.option("--lock",     "from_lock", is_flag=True, default=False,
              help="Install exact versions from koda.rules.lock (CI mode).")
@click.option("--dry-run",  is_flag=True, default=False,
              help="Show what would be installed without actually installing it.")
def rules_install(source, version, token, force, from_lock, dry_run):
    """Install a rule package from any backend.

    \b
    Examples:
      koda rules install github:myorg/security-rules
      koda rules install github:myorg/security-rules@v1.2.3
      koda rules install gitlab:mygroup/rules@v2.0
      koda rules install s3://mybucket/rules
      koda rules install http://internal.myco.com/rules/security
      koda rules install local:///path/to/rules
      koda rules install --lock   (install from koda.rules.lock)
    """
    from koda.rule_registry import get_manager
    mgr = get_manager()

    if from_lock:
        console.print("[dim]Installing from koda.rules.lock...[/dim]")
        pkgs = mgr.install_from_lock(token=token)
        for pkg in pkgs:
            console.print(f"  [green]✓[/green] {pkg.name} {pkg.version}")
        console.print(f"\n[green]✓[/green] {len(pkgs)} package(s) installed from lock file")
        return

    if not source:
        console.print("[red]Provide a source or use --lock.[/red]")
        raise SystemExit(1)

    if dry_run:
        # Show what would be installed without installing
        try:
            from koda.rule_registry import get_backend  # noqa: PLC0415
            backend, path = get_backend(source)
            with console.status(f"[dim]Checking {source}...[/dim]"):
                versions = backend.list_versions(path, token=token)
                latest   = versions[0] if versions else (version or "unknown")
            target_ver = version or latest
            console.print(f"[dim][dry-run][/dim] Would install:")
            console.print(f"  [cyan]{source}[/cyan] @ [bold]{target_ver}[/bold]")
            if versions:
                console.print(f"  Available versions: {', '.join(versions[:5])}"
                              + (f" (+{len(versions)-5} more)" if len(versions) > 5 else ""))
            console.print("  (no changes made — remove --dry-run to install)")
            return
        except Exception as exc:
            console.print(f"[red]Could not fetch package info: {exc}[/red]")
            return

    with console.status(f"Installing {source}..."):
        pkg = mgr.install(source, version=version, token=token, force=force)

    console.print(f"[green]✓[/green] Installed: [bold]{pkg.name}[/bold] {pkg.version}")
    console.print(f"   {len(pkg.rules)} rules  |  source: {pkg.source}")
    if pkg.description:
        console.print(f"   {pkg.description}")


# ── search ────────────────────────────────────────────────────────────────────

@cmd_rules.command("search")
@click.argument("query", default="")
@click.option("--backend", "-b", default="github",
              type=click.Choice(["github","gitlab","http","local"]))
@click.option("--token",   "-t", default=None)
def rules_search(query, backend, token):
    """Search for rule packages on a registry backend.

    \b
    Examples:
      koda rules search sql-injection
      koda rules search python security
      koda rules search --backend gitlab myorg-rules
    """
    from koda.rule_registry import _BACKENDS
    cls     = _BACKENDS[backend]()
    with console.status(f"Searching {backend} for '{query}'..."):
        results = cls.search(query, token=token)

    if not results:
        console.print(f"[yellow]No results found for '{query}' on {backend}.[/yellow]")
        console.print("Tip: Tag your GitHub repos with 'koda-rules' topic to be discoverable.")
        return

    t = Table(box=box.SIMPLE, title=f"Rule packages matching '{query}'")
    t.add_column("Package",     min_width=25)
    t.add_column("Description", min_width=30)
    t.add_column("Stars",       justify="right", width=6)
    t.add_column("Install",     min_width=35)

    for r in results:
        t.add_row(
            r.name,
            r.description[:50] or "[dim]no description[/dim]",
            str(r.stars) if r.stars else "-",
            f"[cyan]koda rules install {r.source}[/cyan]",
        )
    console.print(t)


# ── list ──────────────────────────────────────────────────────────────────────

@cmd_rules.command("list")
@click.option("--json-out", is_flag=True, default=False)
def rules_list(json_out):
    """List all installed rule packages."""
    from koda.rule_registry import get_manager
    packages = get_manager().list_installed()

    if json_out:
        console.print(json.dumps([p.to_dict() for p in packages], indent=2))
        return

    if not packages:
        console.print("[dim]No rule packages installed.[/dim]")
        console.print("Install with: [cyan]koda rules install github:myorg/security-rules[/cyan]")
        return

    t = Table(box=box.SIMPLE, title=f"Installed rule packages ({len(packages)})")
    t.add_column("Package",    min_width=20)
    t.add_column("Version",    width=10)
    t.add_column("Rules",      justify="right", width=6)
    t.add_column("Languages",  width=20)
    t.add_column("Installed",  width=12)

    for p in sorted(packages, key=lambda x: x.name):
        t.add_row(
            p.name,
            p.version,
            str(len(p.rules)),
            ", ".join(p.languages[:3]) or "any",
            p.installed_at[:10] if p.installed_at else "-",
        )
    console.print(t)
    total = sum(len(p.rules) for p in packages)
    console.print(f"  [dim]{total} rules loaded from {len(packages)} packages[/dim]")


# ── remove ────────────────────────────────────────────────────────────────────

@cmd_rules.command("remove")
@click.argument("source")
@click.option("--confirm", is_flag=True, default=False)
def rules_remove(source, confirm):
    """Uninstall a rule package."""
    if not confirm:
        console.print(f"[yellow]Remove '{source}'? Add --confirm to proceed.[/yellow]")
        raise SystemExit(1)
    from koda.rule_registry import get_manager
    ok = get_manager().remove(source)
    if ok:
        console.print(f"[green]✓[/green] Removed: {source}")
    else:
        console.print(f"[yellow]Not installed: {source}[/yellow]")


# ── upgrade ───────────────────────────────────────────────────────────────────

@cmd_rules.command("upgrade")
@click.argument("source", required=False)
@click.option("--token", "-t", default=None)
def rules_upgrade(source, token):
    """Upgrade installed rule packages to latest versions.

    \b
    Examples:
      koda rules upgrade                           # upgrade all
      koda rules upgrade github:myorg/rules        # upgrade one
    """
    from koda.rule_registry import get_manager
    with console.status("Checking for updates..."):
        upgraded = get_manager().upgrade(source=source, token=token)
    if upgraded:
        for pkg in upgraded:
            console.print(f"  [green]✓[/green] {pkg.name} → {pkg.version}")
        console.print(f"\n[green]✓[/green] {len(upgraded)} package(s) upgraded")
    else:
        console.print("[dim]All packages are up to date.[/dim]")


# ── publish ───────────────────────────────────────────────────────────────────

@cmd_rules.command("publish")
@click.argument("destination")
@click.option("--version",  "-v", required=True, help="Version tag (e.g. v1.2.3).")
@click.option("--token",    "-t", default=None)
@click.option("--package",  "-p", type=click.Path(path_type=Path), default=".",
              help="Path to rule package directory.")
@click.option("--dry-run",  is_flag=True, default=False)
def rules_publish(destination, version, token, package, dry_run):
    """Publish a rule package to a registry backend.

    \b
    Examples:
      koda rules publish github:myorg/security-rules --version v1.2.3
      koda rules publish gitlab:mygroup/rules --version v2.0.0
      koda rules publish s3://mybucket/rules --version v1.0.0
      koda rules publish http://internal.myco.com/rules --version v1.0.0
    """
    from koda.rule_registry import get_backend, RulePackage, init_package
    import dataclasses

    pkg_dir    = Path(package)
    manifest_f = pkg_dir / "koda-rules.json"

    if not manifest_f.exists():
        console.print(f"[red]No koda-rules.json found in {pkg_dir}[/red]")
        console.print("Run: koda rules init <name> — to create a package")
        raise SystemExit(1)

    pkg = RulePackage.from_dict(json.loads(manifest_f.read_text()))

    # Load rule files into package
    rules_dir = pkg_dir / "rules"
    if rules_dir.exists():
        pkg.rules = []
        for f in rules_dir.rglob("*.toml"):
            pkg.rules.append({"path": str(f.relative_to(pkg_dir)), "content": f.read_text()})

    pkg.source = destination
    tag = version if version.startswith("v") else f"v{version}"

    if dry_run:
        console.print(f"[dim][dry-run] Would publish {pkg.name} {tag} → {destination}[/dim]")
        console.print(f"  {len(pkg.rules)} rules, languages: {', '.join(pkg.languages) or 'any'}")
        return

    backend, path = get_backend(destination)
    with console.status(f"Publishing {pkg.name} {tag} → {destination}..."):
        url = backend.push(pkg, tag, token=token)

    console.print(f"[green]✓[/green] Published: [bold]{pkg.name}[/bold] {tag}")
    console.print(f"   URL: {url}")
    console.print(f"   Install: [cyan]koda rules install {url}[/cyan]")


# ── info ──────────────────────────────────────────────────────────────────────

@cmd_rules.command("info")
@click.argument("source")
@click.option("--token", "-t", default=None)
def rules_info(source, token):
    """Show details about an installed or remote rule package."""
    from koda.rule_registry import get_manager, get_backend

    mgr = get_manager()

    # Check if installed first
    installed = [p for p in mgr.list_installed() if p.source == source or p.name == source]
    if installed:
        pkg = installed[0]
    else:
        # Try to fetch from remote
        try:
            backend, path = get_backend(source)
            with console.status(f"Fetching info for {source}..."):
                pkg = backend.pull(path, token=token)
        except Exception as exc:
            console.print(f"[red]Could not fetch {source}: {exc}[/red]")
            raise SystemExit(1)

    console.print(f"\n[bold]{pkg.name}[/bold] {pkg.version}")
    if pkg.description:
        console.print(f"  {pkg.description}")
    console.print(f"  Author:    {pkg.author or 'unknown'}")
    console.print(f"  Homepage:  {pkg.homepage or 'n/a'}")
    console.print(f"  Languages: {', '.join(pkg.languages) or 'any'}")
    console.print(f"  Tags:      {', '.join(pkg.tags) or 'none'}")
    console.print(f"  Rules:     {len(pkg.rules)}")
    if pkg.rules:
        console.print("\n  [dim]Rules:[/dim]")
        for rule in pkg.rules[:10]:
            rule_id = rule.get("id", rule.get("path", "?"))
            console.print(f"    • {rule_id}")
        if len(pkg.rules) > 10:
            console.print(f"    ... and {len(pkg.rules)-10} more")

    if pkg.installed_at:
        console.print(f"\n  Installed: {pkg.installed_at[:10]}")
        console.print(f"  SHA256:    {pkg.sha256[:16]}...")

    # Show available versions
    try:
        backend, path = get_backend(pkg.source)
        versions = backend.list_versions(path, token=token)
        if versions:
            console.print(f"\n  Versions: {', '.join(versions[:5])}"
                          + (f" (+{len(versions)-5} more)" if len(versions) > 5 else ""))
    except Exception:
        log.debug("CLI rules error: %s", exc)


# ── lock ──────────────────────────────────────────────────────────────────────

@cmd_rules.command("lock")
def rules_lock():
    """Generate koda.rules.lock from installed packages (reproducible CI installs)."""
    from koda.rule_registry import get_manager
    lock = get_manager().generate_lock()
    n    = len(lock.get("packages", {}))
    console.print(f"[green]✓[/green] Lock file written: [cyan]koda.rules.lock[/cyan] ({n} packages)")
    console.print("  Commit this file. In CI: [cyan]koda rules install --lock[/cyan]")


# ── export ────────────────────────────────────────────────────────────────────

@cmd_rules.command("export")
@click.argument("source", required=False, default=".")
@click.option("--format", "-f", "fmt",
              type=click.Choice(["semgrep-yaml","koda-toml"]),
              default="semgrep-yaml")
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None)
def rules_export(source, fmt, output):
    """Export rule package to Semgrep YAML or koda TOML format."""
    import yaml as _yaml  # optional dep

    from koda.rule_registry import get_manager, get_backend

    installed = [p for p in get_manager().list_installed()
                 if p.source == source or p.name == source]
    if installed:
        pkg = installed[0]
    else:
        pkg_dir = Path(source)
        mf      = pkg_dir / "koda-rules.json"
        if mf.exists():
            from koda.rule_registry import RulePackage
            pkg = RulePackage.from_dict(json.loads(mf.read_text()))
            rules_dir = pkg_dir / "rules"
            if rules_dir.exists():
                pkg.rules = [{"path": str(f.relative_to(pkg_dir)), "content": f.read_text()}
                             for f in rules_dir.rglob("*.toml")]
        else:
            console.print(f"[red]Package not found: {source}[/red]")
            raise SystemExit(1)

    if fmt == "semgrep-yaml":
        # Convert koda TOML rules to Semgrep YAML format
        semgrep_rules = []
        for rule in pkg.rules:
            content = rule.get("content", "")
            # Parse basic fields from TOML content
            rule_id = next((l.split("=")[1].strip().strip('"') for l in content.splitlines()
                            if l.startswith("id")), "rule")
            message = next((l.split("=")[1].strip().strip('"') for l in content.splitlines()
                            if l.startswith("message")), "")
            pattern = next((l.split("=")[1].strip().strip('"') for l in content.splitlines()
                            if l.startswith("pattern")), "")
            semgrep_rules.append({
                "id": rule_id, "message": message,
                "severity": "WARNING", "languages": pkg.languages or ["python"],
                "pattern": pattern,
            })
        output_str = f"rules:\n"
        for r in semgrep_rules:
            output_str += f"  - id: {r['id']}\n"
            output_str += f"    message: {r['message']}\n"
            output_str += f"    languages: {r['languages']}\n"
            output_str += f"    severity: {r['severity']}\n"
            output_str += f"    patterns:\n"
            output_str += f"      - pattern: '{r['pattern']}'\n"
    else:
        # Export as koda TOML
        output_str = "\n".join(r.get("content", "") for r in pkg.rules)

    if output:
        output.write_text(output_str)
        console.print(f"[green]✓[/green] Exported {len(pkg.rules)} rules → {output}")
    else:
        console.print(output_str)