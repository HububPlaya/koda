# koda Plugin Development Guide

## Overview

koda plugins extend the toolkit with custom backends, sinks, and analysis rules.
Plugins are Python packages that install via pip and register via entry points.

## Plugin API Version

Every plugin must declare compatibility:

```python
# my_plugin/__init__.py
KODA_PLUGIN_API = "1.0"
```

Incompatible major versions are rejected at load time with a clear message.

## Types of plugins

### Backend plugin

Provides a new AI provider:

```python
# my_plugin/backend.py
class MyBackend:
    def ask(self, system: str, user: str, max_tokens: int = 2048) -> str:
        response = my_ai_api.complete(
            system=system, prompt=user, max_tokens=max_tokens
        )
        return response.text

def register():
    from koda.backends.registry import register as reg
    reg("myprovider", lambda: MyBackend())
```

### Sink plugin

Sends findings to a custom destination:

```python
# my_plugin/sink.py
def my_sink(results: dict, **kwargs) -> None:
    for filepath, findings in results.items():
        for f in findings:
            my_system.send(
                filepath=filepath,
                severity=f.severity,
                title=f.title,
            )

def register():
    from koda.sinks import register_sink
    register_sink("mysystem", my_sink)
```

### Static rule plugin

Adds zero-cost static analysis rules:

```python
# my_plugin/rules.py
from koda.rules import Rule, StaticFinding

class NoDirectDatabaseRule(Rule):
    name     = "no-direct-db"
    severity = "warning"
    
    def check(self, source: str, filepath: str) -> list[StaticFinding]:
        findings = []
        for i, line in enumerate(source.splitlines(), 1):
            if "sqlite3.connect(" in line or "psycopg2.connect(" in line:
                if "db_connection" not in line:
                    findings.append(StaticFinding(
                        line=i, title="Direct DB connection",
                        detail="Use the connection pool via get_db_connection()",
                    ))
        return findings

def register():
    from koda.rules import get_engine
    get_engine().register(NoDirectDatabaseRule())
```

## Packaging

```toml
# pyproject.toml
[project.entry-points."koda.plugins"]
my-backend = "my_plugin:register"

[project.entry-points."koda.sinks"]
mysystem = "my_plugin.sink:register"
```

## Testing your plugin

```python
# Use the harness backend so tests never hit real AI
from koda.context import AIContext

def test_my_rule():
    ctx = AIContext.harness(response="[]")
    with ctx:
        from my_plugin.rules import NoDirectDatabaseRule
        rule = NoDirectDatabaseRule()
        findings = rule.check("conn = sqlite3.connect('db.sqlite')", "x.py")
        assert len(findings) == 1
        assert findings[0].severity == "warning"
```

## Distribution

Publish to PyPI:
```bash
pip install build twine
python -m build
twine upload dist/*
```

Name your package `koda-plugin-<name>` for discoverability.
