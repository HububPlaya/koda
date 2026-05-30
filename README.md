# 🤖 koda

> An AI-powered developer toolkit you actually `pip install`.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**koda** brings Claude AI into your development workflow as a first-class tool — not a chatbot, a proper CLI and library that integrates with pytest, SQLAlchemy, and cProfile.

---

## Features

| Command | What it does |
|---|---|
| `koda review <path>` | AI code review with severity-ranked findings |
| `koda profile <script.py>` | Profile + AI optimisation suggestions |
| `koda queries <script.py>` | SQLAlchemy N+1 detection + slow query analysis |
| `pytest --koda-explain` | AI explanations for failing tests, inline |

---

## Installation

```bash
pip install koda
export ANTHROPIC_API_KEY=sk-...
```

---

## Usage

### Code Review

```bash
# Review a single file
koda review src/models.py

# Review an entire directory
koda review ./src --ext .py --ext .ts

# Export findings as JSON
koda review ./src --json-out findings.json
```

Output:
```
reviewing src/models.py …
┃ Sev       │ Line │ Title                    │ Detail
┃ critical  │  42  │ SQL injection risk        │ User input is interpolated …
┃ warning   │  87  │ Mutable default argument  │ def foo(items=[]) is …
┃ suggestion│  12  │ Consider a dataclass      │ This plain dict would …

Review Summary
  1 critical  2 warnings  1 suggestion  across 1 file(s)
```

---

### Test Failure Explanation

```bash
pytest --koda-explain
```

When a test fails, koda prints an AI explanation panel immediately:

```
╭─ koda · tests/test_auth.py::test_login_invalid_password ──────────────╮
│                                                                          │
│  Root Cause                                                              │
│  The password comparison uses == on a bcrypt hash instead of            │
│  bcrypt.checkpw(), which always returns False.                           │
│                                                                          │
│  Fix                                                                     │
│  Replace `stored == hashed` with `bcrypt.checkpw(password, stored)`.   │
│                                                                          │
│  Watch out for                                                           │
│  Timing attacks — always use a constant-time comparison for secrets.    │
╰──────────────────────────────────────────────────────────────────────────╯
```

---

### Profiling

```bash
# Profile a script
koda profile slow_script.py --top 20

# Profile with arguments
koda profile etl.py --args "--date 2024-01-01 --dry-run"
```

Or as a decorator:

```python
from koda.profiler import profile

@profile
def process_orders(orders):
    ...
```

---

### Query Analysis

```bash
koda queries my_orm_script.py --db-url postgresql://localhost/mydb --slow-ms 50
```

Or as a context manager:

```python
from koda.query_analyzer import analyze_queries

with analyze_queries(engine, slow_threshold_ms=50):
    users = session.query(User).all()
    for u in users:
        _ = u.posts  # N+1 detected and reported
```

Output:
```
⚠  Possible N+1 patterns detected:
  47×  SELECT * FROM posts WHERE user_id = ?

AI Recommendations
─────────────────
Use selectinload to fetch posts alongside users in 2 queries instead of 48:

    from sqlalchemy.orm import selectinload
    users = session.query(User).options(selectinload(User.posts)).all()
```

---

## Project Structure

```
koda/
├── src/koda/
│   ├── ai.py                    # Shared Anthropic client
│   ├── cli.py                   # Click CLI entrypoint
│   ├── reviewer/core.py         # Code review engine
│   ├── pytest_plugin/plugin.py  # pytest hooks
│   ├── profiler/core.py         # cProfile wrapper
│   └── query_analyzer/core.py  # SQLAlchemy event listener
├── tests/
│   └── test_finding_store_auth.py
├── pyproject.toml
└── README.md
```

---

## Development

```bash
git clone https://github.com/yourname/koda.git
cd koda
pip install -e ".[dev]"
pytest
```

---

## Requirements

- Python 3.10+
- `ANTHROPIC_API_KEY` environment variable

---

## License

MIT
