# koda Architecture

A technical overview of how koda is structured, how data flows through the system, and why key design decisions were made.

---

## High-level overview

```
                    ┌─────────────────────────────────────────────┐
                    │                  koda                       │
                    │                                              │
  User ──────────▶  │  CLI (Click)  ──▶  Core Library  ──▶  AI   │
                    │  REST API          reviewer         backend  │
                    │  Python SDK        store                     │
                    │                    cache                     │
                    └─────────────────────────────────────────────┘
```

koda has three entry points that all use the same underlying library:

- **CLI** (`koda review src/`) — 54 commands built with Click
- **REST API** (`koda api serve`) — 29+ FastAPI endpoints
- **Python SDK** (`with koda() as d: d.review("src/")`) — context manager

All three call the same `koda.reviewer.core.review()` function, use the same store, cache, and AI backends.

---

## Module map

```
src/koda/
├── __init__.py             # 47 public exports — the library surface
├── __main__.py             # enables python -m koda
│
├── reviewer/
│   ├── core.py             # Backward-compat facade (re-exports all below)
│   ├── source.py           # SourceFile, load_source(), binary detection
│   ├── static.py           # run_static_analysis(), linters, Semgrep
│   ├── prompt.py           # build_prompt(), feedback injection, cache I/O
│   ├── ai_call.py          # call_ai(), parse_ai_response(), retry logic
│   ├── filters.py          # run_filter_pipeline(), # koda-ignore, dedup
│   └── pipeline.py         # review_file(), review(), streaming, rendering
│
├── finding.py              # Finding dataclass + severity tiers
├── ai.py                   # AI backend abstraction layer
├── cache_v2/               # Multi-backend smart cache (local/redis/s3)
├── store/
│   ├── __init__.py         # Store class, get_store(), register_backend()
│   └── backends.py         # SQLiteBackend, PostgreSQLBackend, BigQueryBackend
├── audit.py                # Append-only audit log
│
├── backends/               # AI provider implementations
│   ├── base.py             # BackendError, BackendBase protocol
│   ├── anthropic.py        # Claude via Anthropic API
│   ├── openai.py           # GPT-4 etc via OpenAI API
│   ├── ollama.py           # Local models via Ollama
│   └── harness.py          # Deterministic test backend
│
├── security.py             # Input validation, secret scrubbing, HMAC
├── prompt_safety.py        # 3-layer prompt injection defense
├── compliance.py           # OWASP/CWE/NIST mapping
├── gates.py                # Review gates (block merge on findings)
│
├── autofix.py              # Apply AI-generated fixes
├── fix_pr.py               # Open GitHub PRs with fixes
├── github_pr/              # GitHub API integration
├── sinks/                  # Output sinks (Slack, Kafka, Webhook, SARIF)
├── notifications/
│   ├── __init__.py         # Facade + shared helpers (_sev, _counts, _post)
│   ├── channels.py         # Teams, Discord, Email, SMS, GitLab, Bitbucket
│   ├── alerting.py         # PagerDuty, OpsGenie
│   └── regression.py       # check_for_regressions()
│
├── rule_registry/
│   ├── __init__.py         # Facade re-exporting everything
│   ├── base.py             # RulePackage, SearchResult, RuleRegistryBackend ABC
│   ├── registry.py         # _BACKENDS, register_backend(), get_backend()
│   ├── manager.py          # RulePackageManager (install/upgrade/remove/list/lock)
│   ├── helpers.py          # init_package(), get_manager()
│   ├── fixtures.py         # .koda-test.toml format, test runner
│   └── backends/           # github, gitlab, s3, http, local
├── rules_lab/              # Semgrep rule authoring UI backend
│
├── metrics_analysis.py     # Code quality metrics (complexity, churn)
├── coverage_integration.py # Coverage gate + test coverage awareness
├── workspace_context.py    # Cross-file import graph for context
├── tech_debt.py            # Tech debt dollar estimation
├── sla.py                  # SLA tracking per finding
│
├── cli/                    # Click command groups
│   ├── main.py             # Root group, lazy imports
│   ├── review.py           # koda review
│   ├── rules.py            # koda rules (registry commands)
│   ├── store.py            # koda store, worst-files, compare
│   ├── system.py           # koda doctor, metrics, compliance, budget
│   ├── fix.py              # koda fix
│   └── ...
│
├── api/
│   └── __init__.py         # FastAPI app with all 29+ endpoints
│
└── sdk/
    └── __init__.py         # koda context manager class
```

---

## The review pipeline

`review()` in `reviewer/core.py` is the heart of koda. Every source file goes through 9 stages:

```
File path
    │
    ▼
1. load_source()
   Read file, detect binary files (null bytes → skip),
   return SourceFile(path, source, lines, language)
    │
    ▼
2. run_static_analysis()
   Run linters (ruff, eslint, golangci, etc.) and Semgrep.
   Semgrep runs ONCE per review() call on the whole directory,
   not once per file — avoids 5s startup cost × N files.
   Returns StaticAnalysisResult(linter_findings, semgrep_findings)
    │
    ▼
3. build_prompt()
   Construct system prompt (language-specific + prompt injection defense)
   + user prompt (file content + static analysis hints).
   Returns (system_prompt, user_prompt, static_hints)
    │
    ▼
4. call_ai()          [skipped if KODA_NO_AI=1]
   Send to AI backend with retry logic and rate limiting.
   Rate limiter is a global token bucket shared across all workers.
   Returns raw JSON string.
    │
    ▼
5. parse_ai_response()
   Parse JSON array from AI. Handles: truncated responses,
   garbage output, non-array responses, missing fields.
   Returns list[dict] with severity/line/title/detail.
    │
    ▼
6. validate_response()
   Prompt injection check on AI output.
   Rejects responses that try to hijack review results.
    │
    ▼
7. run_filter_pipeline()
   Apply ignore rules (.kodaignore, koda.toml ignores).
   Apply severity threshold (skip below threshold).
   Deduplicate by fingerprint (SHA256 of title+line+filepath).
   Returns list[Finding]
    │
    ▼
8. Finding construction
   Create Finding(severity, line, title, detail, fingerprint, filepath)
   fingerprint = SHA256(title + str(line) + filepath)
   Immutable (frozen dataclass).
    │
    ▼
9. store.record_run()  [if --store flag]
   Write findings to SQLite with WAL mode.
   Single-writer lock (threading.Lock) prevents concurrent corruption.
   Update lock file if rule packages installed.
```

The pipeline runs in parallel across files via `asyncio.gather()` with a semaphore limiting concurrency to `--parallel` (default 4).

---

## Data model

### Finding

```python
@dataclass(frozen=True)
class Finding:
    severity:    Literal["critical", "hotspot", "warning", "suggestion"]
    line:        int | None
    title:       str          # max ~8 words
    detail:      str          # 2-4 sentences: what + why + fix
    fingerprint: str          # SHA256 for deduplication
    filepath:    str | None
    confidence:  float        # 0.0–1.0 from AI
    reasoning:   str          # AI's explanation of severity choice
```

**Severity tiers** (highest → lowest):
- `critical` — block CI, page on-call
- `hotspot` — security-sensitive, needs human review (SonarCloud-style)
- `warning` — fix before release
- `suggestion` — improvement, not blocking

### Store schema (SQLite)

```sql
runs (
    id          INTEGER PRIMARY KEY,
    ts          TEXT,       -- ISO 8601 timestamp
    git_ref     TEXT,       -- commit SHA
    path        TEXT,       -- reviewed path
    n_critical  INTEGER,
    n_warning   INTEGER,
    n_suggestion INTEGER
)

findings (
    id          INTEGER PRIMARY KEY,
    run_id      INTEGER REFERENCES runs(id),
    filepath    TEXT,
    severity    TEXT,
    line        INTEGER,
    title       TEXT,
    detail      TEXT,
    fingerprint TEXT
)

-- Indexes: run_id, severity, filepath, fingerprint,
--          (filepath, severity) composite, (run_id, severity) composite
```

WAL mode + `busy_timeout=30000` + `threading.Lock` for concurrent safety.

---

## AI backend abstraction

All AI backends implement the same interface:

```python
class BackendBase:
    def ask(self, system: str, user: str, timeout: int = 60) -> str: ...
```

The active backend is a module-level singleton in `koda.ai`:

```python
# Set at startup from config/env
set_backend(AnthropicBackend(model="claude-sonnet-4-5"))

# Used by call_ai() in the review pipeline
backend = get_backend()
response = backend.ask(system_prompt, user_prompt)
```

**Rate limiting** is a global token bucket in `koda.rate_limiter`. All parallel workers share a single limiter, preventing API rate limit errors when reviewing large repos.

---

## Cache design

`SmartCache` in `koda.cache_v2` caches AI responses by content hash:

```
cache_key = SHA256(file_content + model_name)
```

Same file reviewed twice (unchanged) → returns cached result, zero AI cost.

**Backends:** `LocalBackend` (default, filesystem), `RedisBackend`, `S3Backend`.

**Atomic writes:** `LocalBackend` uses `os.replace()` (atomic rename) to prevent concurrent-write corruption from parallel workers.

**TTL:** 7 days default. Configurable per-backend.

---

## Rule registry backends

All five backends implement `RuleRegistryBackend`:

```python
class RuleRegistryBackend(ABC):
    def push(self, package, version, token=None) -> str: ...
    def pull(self, source, version=None, token=None) -> RulePackage: ...
    def search(self, query, token=None) -> list[SearchResult]: ...
    def list_versions(self, source, token=None) -> list[str]: ...
```

Custom backends register with `register_backend("scheme", MyBackend)` and are immediately available as `koda rules install scheme://path`.

---

## Security model

### Input trust levels
- **Source code:** UNTRUSTED. Never executed. Sent as text to AI.
- **Config files (koda.toml):** TRUSTED (written by the developer).
- **AI responses:** SEMI-TRUSTED. Validated by `validate_response()` before use.
- **Rule packages:** SEMI-TRUSTED. SHA256-verified against lock file.
- **API requests:** UNTRUSTED. Rate-limited, authenticated, size-limited.

### Defenses in place
- Prompt injection: 3-layer defense in `prompt_safety.py`
- Webhook verification: HMAC-SHA256 with `hmac.compare_digest` (constant-time)
- API auth: `X-API-Key` with constant-time comparison
- API rate limiting: per-IP token bucket (60 req/min default)
- API request IDs: `X-Request-ID` for log correlation
- Secret scrubbing: `scrub_secrets()` strips credentials from exceptions/logs
- Cache poisoning: `validate_cached_findings()` checks cached data integrity
- Atomic cache writes: `os.replace()` prevents torn reads
- SQLite safety: WAL + `busy_timeout` + write mutex

---

## Key design decisions

**Why SQLite for the store?**
Zero infrastructure — teams can start using koda without running a database. SQLite in WAL mode handles read-heavy workloads well. The store grows to ~20MB for 100k findings. For larger teams, the store backend is pluggable (PostgreSQL backend exists).

**Why file-per-entry for the cache instead of SQLite?**
Each cache entry is a large JSON blob (AI response). SQLite's page size makes large blob storage inefficient. File-per-entry gives atomic writes via `os.replace()` and easy TTL management (mtime check). Redis backend is available for teams that need shared cache across CI workers.

**Why async for the review loop but sync for individual file review?**
`review_file()` is synchronous because the AI call is blocking I/O (HTTP request). We use `asyncio.get_event_loop().run_in_executor()` to run it in a thread pool. This gives true parallelism without blocking the event loop, and works correctly with Python's GIL since the bottleneck is network I/O.

**Why per-file review instead of whole-repo review?**
Context window limits make whole-repo review impractical for large codebases. Per-file with cross-file context (via `workspace_context.py` import graph) gives a good balance. The `--context-aware` flag adds signatures of imported modules to the prompt.

**Why frozen dataclasses for Finding?**
Findings are immutable once created — they represent a point-in-time observation. Frozen dataclasses prevent accidental mutation, are hashable (usable in sets for deduplication), and make the codebase easier to reason about. The fingerprint is computed at construction time.

**Why Click over argparse/typer?**
Click's command group system maps cleanly to `koda rules install`, `koda rules search`, etc. Lazy imports (each command group imports its module only when invoked) keeps CLI startup under 150ms despite 54 commands.

---

## Adding a new command

1. Add the function to the appropriate `cli/*.py` file
2. Decorate with `@main.command("name")` or `@cmd_group.command("name")`
3. The CLI router picks it up automatically (lazy import via `main.py`)

## Adding a new AI backend

1. Create `src/koda/backends/mybackend.py` implementing `BackendBase`
2. Add to `koda/backends/__init__.py`
3. Register in `koda/config/__init__.py` backend map
4. Test with `HarnessBackend` as a reference implementation

## Adding a rule registry backend

1. Subclass `koda.rule_registry.RuleRegistryBackend`
2. Implement `push`, `pull`, `search`, `list_versions`
3. Call `register_backend("myscheme", MyBackend)` at import time
4. Users install with `koda rules install myscheme://path`


## Feedback learning loop (`learn.py`)

```
Developer suppresses finding (# koda-ignore)
    │
    ▼
audit.record_suppression()      ← stores who, what, when, why
    │
    ▼
learn.get_learned_ignores()     ← counts per-title suppressions
    │                             (threshold: 3+ = inject into prompt)
    ▼
build_feedback_block()          ← formats: "Do NOT flag: X (5×), Y (8×)"
    │
    ▼
build_prompt() injects it       ← model sees it BEFORE reviewing
    │
    ▼
AI review call                  ← model avoids flagging learned patterns
    │
    ▼
koda learn --apply             ← if 10+ suppressions, promote to .kodaignore
```

**Thresholds** (configurable via env vars):
- `KODA_LEARN_THRESHOLD=3` — suppressions before prompt injection
- `KODA_LEARN_AUTO_THRESHOLD=10` — suppressions before auto-ignore promotion
- `KODA_LEARN_DAYS=90` — lookback window

