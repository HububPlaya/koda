# koda.toml Schema Reference

Complete reference for all configuration options in `koda.toml`.

## Validation

koda validates your configuration at startup. Invalid values produce actionable error messages.
Run `koda config validate` to check your config without running a review.

---

## [koda]

Core settings for the AI backend.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `backend` | string | `"anthropic"` | AI provider. One of: `anthropic`, `openai`, `ollama`, `harness` |
| `model` | string | `""` | Model name override. Empty = use provider default |
| `max_tokens` | integer | `2048` | Max tokens per AI response. Range: 100–100000 |

```toml
[koda]
backend    = "anthropic"
model      = "claude-sonnet-4-20250514"  # optional
max_tokens = 2048
```

---

## [review]

Controls which files are reviewed and how.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `extensions` | list[string] | `[".py"]` | File extensions to review. Must start with `.` |
| `ignore_paths` | list[string] | `[]` | Path prefixes to skip |
| `severity_threshold` | string | `"suggestion"` | Minimum severity. One of: `critical`, `warning`, `suggestion` |
| `ignore_rules` | dict | `{}` | Title substrings to suppress. Value is the reason |

```toml
[review]
extensions         = [".py", ".ts", ".go"]
ignore_paths       = ["vendor/", "node_modules/", "migrations/"]
severity_threshold = "warning"

[review.ignore_rules]
"Missing type annotation" = "Team uses runtime type checking"
"Function too long"       = "Legacy code — tracked separately"
```

---

## [models]

Per-path model routing. Route security-critical code to more powerful models.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `default` | string | `""` | Default model (falls back to [koda] model) |
| `review` | string | `""` | Model for code review |
| `profile` | string | `""` | Model for profiling suggestions |
| `docgen` | string | `""` | Model for docstring generation |

```toml
[models]
default = "claude-haiku-4-5-20251001"
review  = "claude-sonnet-4-20250514"

[[models.path_rules]]
pattern = "**/auth/**"
model   = "claude-opus-4-6"
reason  = "Security-critical — use most capable model"

[[models.path_rules]]
pattern = "**/tests/**"
model   = "claude-haiku-4-5-20251001"
reason  = "Test files need lighter review"
```

---

## [budget]

Spending caps. Hard limits are enforced before any AI call.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `daily_usd` | float | `0` | Hard daily spending cap in USD. 0 = no limit |
| `weekly_usd` | float | `0` | Hard weekly spending cap in USD |
| `per_run_usd` | float | `0` | Hard per-run cap in USD |
| `warn_at_pct` | integer | `80` | Warn when this % of daily budget is spent. Range: 0–100 |
| `track_actual` | bool | `true` | Track actual token usage from API responses |

```toml
[budget]
daily_usd    = 5.00
weekly_usd   = 20.00
per_run_usd  = 1.00
warn_at_pct  = 80
track_actual = true
```

---

## [cache]

Result caching configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable/disable caching |
| `dir` | string | `".koda_cache"` | Cache directory path |
| `ttl_hours` | integer | `24` | Cache TTL in hours. Must be ≥ 1 |

```toml
[cache]
enabled   = true
dir       = ".koda_cache"
ttl_hours = 24
```

---

## [sla]

SLA tracking for findings.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `critical_hours` | integer | `24` | SLA for critical findings in hours |
| `warning_hours` | integer | `168` | SLA for warning findings in hours (1 week) |
| `suggestion_days` | integer | `30` | SLA for suggestions in days |
| `alert_on_breach` | bool | `true` | Send webhook alert on SLA breach |

```toml
[sla]
critical_hours  = 24
warning_hours   = 168
suggestion_days = 30
alert_on_breach = true
```

---

## [severity_map]

Override AI severity judgments globally.

```toml
[severity_map]
"Function too long"      = "suggestion"   # downgrade
"SQL injection"          = "critical"     # always critical
"Missing type annotation" = "warning"     # upgrade
```

---

## [[rules.static]]

Custom static analysis rules (zero AI cost).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Rule identifier |
| `type` | string | yes | One of: `max_function_lines`, `max_file_lines`, `forbidden_import`, `regex`, `max_complexity` |
| `severity` | string | yes | One of: `critical`, `warning`, `suggestion` |

```toml
[[rules.static]]
name      = "no-print-statements"
type      = "regex"
pattern   = "^\\s*print\\("
severity  = "warning"
message   = "Use logging instead of print statements"

[[rules.static]]
name      = "function-too-long"
type      = "max_function_lines"
max       = 50
severity  = "warning"

[[rules.static]]
name      = "no-requests-direct"
type      = "forbidden_import"
module    = "requests"
severity  = "suggestion"
message   = "Use httpx instead (async-compatible)"
```

---

## [[rules.ai]]

Custom AI review rules injected into the system prompt.

```toml
[[rules.ai]]
name     = "no-http-timeout"
prompt   = "Flag any HTTP call that does not specify a timeout parameter"
severity = "warning"

[[rules.ai]]
name   = "require-error-logging"
prompt = "Flag functions that catch exceptions without logging them"
```

---

## [rules]

```toml
[rules]
disabled = ["function-too-long", "missing-type-annotation"]
```

---

## [aliases]

Command shortcuts.

```toml
[aliases]
pr    = "review --diff-only --since-ref main"
ci    = "review --changed-only --store --sarif koda.sarif"
quick = "review --backend ollama --no-cache"
sec   = "review --severity warning --sink webhook"
```

---

## [dashboard]

HTML report generation.

```toml
[dashboard]
output    = "koda_report.html"
auto_open = false
```

---

## Full example

```toml
[koda]
backend    = "anthropic"
model      = "claude-sonnet-4-20250514"
max_tokens = 2048

[review]
extensions         = [".py", ".ts", ".go", ".rs"]
ignore_paths       = ["vendor/", "node_modules/", "dist/", "migrations/"]
severity_threshold = "warning"

[review.ignore_rules]
"Missing type annotation" = "Gradual typing strategy"

[models]
default = "claude-haiku-4-5-20251001"
review  = "claude-sonnet-4-20250514"

[[models.path_rules]]
pattern = "**/auth/**"
model   = "claude-opus-4-6"
reason  = "Security-critical code"

[budget]
daily_usd   = 10.00
weekly_usd  = 40.00
per_run_usd = 2.00
warn_at_pct = 80

[cache]
enabled   = true
dir       = ".koda_cache"
ttl_hours = 24

[sla]
critical_hours  = 24
warning_hours   = 168
suggestion_days = 30
alert_on_breach = true

[severity_map]
"Function too long" = "suggestion"
"SQL injection"     = "critical"

[[rules.static]]
name     = "no-print"
type     = "regex"
pattern  = "^\\s*print\\("
severity = "suggestion"
message  = "Use logging instead of print"

[[rules.ai]]
name   = "require-timeout"
prompt = "Flag HTTP calls without explicit timeout parameter"

[aliases]
pr  = "review --diff-only --since-ref main"
ci  = "review --changed-only --store --sarif koda.sarif"

[dashboard]
output    = "koda_report.html"
auto_open = false
```
