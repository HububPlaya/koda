# koda Migration Guide

How to upgrade koda between versions, and how to migrate from other tools.

---

## Upgrading koda

### v0.1.x → v0.2.x

```bash
pip install --upgrade koda
koda doctor   # verify setup after upgrade
```

**Breaking changes:**
- `from koda.reviewer.core import review` → now also available as `from koda import review`
- `Finding.severity` is now validated against `VALID_SEVERITIES` which includes `"hotspot"` (new tier)
- Store SQLite schema has new indexes — run `koda store vacuum` once after upgrading to rebuild
- `koda.cache_v2.LocalBackend.set()` now uses atomic writes — cache entries from older versions are still readable

**New in this release:**
- `from koda import ...` — top-level imports now work (38 public names exported)
- `koda rules` — enterprise rule registry with GitHub, GitLab, S3, HTTP backends
- `koda serve` → `/rules-lab` — Semgrep rule authoring UI
- `koda metrics` — code quality metrics (complexity, duplication, churn)
- `koda coverage-gate` — coverage quality gate
- `koda compliance` — OWASP/CWE/NIST compliance mapping
- `hotspot` severity tier — between `warning` and `critical`
- API: 12 new endpoints including `/ask`, `/vuln`, `/licenses`, `/audit`, `/batch`
- SDK: 13 new methods on `koda` class

---

## Migrating from other tools

### From Semgrep Cloud

koda uses Semgrep as a component, so your existing rules work.

```bash
# 1. Export your Semgrep rules
semgrep --config your-policy.yaml --json > semgrep-rules.json

# 2. Create a koda rule package from them
koda rules init my-semgrep-rules
# Copy your .yaml rule files into my-semgrep-rules/rules/

# 3. Test them
koda rules validate my-semgrep-rules/
koda rules test my-semgrep-rules/

# 4. Publish to your team's registry
koda rules publish github:myorg/my-semgrep-rules --version v1.0.0

# 5. Install everywhere
koda rules install github:myorg/my-semgrep-rules
```

Your existing Semgrep suppressions (`# nosemgrep`) work automatically — koda
reads them and suppresses findings.

**What koda adds on top of Semgrep:**
- AI-powered review that catches semantic bugs Semgrep patterns can't express
- PR comments, GitHub Checks, Slack notifications
- Finding store with trend analysis and tech debt estimation
- Rules Lab UI for authoring and testing rules visually

---

### From SonarCloud / SonarQube

```bash
# 1. Export existing issues (requires SonarCloud API token)
curl "https://sonarcloud.io/api/issues/search?projectKey=MY_PROJECT" \
  -H "Authorization: Bearer $SONAR_TOKEN" > sonar-issues.json

# 2. Run koda review on the same codebase
koda review src/ --sarif koda.sarif

# 3. Compare: koda findings vs SonarCloud findings
# Both produce SARIF — upload both to GitHub Security tab to compare

# 4. Map SonarCloud rules to koda rules
# SonarCloud "java:S2077" (SQL injection) → koda finds this via AI + Semgrep rules

# 5. Set up the same quality gate
# SonarCloud quality gate: coverage >= 80%, no new bugs
koda coverage-gate coverage.xml --threshold 80
koda review src/ --fail-on-criticals
```

**Quality gate equivalents:**

| SonarCloud            | koda equivalent                          |
|-----------------------|-------------------------------------------|
| New Bugs = 0          | `koda review --fail-on-criticals`        |
| New Vulnerabilities=0 | `koda review --fail-on-criticals`        |
| Coverage >= 80%       | `koda coverage-gate --threshold 80`      |
| Security Hotspots     | `hotspot` severity tier (new in v0.2)     |
| Quality Gate block    | `koda review --gates` (path-based)       |

---

### From Snyk Code

```bash
# 1. Run koda instead of Snyk Code
koda review src/ --sarif koda.sarif

# 2. Run Snyk for dependency scanning (koda does this too)
koda vuln .                    # uses OSV database (free)
# or keep Snyk for deps, use koda for code

# 3. Map Snyk rules to koda compliance framework
koda compliance src/           # shows CWE/OWASP mapping

# 4. Set up Snyk-equivalent CI
# Snyk: snyk code test --severity-threshold=high
# koda: koda review src/ --fail-on-criticals
```

---

### From GitHub CodeQL

koda and CodeQL are complementary — CodeQL uses semantic analysis (data flow),
koda uses AI + pattern matching. Use both for best coverage.

```yaml
# .github/workflows/koda.yml
- name: Run koda (AI review + quick patterns)
  run: koda review --changed-only --sarif koda.sarif

- name: Upload koda SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: koda.sarif
    category: koda

# CodeQL runs separately in its own workflow
```

Both SARIF files appear in GitHub Security → Code Scanning.

---

### From manual code review

```bash
# 1. Run koda on your codebase to get a baseline
koda review src/ --store --json-out baseline.json

# 2. See the tech debt estimate
koda tech-debt

# 3. Set up pre-commit hooks
# .pre-commit-config.yaml:
# - repo: local
#   hooks:
#     - id: koda-secrets
#       name: koda secrets scan
#       entry: koda secrets
#       language: system
#       pass_filenames: false

# 4. Set up PR review
# Add koda.yml GitHub Actions workflow
# Findings appear as PR comments + GitHub Check

# 5. Track progress over time
koda store  # shows trend data
```

---

## Store and data migration

### Moving the store to a different location

```bash
# Default: .koda_store/koda.db in the current directory
# Change with:
export KODA_STORE_PATH=/shared/team/koda-store

# Or in koda.toml:
[store]
path = "/shared/team/koda-store"
```

### Exporting store data

```bash
# CSV export
koda export --format csv > findings.csv

# JSON export
koda export --format json > findings.json

# GDPR export for a specific user
koda export-user --email alice@company.com --out alice-data.json
```

### Clearing stale data

```bash
# Remove findings older than 90 days
koda store vacuum --days 90

# Remove everything (fresh start)
koda store-clear --confirm
```

---

## Configuration migration

### koda.toml reference

```toml
[koda]
backend   = "anthropic"          # anthropic | openai | ollama | harness
model     = "claude-3-5-sonnet"  # model name
threshold = "warning"            # minimum severity: critical | warning | suggestion

[review]
parallel     = 4                 # parallel workers
extensions   = [".py", ".js"]    # files to review (default: all supported)
changed_only = false             # review only changed files

[cache]
ttl_hours = 168                  # cache TTL (1 week default)
backend   = "local"              # local | redis | s3

[budget]
daily_usd   = 10.0               # daily spend limit
per_run_usd = 1.0                # per-run limit
warn_at_pct = 80                 # warn at 80% of budget

[sla]
critical_hours = 24              # fix criticals within 24h
warning_days   = 7               # fix warnings within 7 days

[[gates]]
name     = "payments security"
paths    = ["src/payments/", "src/billing/"]
severity = "critical"
action   = "block"

[[rules]]
# Local rules (in addition to installed packages)
id       = "no-print-in-prod"
message  = "print() in library code — use logging"
severity = "warning"
languages = ["python"]
[rules.match]
pattern = "print($X)"
```

---

## Getting help

```bash
koda doctor          # diagnose setup issues
koda --help          # list all commands
koda COMMAND --help  # help for a specific command
```
