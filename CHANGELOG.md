# Changelog

All notable changes to koda are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
koda uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Prompt injection defense with source sanitization and hardened system prompts
- `koda doctor` diagnostic command
- `koda upgrade` command
- First-run experience with guided setup
- Org-level config inheritance (system → user → org → project)
- `koda chat --resume` session persistence
- GitLab CI template (`.gitlab-ci.yml`)
- Jenkins pipeline (`Jenkinsfile`)
- Proper pre-commit hook registry (`.pre-commit-hooks.yaml`)
- Plugin API version checking
- `koda review --dry-run` and `--debug-prompt` flags
- Dependabot configuration (`.github/dependabot.yml`)
- Release pipeline with SBOM generation (`.github/workflows/release.yml`)

### Fixed
- Global `_backend` race condition in concurrent API requests (replaced with AIContext contextvars)
- SQLite WAL mode now actually enabled at connection init
- `compare_runs` now uses fingerprints instead of (filepath, title) tuples
- XSS in HTML dashboard — all user content now HTML-escaped
- `parallel_ask` now works inside existing event loops (FastAPI, Jupyter)
- `review_streaming()` now iterates lazily in API stream endpoint
- Cache key now includes rule engine state + severity map hash
- Multirepo thread safety — each thread now uses isolated AIContext
- `koda fix` path validation against workspace root

### Security
- Prompt injection defense: source code sanitized before sending to AI
- Hardened system prompts instruct model to treat source as untrusted data
- Response validation rejects suspiciously clean responses on flagged files
- Path traversal prevention in API server and autofix

## [0.1.0] - 2026-01-01

### Added
- Initial release
- AI code review (Python, TypeScript, JavaScript, Go, Rust, Java, SQL, Shell, Dockerfile, Terraform, YAML)
- Secrets detection engine (22 rules, zero AI cost)
- IaC review (Terraform, Dockerfile, Kubernetes, GitHub Actions)
- Dependency vulnerability scanning (OSV database)
- FastAPI REST server with authentication and rate limiting
- Python SDK (`koda.sdk.koda`)
- VS Code extension
- GitHub App webhook server
- Docker + docker-compose deployment
- SQLite/PostgreSQL/BigQuery storage backends
- Local/Redis/S3 cache backends
- SARIF, HTML, JSON, CSV, Excel exports
- Jira, Linear, GitHub Issues integration
- Slack, Teams, Discord, Email, SMS notifications
- OpenTelemetry tracing + Sentry integration
- Pluggable secrets managers (AWS, GCP, Azure, Vault, 1Password, Doppler)
- Budget tracking with hard caps
- SLA tracking with breach alerts
- Multi-repo parallel scanning
- Scheduled reviews
- Auto-fix with backup/rollback
- Finding severity appeals
- `.kodaignore` per-location suppression
- `# koda-ignore` inline suppression
- Shell completion (bash, zsh, fish)
- Coverage.py integration
- Interactive chat mode
- A/B prompt testing

[Unreleased]: https://github.com/yourname/koda/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yourname/koda/releases/tag/v0.1.0
