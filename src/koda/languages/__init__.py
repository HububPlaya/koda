"""
koda.languages
───────────────
Language-specific system prompts and file type detection.
Each language family gets a tailored system prompt that understands
the idioms, footguns, and best practices specific to that language.
"""

from __future__ import annotations

from pathlib import Path

BASE_JSON_INSTRUCTION = """
Return ONLY a JSON array of findings. Each finding:
  {"severity": "critical"|"warning"|"suggestion", "line": int|null,
   "title": "short title max 8 words", "detail": "explanation + fix 2-4 sentences",
   "confidence": 0.0-1.0, "reasoning": "why this severity"}
No markdown fences. No preamble.
"""

PROMPTS: dict[str, str] = {
    'python': 'You are a senior Python engineer. Review for: mutable default arguments, missing type hints, bare except, N+1 queries, thread safety, SQL/command injection, path traversal, O(n^2) algorithms. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'typescript': 'You are a senior TypeScript engineer. Review for: any types, missing null checks, unhandled Promises, memory leaks, React missing deps, XSS via dangerouslySetInnerHTML, type assertions bypassing safety. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'javascript': 'You are a senior JavaScript engineer. Review for: async error handling, var scoping, Promise anti-patterns, prototype pollution, == vs ===, eval/innerHTML XSS. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'go': 'You are a senior Go engineer. Review for: goroutine leaks, channel deadlocks, ignored errors, defer in loops, race conditions, context not propagated, sync.Mutex copied by value. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'rust': 'You are a senior Rust engineer. Review for: unnecessary .clone(), .unwrap() in libraries, unsafe without invariants, integer overflow, missing #[must_use], MutexGuard across await. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'java': 'You are a senior Java engineer. Review for: NPE risks, equals/hashCode incomplete, resource leaks, thread safety, String concat in loops, swallowed exceptions, SQL injection, XXE. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'csharp': 'You are a senior C#/.NET engineer. Review for: async void, missing ConfigureAwait, sync-over-async deadlocks, IDisposable not disposed, LINQ N+1, swallowed exceptions, missing cancellation tokens. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'c': 'You are a senior C engineer. Review for: buffer overflows, memory leaks (malloc without free), null pointer dereference, integer overflow, format string vulns, use after free, double free, race conditions. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'cpp': 'You are a senior C++ engineer. Review for: all C issues plus missing smart pointers, slicing, missing virtual destructor, incorrect std::move, rule of five violations, unnecessary copies. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'ruby': 'You are a senior Ruby/Rails engineer. Review for: SQL injection via string interpolation, mass assignment, XSS, CSRF disabled, N+1 queries, insecure eval/send/constantize, unsafe Marshal.load, hardcoded secrets. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'swift': 'You are a senior Swift/iOS engineer. Review for: force unwrapping (!), retain cycles (missing [weak self]), main thread violations, force try (!), sensitive data in UserDefaults, hardcoded keys. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'kotlin': 'You are a senior Kotlin/Android engineer. Review for: GlobalScope misuse, blocking in coroutines, !! without justification, wrong scope, memory leaks from Activity context, main thread IO. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'sql': 'You are a database expert. Review for: SQL injection, missing indexes, SELECT *, N+1, missing transactions, non-sargable predicates, missing NOT NULL constraints, unbounded queries. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'shell': 'You are a senior DevOps engineer. Review for: unquoted variables, missing set -euo pipefail, parsing ls output, temp file races, missing error handling, sudo without validation, command injection. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'dockerfile': 'You are a container security expert. Review for: running as root, :latest tags, secrets in ENV/ARG, missing HEALTHCHECK, no multi-stage build, ADD vs COPY misuse. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'terraform': 'You are a cloud security expert. Review for: overly permissive IAM, public storage, security groups open to 0.0.0.0/0, hardcoded credentials, missing encryption, missing tags. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
    'yaml': 'You are a DevOps engineer. Review Kubernetes/CI config for: root containers, missing resource limits, missing probes, permissive RBAC, secrets in ConfigMaps, :latest tags, deprecated APIs. Return ONLY a JSON array: [{"severity":"critical|warning|suggestion","line":null,"title":"short","detail":"explanation"}]. No markdown.',
}


# File extension → language key
EXTENSION_MAP: dict[str, str] = {
    ".py":    "python",
    ".pyi":   "python",
    ".ts":    "typescript",
    ".tsx":   "typescript",
    ".js":    "javascript",
    ".jsx":   "javascript",
    ".mjs":   "javascript",
    ".go":    "go",
    ".rs":    "rust",
    ".java":  "java",
    ".kt":    "kotlin",
    ".kts":   "kotlin",
    ".cs":    "csharp",
    ".c":     "c",
    ".h":     "c",
    ".cpp":   "cpp",
    ".cc":    "cpp",
    ".cxx":   "cpp",
    ".hpp":   "cpp",
    ".rb":    "ruby",
    ".rake":  "ruby",
    ".swift": "swift",
    ".sql":   "sql",
    ".sh":    "shell",
    ".bash":  "shell",
    ".zsh":   "shell",
    ".fish":  "shell",
    ".tf":    "terraform",
    ".tfvars":"terraform",
    ".yaml":  "yaml",
    ".yml":   "yaml",
}

# Filename patterns → language
FILENAME_MAP: dict[str, str] = {
    "Dockerfile": "dockerfile",
    "Makefile":   "shell",
}


def detect_language(path: Path) -> str:
    """Detect the language/type for a file. Returns 'unknown' if not recognized."""
    name = path.name
    if name in FILENAME_MAP:
        return FILENAME_MAP[name]
    if name.startswith("Dockerfile"):
        return "dockerfile"
    return EXTENSION_MAP.get(path.suffix.lower(), "unknown")


def get_system_prompt(path: Path, extra_rules: str = "") -> str:
    """
    Return the language-specific system prompt for a file.
    Falls back to the generic review prompt if language not recognized.
    """
    lang = detect_language(path)
    base = PROMPTS.get(lang, _generic_prompt())
    if extra_rules:
        base += f"\n\nAdditional team rules:\n{extra_rules}"
    return base


def _generic_prompt() -> str:
    return f"""You are a senior software engineer performing a thorough code review.
Analyse the file for bugs, security issues, performance problems, and maintainability concerns.
Be specific and actionable.
{BASE_JSON_INSTRUCTION}"""


def supported_languages() -> list[str]:
    return sorted(set(EXTENSION_MAP.values()) | set(FILENAME_MAP.values()))


# ── GitHub Actions workflow security ─────────────────────────────────────────

GITHUB_ACTIONS_PROMPT = """You are a GitHub Actions security expert.
Review this workflow file for supply chain attacks, privilege escalation, and misconfigurations:

CRITICAL issues to find:
- Unpinned third-party actions (uses: actions/checkout@v3 instead of @sha)
- Actions with excessive permissions (permissions: write-all)
- Secrets exposed in logs (echo ${{ secrets.TOKEN }} or run: env)
- pull_request_target with checkout of PR code (PWND vector)
- Script injection via ${{ github.event.pull_request.title }} in run: steps
- Unvalidated inputs from untrusted sources (issue titles, PR descriptions)
- Self-hosted runners executing untrusted PR code
- Missing environment protection rules for production deployments
- Workflow trigger on push without branch filter
- GITHUB_TOKEN with write permissions passed to external actions

WARNING issues:
- Actions pinned to branch/tag instead of commit SHA
- Missing permissions: {} (should be read-only by default)
- Deprecated actions (set-output, save-state)
- Secrets in environment variables that could leak
- Missing timeout-minutes on long-running jobs
- workflow_dispatch with unvalidated string inputs

Return JSON: [{"severity":"critical"|"warning"|"suggestion","line":N,"title":"...","detail":"..."}]
"""

# ── Helm chart security ───────────────────────────────────────────────────────

HELM_PROMPT = """You are a Kubernetes and Helm security expert.
Review this Helm chart template/values for security misconfigurations:

CRITICAL issues:
- Containers running as root (securityContext.runAsUser: 0 or missing)
- Privileged containers (securityContext.privileged: true)
- hostNetwork: true or hostPID: true on pods
- Missing resource limits (resources.limits.cpu/memory) — enables DoS
- Secrets in values.yaml in plaintext (not using secretKeyRef)
- Images without digest pinning (image: nginx:latest or nginx:1.25)
- Services of type LoadBalancer or NodePort exposing internal services
- Missing network policies (any pod can reach any other)
- RBAC: ClusterRole with wildcard permissions (*) 
- Missing readOnly root filesystem

WARNING issues:
- Missing liveness/readiness probes
- Missing securityContext.allowPrivilegeEscalation: false
- Missing securityContext.runAsNonRoot: true
- ServiceAccount with automountServiceAccountToken: true
- Images from untrusted registries
- Missing pod disruption budgets for critical services

Return JSON: [{"severity":"critical"|"warning"|"suggestion","line":N,"title":"...","detail":"..."}]
"""

# ── Bicep (Azure IaC) ─────────────────────────────────────────────────────────

BICEP_PROMPT = """You are an Azure Bicep and ARM security expert.
Review this Bicep file for security misconfigurations and Azure best practices:

CRITICAL issues:
- Storage accounts with publicAccess: 'Blob' or 'Container'
- Key Vaults without soft-delete or purge protection enabled
- SQL servers/databases with public network access allowed
- Missing encryption at rest (encryption not configured)
- Service principals with Owner or Contributor on subscription scope
- NSG rules allowing 0.0.0.0/0 on sensitive ports (22, 3389, 1433)
- Secrets/passwords hardcoded in parameters with no secureString type
- Missing audit logging on databases and key vaults
- Functions/App Services without HTTPS-only enabled
- Missing managed identity (using connection strings instead)

WARNING issues:
- No diagnostic settings (logging) configured
- Missing tags for cost management
- Resources in wrong tier for production (Basic vs Standard)
- Missing private endpoints for PaaS services
- TLS minimum version below 1.2

Return JSON: [{"severity":"critical"|"warning"|"suggestion","line":N,"title":"...","detail":"..."}]
"""

# ── AWS CDK ───────────────────────────────────────────────────────────────────

CDK_PROMPT = """You are an AWS CDK and cloud security expert.
Review this CDK code for security misconfigurations and AWS best practices:

CRITICAL issues:
- S3 buckets with publicReadAccess: true or without blockPublicAccess
- IAM roles/policies with Action: '*' or Resource: '*'
- Security groups with CidrIp: '0.0.0.0/0' on sensitive ports
- RDS instances without storageEncrypted: true
- Lambda functions with overly broad IAM permissions
- Secrets in environment variables (use Secrets Manager instead)
- CloudFront distributions without WAF
- API Gateways without authentication/authorizer
- Missing VPC for data-tier resources
- KMS keys without key rotation enabled

WARNING issues:
- Missing deletion protection on databases and clusters
- No CloudTrail logging configured
- Missing CloudWatch alarms for critical metrics
- Resources with default tags (no team/cost-center tags)
- Lambda functions without reserved concurrency
- Missing backup policies on stateful resources

Return JSON: [{"severity":"critical"|"warning"|"suggestion","line":N,"title":"...","detail":"..."}]
"""

# ── Pulumi ────────────────────────────────────────────────────────────────────

PULUMI_PROMPT = """You are a Pulumi and cloud infrastructure security expert.
Review this Pulumi program for security misconfigurations across any cloud provider:

CRITICAL issues:
- Public storage with no access controls
- IAM/RBAC with wildcard permissions (*/admin/Owner)
- Hardcoded secrets or passwords (use pulumi.secret() or config.requireSecret())
- Network rules allowing inbound from 0.0.0.0/0 on privileged ports
- Encryption disabled on storage, databases, or disks
- Resources with no authentication requirement
- Sensitive outputs not marked as secret (pulumi.export with credentials)
- Stack outputs containing raw secrets

WARNING issues:
- Missing resource dependencies (could cause race conditions)
- No resource protection (protect: true) on production resources
- Resources missing tags/labels for cost attribution
- No state locking configured for team usage

Return JSON: [{"severity":"critical"|"warning"|"suggestion","line":N,"title":"...","detail":"..."}]
"""


# ── Extension map ─────────────────────────────────────────────────────────────

_EXTRA_PROMPTS: dict[str, str] = {
    ".github/workflows": GITHUB_ACTIONS_PROMPT,
    "github_actions":    GITHUB_ACTIONS_PROMPT,
    "helm":              HELM_PROMPT,
    ".yaml.helm":        HELM_PROMPT,
    "bicep":             BICEP_PROMPT,
    ".bicep":            BICEP_PROMPT,
    "cdk":               CDK_PROMPT,
    "pulumi":            PULUMI_PROMPT,
}