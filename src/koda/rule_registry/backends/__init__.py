"""Rule registry backends."""
from koda.rule_registry.backends.github import GitHubBackend  # noqa: F401
from koda.rule_registry.backends.gitlab import GitLabBackend  # noqa: F401
from koda.rule_registry.backends.s3     import S3Backend     # noqa: F401
from koda.rule_registry.backends.http   import HTTPBackend   # noqa: F401
from koda.rule_registry.backends.local  import LocalBackend  # noqa: F401