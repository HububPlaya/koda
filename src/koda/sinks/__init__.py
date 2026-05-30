"""
koda.sinks
───────────
Output sinks — where koda sends findings after a review run.

Built-in sinks
--------------
sarif       SARIF 2.1.0 file (GitHub PR annotations, VS Code, SonarQube)
webhook     HTTP POST to any URL (Slack, PagerDuty, Jira, custom)
sonarqube   SonarQube generic issue import + sonar-scanner integration
datadog     Datadog custom metrics + event stream
grafana     Grafana Cloud annotations + remote_write metrics

Adding a custom sink
--------------------
    from koda.sinks import register_sink

    def my_sink(results, **kwargs):
        # results: dict[str, list[Finding]]
        for filepath, findings in results.items():
            ...

    register_sink("jira", my_sink)

Then use: koda review ./src --sink jira

Or register via entry-point in your pyproject.toml:
    [project.entry-points."koda.sinks"]
    jira = "my_package.koda_jira:sink"
"""

from __future__ import annotations

import logging
log = logging.getLogger(__name__)
import importlib
import importlib.metadata
from typing import Any, Callable

_registry: dict[str, Callable] = {}


def register_sink(name: str, fn: Callable) -> None:
    """Register a sink function under *name*."""
    _registry[name.lower()] = fn


def get_sink(name: str) -> Callable:
    if name not in _registry:
        raise ValueError(
            f"Unknown sink '{name}'. Available: {', '.join(sorted(_registry))} "
            f"or register with koda.sinks.register_sink()."
        )
    return _registry[name]


def available_sinks() -> list[str]:
    return sorted(_registry)


def load_entry_points() -> None:
    """Discover third-party sinks via 'koda.sinks' entry-point group."""
    try:
        for ep in importlib.metadata.entry_points(group="koda.sinks"):
            try:
                fn = ep.load()
                register_sink(ep.name, fn)
            except Exception as exc:
                import warnings
                warnings.warn(f"koda sink '{ep.name}' failed to load: {exc}", stacklevel=1)
    except Exception as exc:
        log.debug("Suppressed at __init__.py:70: %s", exc)


def dispatch(
    name: str,
    results: dict[str, list[Any]],
    **kwargs: Any,
) -> Any:
    """Run a named sink with results."""
    return get_sink(name)(results, **kwargs)


# ── Register built-ins ────────────────────────────────────────────────────────

def _sarif_sink(results, output="koda.sarif", **kwargs):
    from koda.sinks.sarif import write_sarif
    from pathlib import Path
    return write_sarif(results, Path(output))

def _webhook_sink(results, **kwargs):
    from koda.sinks.webhook import send
    return send(results, **kwargs)

def _sonarqube_sink(results, **kwargs):
    from koda.sinks.sonarqube import push
    return push(results, **kwargs)

def _datadog_sink(results, **kwargs):
    from koda.sinks.datadog import push_metrics, push_event
    push_metrics(results, **{k: v for k, v in kwargs.items() if k in ("api_key", "site", "tags")})
    push_event(results, **{k: v for k, v in kwargs.items() if k in ("api_key", "site")})

def _grafana_sink(results, **kwargs):
    from koda.sinks.grafana import push_annotation, push_metrics
    push_annotation(results, **{k: v for k, v in kwargs.items() if k in ("host", "api_key", "dashboard_uid", "panel_id")})
    push_metrics(results, **{k: v for k, v in kwargs.items() if k in ("remote_write_url", "username", "api_key")})


register_sink("sarif",      _sarif_sink)
register_sink("webhook",    _webhook_sink)
register_sink("sonarqube",  _sonarqube_sink)
register_sink("datadog",    _datadog_sink)
register_sink("grafana",    _grafana_sink)


class KafkaSink:
    """
    Send findings to a Kafka topic.
    Install: pip install kafka-python
    Config:  KODA_KAFKA_BOOTSTRAP, KODA_KAFKA_TOPIC
    """
    def __init__(
        self,
        bootstrap_servers: str | None = None,
        topic: str = "koda-findings",
        **producer_kwargs,
    ) -> None:
        import os
        self._bootstrap = bootstrap_servers or os.environ.get("KODA_KAFKA_BOOTSTRAP") or os.environ.get("DEVAI_KAFKA_BOOTSTRAP", "localhost:9092")
        self._topic     = os.environ.get("KODA_KAFKA_TOPIC") or os.environ.get("DEVAI_KAFKA_TOPIC", topic)
        self._kwargs    = producer_kwargs
        self._producer  = None

    def _get_producer(self):
        if self._producer is None:
            try:
                from kafka import KafkaProducer  # type: ignore[import]
                import json as _json
                self._producer = KafkaProducer(
                    bootstrap_servers=self._bootstrap,
                    value_serializer=lambda v: _json.dumps(v).encode(),
                    **self._kwargs,
                )
            except ImportError:
                raise RuntimeError("Kafka sink requires: pip install kafka-python")
        return self._producer

    def send(self, results: dict, **kwargs) -> int:
        import json as _json
        producer = self._get_producer()
        sent = 0
        for filepath, findings in results.items():
            for f in findings:
                record = {
                    "filepath": filepath,
                    "severity": f.severity if hasattr(f,"severity") else f.get("severity",""),
                    "title":    f.title    if hasattr(f,"title")    else f.get("title",""),
                    "detail":   f.detail   if hasattr(f,"detail")   else f.get("detail",""),
                    "line":     f.line     if hasattr(f,"line")      else f.get("line"),
                }
                producer.send(self._topic, record)
                sent += 1
        producer.flush()
        return sent


def send_kafka(results: dict, **kwargs) -> int:
    """Send findings to Kafka. Reads KODA_KAFKA_BOOTSTRAP, KODA_KAFKA_TOPIC."""
    sink = KafkaSink(**{k:v for k,v in kwargs.items() if k in ("bootstrap_servers","topic")})
    return sink.send(results)


# ── Slack Block Kit rich formatting ──────────────────────────────────────────


def _build_slack_blocks(filtered: list, n_crit: int, n_warn: int, results: dict) -> list:
    """Build Slack Block Kit blocks for a koda review summary."""
    EMOJI = {"critical": ":red_circle:", "warning": ":large_yellow_circle:",
             "suggestion": ":large_blue_circle:"}
    status = (
        f":red_circle: *{n_crit} critical*  :large_yellow_circle: *{n_warn} warnings*  "
        f"across {len(results)} file(s)"
    )
    blocks: list = [
        {"type": "header", "text": {"type": "plain_text", "text": "koda Code Review", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn", "text": status}},
        {"type": "divider"},
    ]
    def _sev(f): return f.severity if hasattr(f,"severity") else f.get("severity","")
    def _attr(f, k): return getattr(f, k, None) or f.get(k, "") if not hasattr(f, k) else getattr(f, k)
    for f in sorted(filtered, key=lambda x: {"critical":0,"warning":1,"suggestion":2}.get(_sev(x),2))[:5]:
        sev, title, detail = _sev(f), _attr(f,"title"), _attr(f,"detail")
        fp,  line          = _attr(f,"filepath"), _attr(f,"line")
        loc  = f"`{str(fp).split('/')[-1]}:{line}`" if fp and line else (f"`{str(fp).split('/')[-1]}`" if fp else "")
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn",
                     "text": f"{EMOJI.get(sev,':white_circle:')} *{title}* {loc}\n{str(detail)[:200]}"},
        })
    if len(filtered) > 5:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn",
            "text": f"_...and {len(filtered)-5} more. Run `koda review` for full details._"}]})
    blocks.extend([
        {"type": "divider"},
        {"type": "actions", "elements": [{
            "type": "button",
            "text": {"type": "plain_text", "text": "Run Full Review"},
            "style": "primary" if n_crit > 0 else "default",
            "value": "run_review",
        }]},
    ])
    return blocks

def send_slack_blocks(
    results: dict,
    webhook_url: str | None = None,
    channel: str | None = None,
    bot_token: str | None = None,
    severity_filter: list[str] | None = None,
) -> bool:
    """
    Send findings to Slack using Block Kit for rich formatting.
    Much better than plain text: severity colors, file links, action buttons.

    Two modes:
      - Incoming Webhook (simpler): set KODA_SLACK_WEBHOOK
      - Bot Token (more features):  set KODA_SLACK_BOT_TOKEN + channel

    Block Kit layout:
      ┌─────────────────────────────────┐
      │ koda Review Summary            │
      │ 🔴 3 critical  🟡 7 warnings   │
      │ ─────────────────────────────── │
      │ 🔴 src/auth.py:42              │
      │    SQL injection risk           │
      │    Use parameterized queries    │
      │ ─────────────────────────────── │
      │ [View Dashboard] [Dismiss]      │
      └─────────────────────────────────┘
    """
    import os, json as _json, urllib.request

    _webhook  = webhook_url or os.environ.get("KODA_SLACK_WEBHOOK") or os.environ.get("DEVAI_SLACK_WEBHOOK", "")
    _token    = bot_token   or os.environ.get("KODA_SLACK_BOT_TOKEN") or os.environ.get("DEVAI_SLACK_BOT_TOKEN", "")
    _channel  = channel     or os.environ.get("KODA_SLACK_CHANNEL") or os.environ.get("DEVAI_SLACK_CHANNEL", "#koda")
    _filter   = severity_filter or ["critical", "warning"]

    if not _webhook and not _token:
        return False

    all_f    = [f for fs in results.values() for f in fs]
    filtered = [f for f in all_f
                if (f.severity if hasattr(f,"severity") else f.get("severity","")) in _filter]

    n_crit = sum(1 for f in filtered
                 if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "critical")
    n_warn = sum(1 for f in filtered
                 if (f.severity if hasattr(f,"severity") else f.get("severity","")) == "warning")

    # ── Build Block Kit payload ────────────────────────────────────────────────
    payload: dict = {"blocks": _build_slack_blocks(filtered, n_crit, n_warn, results)}
    if not _webhook and _token:
        payload["channel"] = _channel

    data = _json.dumps(payload).encode()

    if _webhook:
        req = urllib.request.Request(
            _webhook, data=data,
            headers={"Content-Type": "application/json"}, method="POST",
        )
    else:
        req = urllib.request.Request(
            "https://slack.com/api/chat.postMessage", data=data,
            headers={"Authorization": f"Bearer {_token}",
                     "Content-Type":  "application/json"},
            method="POST",
        )

    try:
        urllib.request.urlopen(req, timeout=10)
        return True
    except Exception:
        return False