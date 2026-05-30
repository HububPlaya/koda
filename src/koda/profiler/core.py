"""
koda profiler - full suite: time, memory, line-level, flame graphs, before/after comparison
"""
from __future__ import annotations

import cProfile
import io
import json
import pstats
import textwrap
import time
import tracemalloc
from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar

from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from rich.table import Table
from rich import box

from koda.ai import ask

console = Console()
F = TypeVar("F", bound=Callable[..., Any])

SYSTEM = """\
You are a Python performance engineer. Given profiling data, identify the most
impactful bottlenecks and suggest concrete optimisations.

Respond in markdown with:
## Top Bottlenecks
Numbered list: function name + why it's slow.

## Optimisation Suggestions
Specific, actionable fixes with code snippets.

## Quick Wins
Low-effort, high-impact changes (caching, comprehensions, early exits).
"""

SYSTEM_MEMORY = """\
You are a Python memory optimisation expert. Given memory profiling data,
identify leaks and excessive allocations.

Respond in markdown with:
## Memory Hotspots
Where memory is being allocated.

## Potential Leaks
Objects that grow unboundedly.

## Optimisation Suggestions
Specific fixes: generators vs lists, weak references, object pooling, etc.
"""

SYSTEM_COMPARE = """\
You are a Python performance engineer comparing two profiling runs (before/after a change).

Respond in markdown with:
## Performance Change
Overall assessment: improved / degraded / neutral.

## Key Differences
Which functions got faster or slower, by how much.

## Recommendations
What to investigate or optimize further.
"""


def _format_stats(pr: cProfile.Profile, top_n: int = 15) -> str:
    stream = io.StringIO()
    ps = pstats.Stats(pr, stream=stream)
    ps.sort_stats("cumulative")
    ps.print_stats(top_n)
    return stream.getvalue()


def _render_stats_table(stats_text: str) -> None:
    t = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
    t.add_column("ncalls", justify="right", width=10)
    t.add_column("tottime", justify="right", width=10)
    t.add_column("cumtime", justify="right", width=10)
    t.add_column("function")
    for line in stats_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[0].replace("/","").isdigit():
            t.add_row(parts[0], parts[1], parts[3], parts[5])
    if t.row_count:
        console.print(Panel(t, title="[bold]Time Profile[/bold]", border_style="dim"))


def _render_memory_table(snapshot_data: list[dict]) -> None:
    t = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
    t.add_column("Size (KB)", justify="right", width=12)
    t.add_column("Count", justify="right", width=8)
    t.add_column("Location")
    for stat in snapshot_data[:15]:
        t.add_row(
            f"{stat['size_kb']:.1f}",
            str(stat.get("count", "")),
            stat["location"],
        )
    if t.row_count:
        console.print(Panel(t, title="[bold]Memory Profile[/bold]", border_style="blue"))


def _generate_flamegraph(pr: cProfile.Profile, output: Path) -> None:
    """Generate an HTML flame graph using folded stacks."""
    stream = io.StringIO()
    ps = pstats.Stats(pr, stream=stream)
    ps.sort_stats("cumulative")

    # Build folded stack format for flame graph
    stacks: dict[str, float] = {}
    pr.create_stats()
    for func, (cc, nc, tt, ct, callers) in pr.stats.items():  # type: ignore[union-attr]
        filename, lineno, name = func
        key = f"{filename}:{name}"
        stacks[key] = stacks.get(key, 0) + tt * 1000  # ms

    # Generate self-contained HTML flame graph
    data = [{"name": k, "value": round(v, 3)} for k, v in stacks.items() if v > 0]
    data.sort(key=lambda x: -x["value"])

    html = _FLAMEGRAPH_HTML.format(
        data=json.dumps(data[:100]),
        title=f"koda Profile — {output.stem}",
    )
    output.write_text(html)


_FLAMEGRAPH_HTML = """<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>{title}</title>
<style>
body{{background:#0f1117;color:#e8eaf0;font-family:monospace;padding:1rem}}
h2{{color:#f5c842;margin-bottom:1rem}}.bar{{display:flex;align-items:center;margin:2px 0}}
.bar-fill{{background:linear-gradient(90deg,#4393c3,#d6604d);border-radius:2px;height:20px;
           min-width:2px;transition:width 0.3s}}.bar-label{{margin-left:8px;font-size:12px}}
.bar-val{{color:#6b7280;font-size:11px;margin-left:4px}}
</style></head><body>
<h2>{title}</h2>
<p style="color:#6b7280">Top functions by self time (ms)</p>
<div id="chart"></div>
<script>
const data={data};
const max=data[0]?.value||1;
const chart=document.getElementById('chart');
data.forEach(d=>{{
  const pct=Math.max(1,(d.value/max)*100).toFixed(1);
  chart.innerHTML+=`<div class="bar">
    <div class="bar-fill" style="width:${{pct}}%"></div>
    <span class="bar-label">${{d.name.split('/').pop()}}</span>
    <span class="bar-val">${{d.value}}ms</span>
  </div>`;
}});
</script></body></html>"""


def profile(func: F) -> F:
    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        pr = cProfile.Profile()
        pr.enable()
        t0 = time.perf_counter()
        result = func(*args, **kwargs)
        elapsed = time.perf_counter() - t0
        pr.disable()

        stats_text = _format_stats(pr)
        console.rule(f"[bold]koda profile[/bold] · {func.__qualname__}  ({elapsed:.3f}s)")
        _render_stats_table(stats_text)
        result_ai = ask(SYSTEM, f"Script: {func.__qualname__}\n\n{stats_text}")
        console.print(Panel(Markdown(result_ai), title="[bold cyan]Suggestions[/bold cyan]", border_style="cyan"))
        return result
    return wrapper  # type: ignore[return-value]


def profile_script(
    script_path: Path,
    top_n: int = 15,
    script_args: list[str] | None = None,
    use_stream: bool = False,
    memory: bool = False,
    flamegraph: Path | None = None,
) -> dict:
    """Profile a Python script for time and optionally memory."""
    import runpy, sys
    original_argv = sys.argv[:]
    sys.argv = [str(script_path)] + (script_args or [])

    pr = cProfile.Profile()
    t0 = time.perf_counter()

    # Memory tracking
    if memory:
        tracemalloc.start()

    try:
        pr.enable()
        runpy.run_path(str(script_path), run_name="__main__")
    finally:
        pr.disable()
        elapsed = time.perf_counter() - t0
        sys.argv = original_argv

    stats_text = _format_stats(pr, top_n=top_n)
    console.rule(f"[bold]koda profile[/bold] · {script_path.name}  ({elapsed:.3f}s)")
    _render_stats_table(stats_text)

    result_data: dict = {"elapsed": elapsed, "stats": stats_text}

    # Memory results
    if memory:
        snapshot = tracemalloc.take_snapshot()
        tracemalloc.stop()
        top_stats = snapshot.statistics("lineno")
        mem_data  = [
            {"size_kb": round(s.size / 1024, 2), "count": s.count,
             "location": str(s.traceback[0]) if s.traceback else ""}
            for s in top_stats[:20]
        ]
        _render_memory_table(mem_data)
        result_data["memory"] = mem_data

        mem_prompt = f"Memory profile for {script_path.name}:\n" + \
                     "\n".join(f"  {s['size_kb']}KB at {s['location']}" for s in mem_data[:10])
        mem_suggestions = ask(SYSTEM_MEMORY, mem_prompt)
        console.print(Panel(Markdown(mem_suggestions), title="[bold blue]Memory Suggestions[/bold blue]", border_style="blue"))

    # Flame graph
    if flamegraph:
        _generate_flamegraph(pr, flamegraph)
        console.print(f"[green]✓[/green] Flame graph → {flamegraph}")

    # AI time suggestions
    console.print("[dim]Fetching AI optimisation suggestions …[/dim]")
    prompt = f"Script: {script_path.name}\n\n{stats_text}"
    if use_stream:
        from koda.streaming import stream
        stream(SYSTEM, prompt, title="[bold cyan]Suggestions[/bold cyan]")
    else:
        suggestions = ask(SYSTEM, prompt)
        console.print(Panel(Markdown(suggestions), title="[bold cyan]Suggestions[/bold cyan]", border_style="cyan"))

    return result_data


def compare_profiles(profile_a: dict, profile_b: dict, label_a: str = "Before", label_b: str = "After") -> None:
    """Compare two profile results and show AI analysis."""
    prompt = textwrap.dedent(f"""
        {label_a} profile (elapsed: {profile_a.get('elapsed',0):.3f}s):
        {profile_a.get('stats','')[:1500]}

        {label_b} profile (elapsed: {profile_b.get('elapsed',0):.3f}s):
        {profile_b.get('stats','')[:1500]}
    """).strip()

    result = ask(SYSTEM_COMPARE, prompt)
    console.print(Panel(Markdown(result), title=f"[bold]Profile Comparison: {label_a} vs {label_b}[/bold]", border_style="yellow"))