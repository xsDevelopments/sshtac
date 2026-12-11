"""Run summaries: what one watch run did and cost, saved for A/B comparison.

Summaries are JSON lines in ~/.local/state/sshtac/runs/runs.jsonl, one per run.
`sshtac runs list` shows them; `sshtac runs compare A B` puts two side by side.
"""

from __future__ import annotations

import json
import os
import statistics
from pathlib import Path
from typing import Any

from sshtac.audit import state_dir


def runs_dir() -> Path:
    return state_dir() / "runs"


def runs_file(directory: Path | None = None) -> Path:
    return (directory or runs_dir()) / "runs.jsonl"


def cost_usd(tokens: dict[str, int], prices: dict[str, float]) -> float:
    """Cache writes are priced at the 1-hour TTL rate (what watch mode uses)."""
    return round(
        (tokens.get("input", 0) * prices["input"]
         + tokens.get("output", 0) * prices["output"]
         + tokens.get("cache_read", 0) * prices["cache_read"]
         + tokens.get("cache_write", 0) * prices["cache_write"]) / 1_000_000,
        6,
    )


def median(values: list[float]) -> float | None:
    return round(statistics.median(values), 2) if values else None


def save(summary: dict[str, Any], directory: Path | None = None) -> Path:
    path = runs_file(directory)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(summary, sort_keys=True) + "\n")
    return path


def load_all(directory: Path | None = None) -> list[dict[str, Any]]:
    path = runs_file(directory)
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and "run_id" in rec:
            out.append(rec)
    return out


def find(run_id: str, directory: Path | None = None) -> dict[str, Any]:
    runs = load_all(directory)
    exact = [r for r in runs if r["run_id"] == run_id]
    matches = exact or [r for r in runs if str(r["run_id"]).startswith(run_id)]
    if not matches:
        raise KeyError(f"no run {run_id!r} in {runs_file(directory)}")
    if len(matches) > 1 and not exact:
        raise KeyError(f"{run_id!r} matches {len(matches)} runs; give more of the ID")
    return matches[-1]


def _fmt_duration(s: float | None) -> str:
    if s is None:
        return "-"
    s = int(s)
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


def format_summary(s: dict[str, Any]) -> str:
    t, a, v = s["tokens"], s["actions"], s["verdicts"]
    lines = [
        f"run {s['run_id']}  profile {s['profile']}  config {s['config_hash']}  host {s['host']}",
        f"  {s.get('mode', '')}  {_fmt_duration(s['duration_s'])}  stopped: {s['stop_reason']}",
        f"  API calls {s['api_calls']}  tokens in {t['input']} / cached {t['cache_read']} / cache-write {t['cache_write']} / out {t['output']}"
        f"  ≈ ${s['cost_usd']:.4f}",
        f"  anomalies {s['anomalies']}  verdicts: benign {v.get('benign', 0)}, suspicious {v.get('suspicious', 0)}, "
        f"active_attack {v.get('active_attack', 0)}, failed {v.get('error', 0)}",
        f"  actions: executed {a['executed']} (approved {a['approved']}), held {a['held']}, rejected {a['rejected']}, "
        f"shadow {a['shadow']}, reversed {s['reversed']}",
        f"  median report→containment {s['median_containment_s'] if s['median_containment_s'] is not None else '-'}s"
        f"  pauses {s['pauses']}  breaker trips {s['breaker_trips']}  reconnects {s['reconnects']}",
    ]
    return "\n".join(lines)


COMPARE_ROWS: tuple[tuple[str, Any], ...] = (
    ("profile", lambda s: s["profile"]),
    ("config hash", lambda s: s["config_hash"]),
    ("host", lambda s: s["host"]),
    ("autonomy", lambda s: s.get("mode", "")),
    ("model / effort", lambda s: f"{s.get('model', '')} / {s.get('effort', '')}"),
    ("duration", lambda s: _fmt_duration(s["duration_s"])),
    ("stopped by", lambda s: s["stop_reason"]),
    ("API calls", lambda s: s["api_calls"]),
    ("input tokens", lambda s: s["tokens"]["input"]),
    ("cached input tokens", lambda s: s["tokens"]["cache_read"]),
    ("cache-write tokens", lambda s: s["tokens"]["cache_write"]),
    ("output tokens", lambda s: s["tokens"]["output"]),
    ("est. cost (USD)", lambda s: f"{s['cost_usd']:.4f}"),
    ("anomalies", lambda s: s["anomalies"]),
    ("verdict benign", lambda s: s["verdicts"].get("benign", 0)),
    ("verdict suspicious", lambda s: s["verdicts"].get("suspicious", 0)),
    ("verdict active_attack", lambda s: s["verdicts"].get("active_attack", 0)),
    ("failed decisions", lambda s: s["verdicts"].get("error", 0)),
    ("actions executed", lambda s: s["actions"]["executed"]),
    ("actions held", lambda s: s["actions"]["held"]),
    ("actions rejected", lambda s: s["actions"]["rejected"]),
    ("shadow-only", lambda s: s["actions"]["shadow"]),
    ("reversed (false pos.)", lambda s: s["reversed"]),
    ("median →containment (s)", lambda s: s["median_containment_s"] if s["median_containment_s"] is not None else "-"),
    ("cost per anomaly (USD)", lambda s: f"{s['cost_usd'] / s['anomalies']:.4f}" if s["anomalies"] else "-"),
)


def compare(a: dict[str, Any], b: dict[str, Any]) -> str:
    rows = [("", a["run_id"], b["run_id"])]
    for label, get in COMPARE_ROWS:
        try:
            rows.append((label, str(get(a)), str(get(b))))
        except (KeyError, TypeError, ZeroDivisionError):
            rows.append((label, "?", "?"))
    w0 = max(len(r[0]) for r in rows)
    w1 = max(len(r[1]) for r in rows)
    out = []
    for i, (l, x, y) in enumerate(rows):
        mark = "  " if i == 0 or x == y else " ≠"
        out.append(f"{l:<{w0}}  {x:<{w1}}  {y}{mark if i else ''}")
        if i == 0:
            out.append("-" * (w0 + w1 + len(y) + 4))
    return "\n".join(out)
