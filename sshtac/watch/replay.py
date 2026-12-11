"""Replay harness: run the decision loop on recorded delta reports.

    sshtac watch --replay <dir> --profile <name> [--fake-model] [--host H]

No server is touched: the helper is a `FakeHelper` and the pane is the files.
Each file in <dir> (sorted by name) is either a captured diagnostic stream
(with `=== SYSX DELTA ...` markers and heartbeats) or one bare report. The
model is the real API unless --fake-model is given. Decisions, token usage
and cost are logged and a run summary is saved, so two profiles can be
compared with `sshtac runs compare`.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any, Callable

from sshtac.audit import AuditLog
from sshtac.watch import profile as profile_mod
from sshtac.watch import runs
from sshtac.watch.engine import Engine, new_run_id
from sshtac.watch.helper import FakeHelper


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def report_files(directory: Path) -> list[Path]:
    files = sorted(p for p in directory.iterdir() if p.is_file() and not p.name.startswith("."))
    if not files:
        raise FileNotFoundError(f"no report files in {directory}")
    return files


def stream_lines(path: Path) -> list[str]:
    """A captured stream as-is, or a bare report wrapped in protocol markers."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if "=== SYSX DELTA BEGIN" in text or "SYSX HEARTBEAT" in text:
        return text.splitlines()
    rid = (secrets.token_hex(4) + "0000")[:8]
    body = ["  " + line for line in text.rstrip("\n").splitlines()]
    return ["SYSX HEARTBEAT replay ok", f"=== SYSX DELTA BEGIN replay {rid} ===", *body, f"=== SYSX DELTA END {rid} ==="]


def replay(
    directory: Path,
    profile: dict[str, Any],
    *,
    client: Any,
    host: str = "replay.invalid",
    log_dir: Path | None = None,
    runs_dir: Path | None = None,
    helper: FakeHelper | None = None,
    echo: Callable[[str, str], None] = lambda colour, text: print(text),
    redact: Callable[[str], str] = lambda s: s,
) -> tuple[dict[str, Any], FakeHelper, Path]:
    resolved = profile_mod.resolve(profile, host)
    clock = FakeClock()
    run_id = "replay-" + new_run_id()  # wall clock; the fake clock only paces the run
    helper = helper or FakeHelper()
    audit = AuditLog(f"replay-{profile['name']}", directory=log_dir)
    pages: list[list[str]] = []
    engine = Engine(resolved, run_id=run_id, helper=helper, client=client, log=audit.event, notify=echo,
                    clock=clock, pager=pages.append, redact=redact)
    try:
        engine.start()
        audit.event("replay_source", run_id=run_id, directory=str(directory))
        for path in report_files(directory):
            echo("dim", f"── {path.name}")
            for line in stream_lines(path):
                if line.startswith("SYSX HEARTBEAT"):
                    clock.advance(resolved["poll_interval"])
                engine.feed_line(line)
                if engine.state.stopped:
                    break
            if engine.state.stopped:
                break
        summary = engine.stop(engine.state.stopped or "replay finished")
    finally:
        audit.close()
    summary["replay"] = {"directory": str(directory), "files": len(report_files(directory)), "pages": len(pages)}
    runs.save(summary, runs_dir)
    return summary, helper, audit.path


def summary_json(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, sort_keys=True)
