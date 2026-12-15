"""Talking to sysx-agent on the monitored server.

Every call is its own `ssh -i <agent key> sysx-agent@host <words>` process,
started with an argv list (never a shell). The words have already been
validated; `run()` checks them once more against the allow-list
(`validate.is_allowed_words`) right before the call, so no other text can
reach the server (safety invariant 2).

`FakeHelper` stands in for the server in tests and in the replay harness.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from sshtac.watch.validate import is_allowed_words

RESULT_RE = re.compile(r"^SYSX RESULT (\{.*\})\s*$", re.MULTILINE)


class NotAllowed(Exception):
    pass


@dataclass
class HelperResult:
    code: int
    stdout: str
    stderr: str = ""

    @property
    def result(self) -> dict[str, Any]:
        """The parsed `SYSX RESULT {...}` line of an action/control call."""
        m = RESULT_RE.search(self.stdout)
        if not m:
            return {"result": "error", "detail": (self.stderr or self.stdout).strip()[:300] or f"exit {self.code}"}
        try:
            data = json.loads(m.group(1))
        except json.JSONDecodeError:
            return {"result": "error", "detail": "unparseable result line"}
        return data if isinstance(data, dict) else {"result": "error", "detail": "bad result"}


@dataclass
class Target:
    host: str
    user: str = "sysx-agent"
    key: str = "~/.ssh/sshtac-agent"
    port: int = 0

    def ssh_argv(self, words: list[str], *, run_id: str = "", batch: bool = True) -> list[str]:
        argv = [
            "ssh", "-T", "-x", "-a",
            "-o", "IdentitiesOnly=yes",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-i", os.path.expanduser(self.key),
        ]
        if batch:
            argv += ["-o", "BatchMode=yes"]
        if self.port:
            argv += ["-p", str(self.port)]
        argv += ["-l", self.user, "--", self.host]
        if run_id:
            argv += ["--run-id", run_id]
        return argv + words


class Helper:
    """Runs helper subcommands over SSH. Thread-safe (no shared state)."""

    # ssh exits 255 when it can't connect. Under a brute-force attack sshd's
    # MaxStartups drops new connections at random, ours included (daedalus).
    RETRY_DELAYS = (2.0, 5.0)

    def __init__(self, target: Target, run_id: str = "", timeout: float = 60.0,
                 runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                 sleep: Callable[[float], None] = time.sleep):
        self.target = target
        self.run_id = run_id
        self.timeout = timeout
        self._run = runner
        self._sleep = sleep

    def run(self, words: list[str]) -> HelperResult:
        if not is_allowed_words(words):
            raise NotAllowed(f"refusing to send non-allow-listed command: {words!r}")
        r = self._once(words)
        for delay in self.RETRY_DELAYS:
            # Only when nothing came back: the command never ran, so running it again is safe.
            if r.code != 255 or r.stdout.strip() or "timed out" in r.stderr:
                break
            self._sleep(delay)
            r = self._once(words)
        return r

    def _once(self, words: list[str]) -> HelperResult:
        try:
            p = self._run(self.target.ssh_argv(words, run_id=self.run_id), capture_output=True,
                          text=True, timeout=self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return HelperResult(255, "", f"timed out after {self.timeout:.0f}s")
        except OSError as e:
            return HelperResult(255, "", str(e))
        return HelperResult(p.returncode, p.stdout, p.stderr)

    def status(self) -> HelperResult:
        return self.run(["status"])

    def never_block(self) -> list[str]:
        r = self.run(["query", "neverblock"])
        if r.code != 0:
            raise RuntimeError(f"query neverblock failed: {(r.stderr or r.stdout).strip()[:200]}")
        return [ln.strip() for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("[")]

    def diagnostic_argv(self, interval: int, thresholds: dict[str, int]) -> list[str]:
        words = ["diagnostic", "--interval", str(interval)]
        for k, v in sorted(thresholds.items()):
            words += ["--threshold", f"{k}={v}"]
        return self.target.ssh_argv(words, run_id=self.run_id)


@dataclass
class FakeHelper:
    """Records calls; answers from scripted responses. Actions succeed unless
    scripted otherwise; queries return `queries[words-joined]` or a stub."""

    queries: dict[str, str] = field(default_factory=dict)
    actions: dict[str, dict[str, Any]] = field(default_factory=dict)
    never_block_list: list[str] = field(default_factory=lambda: ["10.8.0.0/24", "203.0.113.10/32"])
    calls: list[list[str]] = field(default_factory=list)
    server_paused: bool = False

    def run(self, words: list[str]) -> HelperResult:
        if not is_allowed_words(words):
            raise NotAllowed(f"refusing to send non-allow-listed command: {words!r}")
        self.calls.append(list(words))
        if words == ["pause"]:
            self.server_paused = True
            return HelperResult(0, 'SYSX RESULT {"result": "ok", "verb": "pause"}\n')
        if words == ["resume"]:
            self.server_paused = False
            return HelperResult(0, 'SYSX RESULT {"result": "ok", "verb": "resume"}\n')
        if words == ["status"]:
            return HelperResult(0, json.dumps({"result": "ok", "paused": self.server_paused}).join(["SYSX RESULT ", "\n"]))
        if words[0] == "query":
            if words[1] == "neverblock":
                return HelperResult(0, "\n".join(self.never_block_list) + "\n")
            return HelperResult(0, self.queries.get(" ".join(words), f"(fake) no data for {' '.join(words)}\n"))
        if self.server_paused:
            return HelperResult(3, 'SYSX RESULT {"result": "paused"}\n')
        res = self.actions.get(" ".join(words), {"result": "ok", "verb": words[1]})
        return HelperResult(0 if res.get("result") == "ok" else 1, "SYSX RESULT " + json.dumps(res) + "\n")

    def status(self) -> HelperResult:
        return self.run(["status"])

    def never_block(self) -> list[str]:
        return list(self.never_block_list)
