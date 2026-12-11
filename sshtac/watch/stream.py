"""Parser for the diagnostic loop's output protocol.

    SYSX HEARTBEAT <iso8601> ok
    === SYSX DELTA BEGIN <iso8601> <report-id> ===
      <indented report lines>
    === SYSX DELTA END <report-id> ===
    SYSX INFO <text>

Only exact protocol lines at column 0 count. A report is complete only when an
END with the same ID as its BEGIN arrives; a heartbeat, a new BEGIN or a
reconnect in the middle abandons the partial report (`Malformed`). Everything
between the markers is returned as plain text, with its indentation removed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HEARTBEAT_RE = re.compile(r"SYSX HEARTBEAT (\S{1,40}) ok")
BEGIN_RE = re.compile(r"=== SYSX DELTA BEGIN (\S{1,40}) ([0-9a-f]{4,32}) ===")
END_RE = re.compile(r"=== SYSX DELTA END ([0-9a-f]{4,32}) ===")
INFO_RE = re.compile(r"SYSX INFO (.{0,400})")
SUMMARY_RE = re.compile(r"SUMMARY triggered=([a-z0-9_,]*)")
MAX_REPORT_LINES = 5000
MAX_REPORT_CHARS = 200_000


@dataclass
class Heartbeat:
    ts: str


@dataclass
class Delta:
    ts: str
    report_id: str
    text: str
    triggered: tuple[str, ...] = ()

    @property
    def fingerprint(self) -> str:
        """What 'the same anomaly' means for the circuit breaker."""
        return ",".join(sorted(self.triggered)) or "unknown"


@dataclass
class Info:
    text: str


@dataclass
class Malformed:
    reason: str


Event = Heartbeat | Delta | Info | Malformed


@dataclass
class DeltaParser:
    _open: tuple[str, str] | None = None  # (ts, id) of the report being read
    _lines: list[str] = field(default_factory=list)
    _chars: int = 0
    _overflow: bool = False

    def reset(self, reason: str = "connection restarted") -> list[Event]:
        """Call when the stream restarts (reconnect)."""
        if self._open is None:
            return []
        rid = self._open[1]
        self._open, self._lines, self._chars, self._overflow = None, [], 0, False
        return [Malformed(f"report {rid} abandoned: {reason}")]

    def feed(self, line: str) -> list[Event]:
        line = line.rstrip("\r\n")
        events: list[Event] = []
        if m := HEARTBEAT_RE.fullmatch(line):
            events += self.reset("heartbeat before the report ended")
            events.append(Heartbeat(m.group(1)))
            return events
        if m := BEGIN_RE.fullmatch(line):
            events += self.reset("a new report began before it ended")
            self._open = (m.group(1), m.group(2))
            return events
        if self._open is not None:
            m = END_RE.fullmatch(line)
            if m and m.group(1) == self._open[1]:
                ts, rid = self._open
                text = "\n".join(self._lines)
                if self._overflow:
                    text += "\n[sshtac: report cut at its size limit]"
                triggered: tuple[str, ...] = ()
                first = self._lines[0].strip() if self._lines else ""
                if sm := SUMMARY_RE.match(first):
                    triggered = tuple(t for t in sm.group(1).split(",") if t)
                self._open, self._lines, self._chars, self._overflow = None, [], 0, False
                return [Delta(ts, rid, text, triggered)]
            # Content (including an END with the wrong ID, which the helper
            # would have indented: treat it as text).
            content = line[2:] if line.startswith("  ") else line
            if len(self._lines) < MAX_REPORT_LINES and self._chars + len(content) < MAX_REPORT_CHARS:
                self._lines.append(content)
                self._chars += len(content) + 1
            else:
                self._overflow = True
            return events
        if m := INFO_RE.fullmatch(line):
            return [Info(m.group(1))]
        return events  # noise outside a report (ssh banners, stray lines): ignored
