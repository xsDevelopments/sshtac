"""Per-server behaviour summaries: what is normal on one server.

`sshtac learn HOST` builds a summary from two sources, in plain code (no AI call):

- a snapshot of the server now (`sysx-agent query snapshot`): services, ports,
  scheduled jobs, logins and outbound destinations;
- the watch-mode audit logs for that host: reports that recur, their times and
  verdicts, and who attacks it.

Watch mode records only what was unusual, so the snapshot supplies the normal
state and the logs supply the history.

A human reads and approves the summary before the AI ever sees it. It is saved in
~/.config/sshtac/servers/<host>.md. The learned part holds names that an attacker
can influence (processes, users, units), so the AI gets it as untrusted
background. Only the "Operator notes" section, which holds lines the human wrote
or accepted one by one, is trusted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sshtac.audit import state_dir
from sshtac.config import config_path
from sshtac.pipeline import strip
from sshtac.watch.profile import HOST_RE
from sshtac.watch.stream import Delta, headline

NOTES_HEADING = "## Operator notes"
LEARNED_RE = re.compile(r"^<!-- learned (\S{1,40}) -->$", re.MULTILINE)
MAX_LINE = 200
MAX_LEARNED = 8000  # characters sent to the AI with every report
MAX_NOTES = 4000
THIN_RUNS, THIN_HOURS = 5, 48.0
RECURRING_MAX, ONE_OFF_MAX, ATTACKERS_MAX = 12, 10, 10

FAILED_RE = re.compile(r"failed logins: (\d+) from (\S+)")
NEW_LOGIN_RE = re.compile(r"accepted login for (\S+) from NEW address (\S+)")

# Snapshot section -> how the summary names it.
SNAPSHOT_TITLES = (
    ("os", "System"),
    ("listening", "Listening ports"),
    ("services", "Running services"),
    ("timers", "Enabled timers"),
    ("cron", "Cron files"),
    ("failed_units", "Units already failed"),
    ("logins", "Successful logins on record, from any time (not proof that they were authorised)"),
    ("sudo_users", "Users that have used sudo"),
    ("outbound", "Outbound destinations seen before"),
)


class LearnError(Exception):
    pass


def one_line(text: str, limit: int = MAX_LINE) -> str:
    """One printable line: nothing from a log can start a heading or a list item."""
    text = " ".join(strip(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- the file

def servers_dir() -> Path:
    return config_path().parent / "servers"


def summary_path(host: str, directory: Path | None = None) -> Path:
    if not HOST_RE.fullmatch(host):
        raise LearnError(f"{host!r} is not a host name or address")
    return (directory or servers_dir()) / f"{host.lower()}.md"


@dataclass
class Behaviour:
    learned: str = ""  # built by this module; untrusted
    notes: list[str] = field(default_factory=list)  # the human's; trusted
    learned_at: str = ""

    def to_text(self) -> str:
        notes = "\n".join(f"- {n}" for n in self.notes) or "(none)"
        return (f"<!-- learned {self.learned_at} -->\n{self.learned.strip()}\n\n{NOTES_HEADING}\n\n"
                f"{notes}\n")

    def digest(self) -> str:
        return hashlib.sha256(self.to_text().encode()).hexdigest()[:16]


def parse(text: str) -> Behaviour:
    """Split a summary file. Everything after the notes heading is the human's."""
    learned, _, notes = text.partition(f"\n{NOTES_HEADING}")
    m = LEARNED_RE.search(learned)
    lines = [one_line(ln.strip().removeprefix("- "), 500) for ln in notes.splitlines()]
    return Behaviour(LEARNED_RE.sub("", learned).strip(), [ln for ln in lines if ln and ln != "(none)"],
                     m.group(1) if m else "")


def load(host: str, directory: Path | None = None) -> Behaviour | None:
    """The approved summary for a host, or None. Raises LearnError if unreadable."""
    path = summary_path(host, directory)
    try:
        return parse(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as e:
        raise LearnError(f"cannot read {path}: {e}") from None


def save(host: str, b: Behaviour, directory: Path | None = None) -> Path:
    path = summary_path(host, directory)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".learn-")  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(b.to_text())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


# --------------------------------------------------------------------------- history

@dataclass
class Group:
    """Reports that say the same thing (same Delta.signature)."""

    checks: str
    example: str
    times: list[datetime] = field(default_factory=list)
    verdicts: Counter = field(default_factory=Counter)


@dataclass
class History:
    runs: int = 0
    hours: float = 0.0
    first: str = ""
    last: str = ""
    groups: dict[str, Group] = field(default_factory=dict)
    attackers: dict[str, list[int]] = field(default_factory=dict)  # ip -> [reports, failures, blocks]
    attack_reports: int = 0
    new_logins: Counter = field(default_factory=Counter)
    notes: list[tuple[str, str]] = field(default_factory=list)  # (ts, text)
    own: set[str] = field(default_factory=set)  # the runs' never-block lists


def _time(text: Any) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _records(path: Path) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue  # a line cut short by a crash
            if isinstance(rec, dict):
                yield rec


def _example(text: str) -> str:
    """A report's first finding, without the numbers that change. SSH logins are
    summed up on their own, so another check's finding is the better example."""
    lines = [ln for ln in headline(text) if not ln.startswith(("SUMMARY", "[", "failed sudo attempts: #"))]
    found = [ln for ln in lines if not ln.endswith(":")]
    other = [ln for ln in found if not ln.startswith(("failed logins:", "accepted login for"))]
    first = (other or found or lines or ["(no detail)"])[0]
    first = re.sub(r"#(?: #)*", "…", first)
    first = re.sub(r", pid …$", ")", first)  # "(ssh, pid 12)": headline blanks "12)"
    return one_line(re.sub(r",pid=\d+", "", first))


def history(host: str, directory: Path | None = None) -> History:
    """Everything the watch-mode audit logs say about one host."""
    h = History()
    stamps: list[datetime] = []
    for path in sorted((directory or state_dir()).glob("audit-*-watch-*.jsonl")):
        ours = False
        begin = end = None
        pending: dict[str, Group] = {}
        for rec in _records(path):
            event, ts = rec.get("event"), _time(rec.get("ts"))
            if event == "run_start":
                ours = str((rec.get("config") or {}).get("host", "")).lower() == host.lower()
                if not ours:
                    break
                h.runs += 1
                h.own.update(str(n) for n in rec.get("never_block") or ())
                begin = ts
            if not ours:
                continue
            end = ts or end
            if event == "delta_report":
                _report(h, rec, ts, pending)
            elif event == "verdict" and rec.get("report_id") in pending:
                pending[rec["report_id"]].verdicts[str(rec.get("verdict"))] += 1
            elif event == "action_executed" and rec.get("verb") == "block_ip":
                words = rec.get("words") or []
                if len(words) > 2:
                    h.attackers.setdefault(str(words[2]), [0, 0, 0])[2] += 1
            elif event == "note" and not rec.get("reversed"):
                h.notes.append((str(rec.get("ts", "")), one_line(str(rec.get("text", "")), 500)))
        if ours and begin and end:
            h.hours += max(0.0, (end - begin).total_seconds()) / 3600
            stamps += [begin, end]
    if stamps:
        h.first, h.last = min(stamps).date().isoformat(), max(stamps).date().isoformat()
    return h


def _report(h: History, rec: dict[str, Any], ts: datetime | None, pending: dict[str, Group]) -> None:
    text = str(rec.get("text", ""))
    checks = tuple(str(c) for c in rec.get("triggered") or ())
    for user, ip in NEW_LOGIN_RE.findall(text):
        h.new_logins[(user, ip)] += 1
    failed = FAILED_RE.findall(text)
    if failed:
        h.attack_reports += 1
        for n, ip in failed:
            a = h.attackers.setdefault(ip, [0, 0, 0])
            a[0] += 1
            a[1] += int(n)
    if checks == ("ssh_auth",):
        return  # summed up by address and by login above
    d = Delta("", "", text, checks)
    g = h.groups.setdefault(d.signature, Group(d.fingerprint, _example(text)))
    if ts:
        g.times.append(ts)
    pending[str(rec.get("report_id"))] = g


def rhythm(times: list[datetime]) -> str:
    """"about every 60 min", when the gaps between reports agree; else "".
    Reports less than five minutes apart are one occurrence."""
    marks: list[datetime] = []
    before = None
    for t in sorted(times):
        if before is None or (t - before).total_seconds() > 300:
            marks.append(t)
        before = t
    gaps = [(b - a).total_seconds() / 60 for a, b in zip(marks, marks[1:])]
    if len(gaps) < 3:
        return ""
    mid = sorted(gaps)[len(gaps) // 2]
    near = sum(abs(g - mid) <= max(3.0, mid * 0.1) for g in gaps)
    if near / len(gaps) < 0.6:
        return ""
    return f"about every {mid:.0f} min" if mid < 180 else f"about every {mid / 60:.0f} h"


# --------------------------------------------------------------------------- the summary

def parse_snapshot(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    name = ""
    for line in text.splitlines():
        if m := re.fullmatch(r"\[([a-z_]{1,20})\]", line):
            name = m.group(1)
            out[name] = []
        elif name and line.strip():
            out[name].append(one_line(line, 120))
    return out


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def _verdicts(g: Group) -> str:
    """What the AI made of them. Repeats past the limit never reached it."""
    parts = [f"{v} judged {k.replace('_', ' ')}" for k, v in g.verdicts.most_common()]
    unseen = len(g.times) - sum(g.verdicts.values())
    if unseen > 0:
        parts.append(f"{unseen} not judged")
    return ", ".join(parts)


def _subnet(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))


def render(host: str, h: History, snap: dict[str, list[str]] | None) -> str:
    """The learned part of the summary. Failed logins from the never-block list
    are the admins' typos, not attacks."""
    nets = []
    for n in h.own:
        try:
            nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue

    def is_own(ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in nets)

    out = [f"# {host}", ""]
    if h.runs:
        thin = h.runs < THIN_RUNS or h.hours < THIN_HOURS
        out.append(f"- History: {h.runs} watch runs, {h.hours:.0f} hours, {h.first} to {h.last}."
                   + (" That is little history: the absence of something here means nothing yet." if thin else ""))
    else:
        out.append("- History: no watch runs for this server yet.")

    out += ["", "## The server now", ""]
    if snap is None:
        out.append("- No snapshot. This summary comes from the logs alone, which record only unusual events.")
    else:
        for key, title in SNAPSHOT_TITLES:
            items = snap.get(key)
            if items is None:
                continue
            if items and items[0].startswith("(failed"):
                out.append(f"- {title}: could not be read")
            else:
                out.append(f"- {title}: {', '.join(items) or 'none'}")

    out += ["", "## Reports seen before", ""]
    groups = sorted(h.groups.values(), key=lambda g: -len(g.times))
    often = [g for g in groups if len(g.times) > 1]
    once = [g for g in groups if len(g.times) <= 1]
    for g in often[:RECURRING_MAX]:
        every = rhythm(g.times)
        out.append(f"- {g.checks}, {_times(len(g.times))}{', ' + every if every else ''} "
                   f"({_verdicts(g)}): {g.example}")
    for g in once[:ONE_OFF_MAX]:
        out.append(f"- {g.checks}, once ({_verdicts(g)}): {g.example}")
    left = max(0, len(often) - RECURRING_MAX) + max(0, len(once) - ONE_OFF_MAX)
    if left:
        out.append(f"- and {left} other kinds of report")
    for (user, ip), _ in h.new_logins.most_common(ONE_OFF_MAX):
        out.append(one_line(f"- login by {user} from {ip}, an address new at the time"))
    if len(h.new_logins) > ONE_OFF_MAX:
        out.append(f"- and {len(h.new_logins) - ONE_OFF_MAX} other logins from addresses new at the time")
    if not groups and not h.new_logins:
        out.append("- none")

    out += ["", "## SSH attacks", ""]
    hostile = {ip: a for ip, a in h.attackers.items() if not is_own(ip)}
    if not hostile:
        out.append("- none seen")
    else:
        days = max(h.hours / 24, 1.0)
        out.append(f"- {h.attack_reports} reports of failed logins (about {h.attack_reports / days:.0f} per day watched), "
                   f"from {len(hostile)} addresses; {sum(a[2] for a in hostile.values())} blocks")
        ranked = sorted(hostile.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))
        for ip, (reports, fails, blocks) in ranked[:ATTACKERS_MAX]:
            if reports > 1:
                out.append(one_line(f"- {ip}: {reports} reports, {fails} failures, {'blocked ' + _times(blocks) if blocks else 'never blocked'}"))
        subnets: dict[str, int] = defaultdict(int)
        for ip in hostile:
            subnets[_subnet(ip)] += 1
        for net, n in sorted(subnets.items(), key=lambda kv: -kv[1])[:5]:
            if n > 2:
                out.append(f"- {n} different addresses attacked from {net}")
    mine = sum(a[0] for ip, a in h.attackers.items() if is_own(ip))
    if mine:
        out.append(f"- failed logins from the admins' own addresses: {_times(mine)}")

    text = "\n".join(out)
    if len(text) > MAX_LEARNED:
        text = text[:MAX_LEARNED].rsplit("\n", 1)[0] + "\n- (cut at the size limit)"
    return text


def new_notes(h: History, known: Behaviour | None) -> list[str]:
    """Notes typed in watch runs since the last summary, to offer one by one."""
    since = _time(known.learned_at) if known and known.learned_at else None
    have = set(known.notes) if known else set()
    out: list[str] = []
    for ts, text in h.notes:
        t = _time(ts)
        if text and text not in have and text not in out and not (since and t and t <= since):
            out.append(text)
    return out


# --------------------------------------------------------------------------- for the AI

def for_agent(b: Behaviour) -> tuple[str, str]:
    """(learned text, notes) as the model gets them. The caller wraps the first
    as untrusted."""
    notes = "\n".join(f"- {n}" for n in b.notes)
    return b.learned[:MAX_LEARNED], notes[:MAX_NOTES]
