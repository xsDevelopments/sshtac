"""The watch-mode decision loop. Pure logic: no tmux, no terminal.

For each complete delta report:

  report ─▶ AI (with queries) ─▶ validate each action ─▶ autonomy + policy
                                       │                    ├─ auto:    execute now
                                       └─ invalid: rejected ├─ approve: held for a human
                                                            └─ shadow:  logged as "would have"

Safety rules enforced here, whatever the model says:
- only `validate.check_action` output is ever sent, and `Helper.run` checks the
  words against the allow-list once more;
- nothing executes while paused (client side), and the server's pause flag is
  set too, so the server refuses as well;
- the circuit breaker drops the run to `propose` and pages;
- the spend ceiling stops the run.

The tmux front end (app.py) and the replay harness (replay.py) both drive this.
"""

from __future__ import annotations

import collections
import random
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from sshtac import __version__
from sshtac.watch import agent as agent_mod
from sshtac.watch import profile as profile_mod
from sshtac.watch import learn, runs
from sshtac.watch.stream import Delta, DeltaParser, Heartbeat, Info, Malformed
from sshtac.watch.validate import Invalid, Rules, check_action, check_query, parse_networks

HEARTBEAT_LOG_EVERY = 10  # log one heartbeat in N (sampled)
MAX_NOTES = 20
MAX_SIGNATURES = 1000  # distinct reports the repeat breaker remembers
RECENT_VERDICTS = 10  # what /ask sees of the run's history
REPEAT_WINDOW = 3600.0  # repeats this close together trip the breaker; slower ones are only skipped


@dataclass
class Held:
    id: str
    verb: str
    words: list[str]
    reason: str
    report_id: str
    report_at: float
    held_at: float
    why_held: str


@dataclass
class EngineState:
    paused: bool = False
    pause_reason: str = ""
    autonomy: str = "propose"  # current; the breaker can drop "auto" to "propose"
    breaker: str = ""  # why it tripped, or ""
    stopped: str = ""  # why the run ended, or ""
    spend: float = 0.0
    last_heartbeat: float = 0.0
    heartbeat_alarm: bool = False
    heartbeats: int = 0
    # Delta.signature -> [times seen, the most recent arrival times (limit + 1 of them), its verdicts]
    repeats: dict[str, list[Any]] = field(default_factory=dict)
    action_seq: int = 0
    tokens: dict[str, int] = field(default_factory=lambda: dict(input=0, output=0, cache_read=0, cache_write=0))
    api_calls: int = 0
    anomalies: int = 0
    verdicts: collections.Counter = field(default_factory=collections.Counter)
    counts: collections.Counter = field(default_factory=collections.Counter)
    executed_at: collections.deque = field(default_factory=collections.deque)  # for max_actions_per_hour
    containment: list[float] = field(default_factory=list)
    blocks: dict[str, dict[str, Any]] = field(default_factory=dict)  # ip -> {action_id, until}
    executed: dict[str, dict[str, Any]] = field(default_factory=dict)  # action_id -> details
    reversed: set = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    pauses: int = 0
    breaker_trips: int = 0
    reconnects: int = 0
    last_verdict: str = ""
    last_rationale: str = ""
    last_report: str = ""
    recent: collections.deque = field(default_factory=lambda: collections.deque(maxlen=RECENT_VERDICTS))
    asks: int = 0


class Engine:
    def __init__(
        self,
        resolved: dict[str, Any],
        *,
        run_id: str,
        helper: Any,
        client: Any,
        log: Callable[..., None],
        redact: Callable[[str], str] = lambda s: s,
        notify: Callable[[str, str], None] = lambda colour, text: None,
        clock: Callable[[], float] = time.time,
        pager: Callable[[list[str]], None] | None = None,
        behaviour: learn.Behaviour | None = None,
    ):
        self.p = resolved
        self.run_id = run_id
        self.helper = helper
        self.log = lambda kind, **f: log(kind, run_id=run_id, **f)
        self.redact = redact
        self.notify = notify
        self.clock = clock
        self.pager = pager or _run_pager
        self.rng = random.Random()
        self.parser = DeltaParser()
        self.state = EngineState(autonomy=resolved["autonomy"])
        self.held: dict[str, Held] = {}
        self.rules = Rules(ttl_min=resolved["block_ttl_min"], ttl_max=resolved["block_ttl_max"],
                           ttl_default=resolved["block_ttl_default"])
        background, server_notes = learn.for_agent(behaviour) if behaviour else ("", "")
        self.behaviour = behaviour
        self.agent = agent_mod.Agent(
            client, resolved["model"], effort=resolved["effort"], thinking=resolved["thinking"],
            max_tokens=resolved["max_output_tokens"], max_query_rounds=resolved["max_query_rounds"],
            objectives=resolved["objectives"], background=background, server_notes=server_notes,
        )
        self.prices = profile_mod.prices(resolved)
        self.config_hash = profile_mod.config_hash(resolved)
        self.started = clock()
        self._lock = threading.RLock()
        self.on_change: Callable[[], None] = lambda: None
        self.on_briefing: Callable[[str], None] = lambda text: None

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> None:
        """Fetch the server's never-block list and write the run header."""
        server_list = self.helper.never_block()
        self.rules.never_block = parse_networks(server_list + list(self.p["never_block"]))
        if not self.rules.never_block:
            raise RuntimeError("the server's never-block list is empty; refusing to run (check never-block.conf)")
        self.state.last_heartbeat = self.clock()
        self.log("run_start", profile=self.p["name"], config=self.p, config_hash=self.config_hash,
                 prompt_version=agent_mod.prompt_version(), version=__version__,
                 never_block=[str(n) for n in self.rules.never_block],
                 behaviour=({"learned": self.behaviour.learned_at, "hash": self.behaviour.digest()}
                            if self.behaviour else None))
        self.notify("bold", f"watch run {self.run_id}: profile {self.p['name']} ({self.p['autonomy']}), "
                            f"host {self.p['host']}, config {self.config_hash}")
        self._changed()

    def stop(self, reason: str) -> dict[str, Any]:
        with self._lock:
            if self.state.stopped:
                return self.summary()
            self.state.stopped = reason
            for h in list(self.held.values()):
                self.log("action_expired", action_id=h.id, verb=h.verb, words=h.words, detail="run stopped while held")
            self.held.clear()
        summary = self.summary()
        self.log("run_end", reason=reason, summary=summary)
        # A closed watch window (SIGHUP) leaves no terminal to write to: the
        # summary must still get back to the caller, which saves it.
        try:
            self.notify("bold", f"watch run stopped: {reason}")
        except OSError:
            pass
        self.on_briefing(self.briefing(f"Watch mode stopped ({reason})."))
        self._changed()
        return summary

    # ------------------------------------------------------------------ input

    def feed_line(self, line: str) -> None:
        for ev in self.parser.feed(line):
            self.on_event(ev)

    def reconnected(self, attempt: int, detail: str = "") -> None:
        with self._lock:
            self.state.reconnects += 1
        for ev in self.parser.reset("the diagnostic connection restarted"):
            self.on_event(ev)
        self.log("reconnect", attempt=attempt, detail=detail)

    def on_event(self, ev: Any) -> None:
        if isinstance(ev, Heartbeat):
            with self._lock:
                self.state.last_heartbeat = self.clock()
                self.state.heartbeats += 1
                n = self.state.heartbeats
                cleared = self.state.heartbeat_alarm
                self.state.heartbeat_alarm = False
            if cleared:
                self.notify("green", "heartbeat is back")
                self.log("heartbeat_restored", server_ts=ev.ts)
            if n == 1 or n % HEARTBEAT_LOG_EVERY == 0:
                self.log("heartbeat", server_ts=ev.ts, count=n)
            self._changed()
        elif isinstance(ev, Delta):
            self.handle_delta(ev)
        elif isinstance(ev, Info):
            self.log("diagnostic_info", text=ev.text)
            if not ev.text.startswith("- "):  # a list's items: only in the diagnostic and log panes
                self.notify("dim", f"server: {ev.text}")
        elif isinstance(ev, Malformed):
            self.log("report_malformed", reason=ev.reason)
            self.notify("yellow", ev.reason)

    def tick(self) -> None:
        """Called about once a second: heartbeat watchdog and duration limit."""
        now = self.clock()
        with self._lock:
            if self.state.stopped:
                return
            gap = now - self.state.last_heartbeat
            limit = self.p["heartbeat_misses"] * self.p["poll_interval"]
            alarm = gap > limit and not self.state.heartbeat_alarm
            if alarm:
                self.state.heartbeat_alarm = True
            over = self.p["duration_hours"] and now - self.started >= self.p["duration_hours"] * 3600
        if alarm:
            self.log("heartbeat_missing", seconds=round(gap))
            self.notify("boldred", f"NO HEARTBEAT for {gap:.0f}s: the diagnostic loop or the connection is down")
            self.page(f"no heartbeat for {gap:.0f}s")
            self._changed()
        if over:
            self.stop("duration reached")

    # ------------------------------------------------------------------ the decision

    def handle_delta(self, d: Delta) -> None:
        received = self.clock()
        report = self.redact(d.text)
        with self._lock:
            if self.state.stopped:
                return
            self.state.anomalies += 1
            self.state.last_report = report
            # Counted per distinct report, not "in a row": a job that alternates two
            # reports still repeats, and a new finding still reaches the AI.
            sig = d.signature
            limit = self.p["circuit_breaker"]["max_repeat_invocations"]
            seen = self.state.repeats.pop(sig, None) or [0, collections.deque(maxlen=limit + 1), set()]
            seen[0] += 1
            seen[1].append(received)
            self.state.repeats[sig] = seen  # most recent last
            if len(self.state.repeats) > MAX_SIGNATURES:
                del self.state.repeats[next(iter(self.state.repeats))]
            repeat, times, verdicts = seen
            # A runaway (the same report every few minutes) trips the breaker. A slow,
            # recurring one (a scanner back every hour or two) is only skipped: tripping
            # on it left the next real attack held for approval.
            fast = len(times) == limit + 1 and times[-1] - times[0] <= REPEAT_WINDOW
            # Judged benign every time: noise, not a runaway. Seen live: one new snap
            # unit, reported every cycle, held every later action for approval.
            benign = verdicts == {"benign"}
            paused = self.state.paused
        self.log("delta_report", report_id=d.report_id, server_ts=d.ts, triggered=list(d.triggered), text=report)
        self.notify("cyan", f"anomaly {d.report_id}: {d.fingerprint}")
        if paused:
            self.log("delta_skipped", report_id=d.report_id, detail="paused: not sent to the AI")
            self.notify("dim", "  paused: not sent to the AI")
            return
        if repeat > limit:
            if fast and not benign:
                self.trip_breaker(f"the same anomaly ({d.fingerprint}) {limit + 1} times within an hour")
            self.log("delta_skipped", report_id=d.report_id, detail=f"repeat {repeat} > {limit}{', benign' if benign else ''}")
            self.notify("dim", f"  same anomaly {repeat} times{', judged benign' if benign else ''}: not sent to the AI")
            return
        if self.state.spend >= self.p["spend_ceiling_usd"]:
            self.stop("spend ceiling reached")
            return

        try:
            decision = self.agent.decide(report, report_id=d.report_id, context=self.context(),
                                         notes=list(self.state.notes), run_query=self._query)
        except Exception as e:  # API down, bad key, …: the loop keeps watching
            from sshtac.llm import describe_error

            err = describe_error(e)
            with self._lock:
                self.state.verdicts["error"] += 1
                verdicts.add("error")
            self.log("model_error", report_id=d.report_id, error=err)
            self.notify("red", f"  model call failed: {err}")
            self._changed()
            return
        self._account(decision, d.report_id)
        if decision.error:
            with self._lock:
                self.state.verdicts["error"] += 1
                verdicts.add("error")
            self.log("model_failed", report_id=d.report_id, error=decision.error, refused=decision.refused)
            self.notify("yellow", f"  no decision: {decision.error}")
        else:
            with self._lock:
                self.state.verdicts[decision.verdict] += 1
                verdicts.add(decision.verdict)
                self.state.last_verdict, self.state.last_rationale = decision.verdict, decision.rationale
                self.state.recent.append({"at": received, "report_id": d.report_id, "what": d.fingerprint,
                                          "verdict": decision.verdict, "rationale": decision.rationale})
            self.log("verdict", report_id=d.report_id, verdict=decision.verdict, rationale=decision.rationale,
                     actions=decision.actions, queries=decision.queries_run, rounds=decision.rounds,
                     discarded_actions=decision.discarded_actions, served_by=decision.served_by)
            colour = {"benign": "green", "suspicious": "yellow", "active_attack": "boldred"}[decision.verdict]
            self.notify(colour, f"  verdict: {decision.verdict}: {decision.rationale}")
            ran = self.state.counts["executed"]
            for a in decision.actions:
                self.process_action(a, d.report_id, received)
            if self.state.counts["executed"] > ran:
                # Contained: if it comes back once the block expires, the AI sees it afresh.
                # Seen live: a scanner blocked for an hour returned and was only skipped.
                with self._lock:
                    self.state.repeats.pop(sig, None)
        if self.state.spend >= self.p["spend_ceiling_usd"]:
            self.stop("spend ceiling reached")
        self._changed()

    def _account(self, decision: agent_mod.Decision, report_id: str) -> None:
        u = decision.usage
        tokens = {"input": u.get("input_tokens", 0), "output": u.get("output_tokens", 0),
                  "cache_read": u.get("cache_read_input_tokens", 0), "cache_write": u.get("cache_creation_input_tokens", 0)}
        cost = runs.cost_usd(tokens, self.prices)
        with self._lock:
            for k, v in tokens.items():
                self.state.tokens[k] += v
            self.state.api_calls += len(decision.requests)
            self.state.spend = round(self.state.spend + cost, 6)
        for r in decision.requests:
            self.log("api_request", report_id=report_id, model=self.p["model"], **r)
        self.log("api_usage", report_id=report_id, tokens=tokens, cost_usd=cost, spend_usd=self.state.spend,
                 seconds=decision.seconds)

    def _query(self, what: str, args: list[str]) -> str:
        try:
            words = check_query(what, args)
        except Invalid as e:
            self.log("query_rejected", query=what, args=args, reason=str(e))
            return f"[sshtac] query rejected: {e}"
        res = self.helper.run(words)
        out = self.redact(res.stdout if res.code == 0 else f"(query failed: {(res.stderr or res.stdout).strip()[:300]})")
        self.log("query", words=words, code=res.code, chars=len(out),
                 **({"error": (res.stderr or res.stdout).strip()[:300]} if res.code else {}))
        self.notify("dim", f"  query: {' '.join(words)} ({len(out)} chars)")
        return out

    def process_action(self, a: dict[str, Any], report_id: str, report_at: float) -> None:
        with self._lock:
            self.state.action_seq += 1
            aid = f"A{self.state.action_seq}"
        verb, args, reason = a.get("verb"), a.get("args"), str(a.get("reason", ""))[:500]
        try:
            words = check_action(verb, args, self.rules)
        except Invalid as e:
            self._reject(aid, verb, args, str(e), report_id)
            return
        if verb == "block_ip" and words[2] in self.state.blocks and self.state.blocks[words[2]]["until"] > self.clock():
            self._reject(aid, verb, args, f"{words[2]} is already blocked by this run", report_id)
            return
        if verb == "block_ip" and words[2] in self.state.blocks:
            # Back after its block expired (seen live: one returned the minute
            # its hour was up): each block lasts twice as long as the one before.
            prior = self.state.blocks[words[2]]
            ttl = min(max(int(words[3]), 2 * prior["ttl"]), self.rules.ttl_max)
            if ttl > int(words[3]):
                self.notify("dim", f"  {words[2]} was blocked before ({prior['action_id']}): {words[3]}s → {ttl}s")
                reason = f"{reason} [ttl {words[3]}s → {ttl}s: blocked before by {prior['action_id']}]"
                words = [*words[:3], str(ttl)]
        lo, hi = self.p["ttl_warble"]
        if verb == "block_ip" and (lo or hi):
            # The operator's /block keeps its exact TTL; this is only for the AI's blocks.
            ttl = int(words[3]) + self.rng.randint(lo, hi)
            words = [*words[:3], str(min(max(ttl, self.rules.ttl_min), self.rules.ttl_max))]
        policy = self.p["policy"][str(verb)]
        with self._lock:
            autonomy, paused, breaker = self.state.autonomy, self.state.paused, self.state.breaker
        if autonomy == "shadow":
            with self._lock:
                self.state.counts["shadow"] += 1
            self.log("action_shadow", action_id=aid, verb=verb, words=words, reason=reason, report_id=report_id,
                     would=("execute" if policy == "auto" else "hold for approval"))
            self.notify("magenta", f"  [shadow] would {'run' if policy == 'auto' else 'propose'}: {' '.join(words[1:])}")
            return
        if paused:
            self._reject(aid, verb, args, "watch mode is paused", report_id)
            return
        if autonomy == "auto" and policy == "auto" and not breaker:
            if self._hour_count() >= self.p["circuit_breaker"]["max_actions_per_hour"]:
                self.trip_breaker(f"{self._hour_count()} actions in the last hour")
                self._hold(aid, str(verb), words, reason, report_id, report_at, "circuit breaker tripped")
                return
            self.execute(aid, str(verb), words, reason, report_id, report_at, origin="auto")
            return
        why = ("circuit breaker tripped" if breaker else "propose mode" if autonomy == "propose"
               else f"policy for {verb} is approve")
        self._hold(aid, str(verb), words, reason, report_id, report_at, why)

    def _hour_count(self) -> int:
        cutoff = self.clock() - 3600
        with self._lock:
            q = self.state.executed_at
            while q and q[0] < cutoff:
                q.popleft()
            return len(q)

    def _reject(self, aid: str, verb: Any, args: Any, why: str, report_id: str) -> None:
        with self._lock:
            self.state.counts["rejected"] += 1
        self.log("action_rejected", action_id=aid, verb=verb, args=args, reason=why, report_id=report_id)
        self.notify("red", f"  rejected proposal {aid} ({verb} {args}): {why}")

    @staticmethod
    def _target(words: list[str]) -> tuple[str, str]:
        """What an action acts on: (verb, target). TTLs and reasons don't count."""
        return words[1], (words[2] if len(words) > 2 else "")

    def _hold(self, aid: str, verb: str, words: list[str], reason: str, report_id: str, report_at: float, why: str) -> None:
        h = Held(aid, verb, words, reason, report_id, report_at, self.clock(), why)
        with self._lock:
            # The same attacker comes back while a proposal waits: one is enough.
            waiting = next((o.id for o in self.held.values() if self._target(o.words) == self._target(words)), None)
            if not waiting:
                self.held[aid] = h
                self.state.counts["held"] += 1
        if waiting:
            self.log("action_duplicate", action_id=aid, words=words, reason=reason, waiting=waiting, report_id=report_id)
            self.notify("dim", f"  {aid}: {' '.join(words[1:])} is already waiting as {waiting}")
            return
        self.log("action_held", action_id=aid, verb=verb, words=words, reason=reason, why=why, report_id=report_id)
        self.notify("boldyellow", f"  HELD {aid}: {' '.join(words[1:])} ({why}). F8 approve · F12 reject")
        self._changed()

    def execute(self, aid: str, verb: str, words: list[str], reason: str, report_id: str, report_at: float,
                origin: str) -> bool:
        with self._lock:
            if self.state.paused:
                blocked = "watch mode is paused"
            elif self.state.stopped:
                blocked = "the run has stopped"
            else:
                blocked = ""
        if blocked:
            self._reject(aid, verb, words, blocked, report_id)
            return False
        res = self.helper.run(words)
        result = res.result
        ok = result.get("result") == "ok"
        now = self.clock()
        with self._lock:
            if ok:
                self.state.counts["executed"] += 1
                if origin == "approved":
                    self.state.counts["approved"] += 1
                self.state.executed_at.append(now)
                if origin != "operator":
                    self.state.containment.append(now - report_at)
                self.state.executed[aid] = {"verb": verb, "words": words, "at": now, "origin": origin}
                if verb == "block_ip":
                    self.state.blocks[words[2]] = {"action_id": aid, "until": now + int(words[3]), "ttl": int(words[3])}
                elif verb == "unblock_ip":
                    prior = self.state.blocks.pop(words[2], None)
                    if prior:
                        self.state.reversed.add(prior["action_id"])
            else:
                self.state.counts["failed"] += 1
        self.log("action_executed" if ok else "action_failed", action_id=aid, verb=verb, words=words, reason=reason,
                 origin=origin, result=result, report_id=report_id, seconds_from_report=round(now - report_at, 2))
        self.notify("boldgreen" if ok else "red",
                    f"  {'RAN' if ok else 'FAILED'} {aid} ({origin}): {' '.join(words[1:])} → {result.get('result')}"
                    + (f": {result.get('detail')}" if result.get("detail") else ""))
        if ok and self._hour_count() >= self.p["circuit_breaker"]["max_actions_per_hour"] and not self.state.breaker:
            self.trip_breaker(f"{self._hour_count()} actions in the last hour")
        self._changed()
        return ok

    # ------------------------------------------------------------------ human controls

    def approve(self, aid: str | None = None) -> str:
        with self._lock:
            if not self.held:
                return "nothing is waiting for approval"
            h = self.held.pop(aid) if aid in self.held else self.held.pop(next(iter(self.held)))
            if self.state.paused:
                self.held[h.id] = h
                return "watch mode is paused: resume first (Shift+F9 or /resume)"
        self.log("action_approved", action_id=h.id, words=h.words)
        if h.verb == "block_ip":
            with self._lock:
                prior = self.state.blocks.get(h.words[2])
                active = prior if prior and prior["until"] > self.clock() else None
            if active:
                self.log("action_skipped", action_id=h.id, words=h.words, reason=f"already blocked by {active['action_id']}")
                self.notify("dim", f"  {h.id}: {h.words[2]} is already blocked by {active['action_id']}; not run again")
                self._changed()
                return f"{h.id}: already blocked by {active['action_id']}"
        self.execute(h.id, h.verb, h.words, h.reason, h.report_id, h.report_at, origin="approved")
        return f"approved {h.id}"

    def operator_action(self, verb: str, args: list[str]) -> str:
        """/block and /unblock: run now, as the human typed it. Validation and the
        never-block list still apply; autonomy, policy and the breaker don't."""
        try:
            words = check_action(verb, args, self.rules)
        except Invalid as e:
            return f"not run: {e}"
        with self._lock:
            if self.state.paused:
                return "watch mode is paused: resume first (Shift+F9 or /resume)"
            self.state.action_seq += 1
            aid = f"A{self.state.action_seq}"
        ok = self.execute(aid, verb, words, "operator command", "", self.clock(), origin="operator")
        return f"{aid}: {' '.join(words[1:])} {'done' if ok else 'failed'}"

    def reject(self, aid: str | None = None) -> str:
        with self._lock:
            if not self.held:
                return "nothing is waiting for approval"
            h = self.held.pop(aid) if aid in self.held else self.held.pop(next(iter(self.held)))
            self.state.counts["rejected_by_human"] += 1
        self.log("action_rejected_by_human", action_id=h.id, words=h.words)
        self.notify("yellow", f"  rejected {h.id}: {' '.join(h.words[1:])}")
        self._changed()
        return f"rejected {h.id}"

    def pause(self, reason: str) -> str:
        with self._lock:
            if self.state.paused or self.state.stopped:
                return "already paused" if self.state.paused else "stopped"
            self.state.paused, self.state.pause_reason = True, reason
            self.state.pauses += 1
        res = self.helper.run(["pause"])
        server = res.result.get("result")
        self.log("paused", reason=reason, server=server)
        self.notify("boldyellow", f"PAUSED ({reason}). Server flag: {server}. Resume with Shift+F9 or /resume.")
        self.on_briefing(self.briefing(f"Watch mode was paused ({reason}). You have the server."))
        self._changed()
        return "paused"

    def resume(self) -> str:
        with self._lock:
            if not self.state.paused or self.state.stopped:
                return "not paused"
            self.state.paused, self.state.pause_reason = False, ""
            # The repeat counter restarts: a human has looked at the situation.
            self.state.repeats.clear()
        res = self.helper.run(["resume"])
        self.log("resumed", server=res.result.get("result"))
        self.notify("green", f"resumed. Server flag cleared: {res.result.get('result')}")
        self._changed()
        return "resumed"

    def toggle_pause(self, reason: str) -> str:
        return self.resume() if self.state.paused else self.pause(reason)

    def add_note(self, text: str) -> str:
        text = self.redact(text.strip())[:500]
        if not text:
            return "empty note"
        reversed_id = ""
        if text.startswith("reversed "):
            reversed_id = text.split()[1].upper() if len(text.split()) > 1 else ""
            with self._lock:
                if reversed_id in self.state.executed:
                    self.state.reversed.add(reversed_id)
                else:
                    return f"no executed action {reversed_id} in this run"
        with self._lock:
            self.state.notes.append(text)
            del self.state.notes[:-MAX_NOTES]
        self.log("note", text=text, reversed=reversed_id or None)
        self._changed()
        return f"noted{f' ({reversed_id} marked as reversed)' if reversed_id else ''}; it goes with the next AI call"

    def ask(self, question: str) -> tuple[bool, str]:
        """`/ask`: the operator's question, answered in prose. Nothing it says is run.

        Returns (ok, text): the answer, or why there is none."""
        question = self.redact(question.strip())[:1000] or \
            "Brief me: how is everything going, and is there anything I should be concerned about?"
        with self._lock:
            if self.state.stopped:
                return False, "the run has stopped"
            if self.state.spend >= self.p["spend_ceiling_usd"]:
                return False, "the spend ceiling is reached: no more AI calls in this run"
            self.state.asks += 1
            n = self.state.asks
            report = self.state.last_report
        rid = f"ask{n}"
        self.log("ask", report_id=rid, question=question)
        try:
            d = self.agent.ask(question, facts=self.ask_facts(), report=report[:6000], report_id="latest")
        except Exception as e:
            from sshtac.llm import describe_error

            err = describe_error(e)
            self.log("model_error", report_id=rid, error=err)
            return False, f"model call failed: {err}"
        self._account(d, rid)
        if self.state.spend >= self.p["spend_ceiling_usd"]:
            self.stop("spend ceiling reached")
        self._changed()
        if d.error:
            self.log("model_failed", report_id=rid, error=d.error, refused=d.refused)
            return False, d.error
        self.log("answer", report_id=rid, question=question, answer=d.answer, served_by=d.served_by)
        return True, d.answer

    def ask_facts(self) -> str:
        """Everything /ask's answer may draw on, as trusted text. The verdict
        rationales are the model's own words about untrusted reports."""
        now = self.clock()
        with self._lock:
            s = self.state
            hb = f"{int(now - s.last_heartbeat)}s ago" if s.last_heartbeat else "none yet"
            state = [f"autonomy {s.autonomy}"]
            if s.paused:
                state.append(f"PAUSED ({s.pause_reason})")
            if s.breaker:
                state.append(f"CIRCUIT BREAKER TRIPPED ({s.breaker})")
            if s.heartbeat_alarm:
                state.append("HEARTBEAT MISSING: the diagnostic loop or connection may be down")
            recent = [f"{_iso(r['at'])} {r['report_id']} ({r['what']}): {r['verdict']}: {r['rationale'][:600]}"
                      for r in s.recent]
            done = [f"{_iso(e['at'])} {aid} ({e.get('origin', '?')}): {' '.join(e['words'][1:])}"
                    + (" [later reversed]" if aid in s.reversed else "")
                    for aid, e in list(s.executed.items())[-20:]]
            notes = list(s.notes[-10:])
            lines = [
                f"- now: {_iso(now)}; run {self.run_id} started {_iso(self.started)} "
                f"({(now - self.started) / 3600:.1f} h ago), profile {self.p['name']}, host {self.p['host']}",
                f"- state: {'; '.join(state)}; last heartbeat {hb}",
                f"- anomalies reported: {s.anomalies}; verdicts: "
                + (", ".join(f"{k} {v}" for k, v in s.verdicts.items()) or "none"),
                "- actions: " + (", ".join(f"{k} {v}" for k, v in s.counts.items() if v) or "none"),
                f"- AI spend ${s.spend:.2f} of ${self.p['spend_ceiling_usd']:.2f}",
                f"- reconnects: {s.reconnects}; breaker trips: {s.breaker_trips}; pauses: {s.pauses}",
                "- recent verdicts, oldest first:\n" + ("\n".join(f"  {r}" for r in recent) or "  none"),
                "- actions executed, oldest first:\n" + ("\n".join(f"  {x}" for x in done) or "  none"),
            ]
            if notes:
                lines.append("- operator notes this run:\n" + "\n".join(f"  {x}" for x in notes))
        return "\n".join(lines) + "\n" + self.context()

    def reset_breaker(self) -> str:
        with self._lock:
            if not self.state.breaker:
                return "the circuit breaker is not tripped"
            self.state.breaker = ""
            self.state.autonomy = self.p["autonomy"]
            self.state.repeats.clear()
        self.log("breaker_reset")
        self.notify("green", f"circuit breaker reset; autonomy back to {self.p['autonomy']}")
        self._changed()
        return "breaker reset"

    def trip_breaker(self, reason: str) -> None:
        with self._lock:
            if self.state.breaker:
                return
            self.state.breaker = reason
            self.state.breaker_trips += 1
            if self.state.autonomy == "auto":
                self.state.autonomy = "propose"
        self.log("breaker_tripped", reason=reason, autonomy=self.state.autonomy)
        self.notify("boldred", f"CIRCUIT BREAKER TRIPPED: {reason}. The run is now in propose mode: every action waits for you.")
        self.page(f"circuit breaker: {reason}")
        self.on_briefing(self.briefing(f"The watch-mode circuit breaker tripped ({reason})."))
        self._changed()

    def page(self, reason: str) -> None:
        tmpl = self.p["circuit_breaker"]["page_command"]
        if not tmpl:
            self.log("page", reason=reason, command=None)
            return
        values = {"run_id": self.run_id, "host": self.p["host"], "reason": reason}
        try:
            cmd = tmpl.format(**{k: shlex.quote(v) for k, v in values.items()})
        except (KeyError, IndexError, ValueError) as e:
            self.log("page_failed", reason=reason, error=f"bad page_command: {e}")
            return
        self.log("page", reason=reason, command=cmd)
        try:
            self.pager(["/bin/sh", "-c", cmd])
        except Exception as e:
            self.log("page_failed", reason=reason, error=str(e))
            self.notify("red", f"page command failed: {e}")

    # ------------------------------------------------------------------ views

    def context(self) -> str:
        now = self.clock()
        with self._lock:
            s = self.state
            blocks = [f"{ip} ({b['action_id']}, {max(0, int(b['until'] - now))}s left)"
                      for ip, b in s.blocks.items() if b["until"] > now]
            done = [f"{aid}: {' '.join(e['words'][1:])}" for aid, e in list(s.executed.items())[-15:]]
            held = [f"{h.id}: {' '.join(h.words[1:])}" for h in self.held.values()]
            pol = ", ".join(f"{k}={v}" for k, v in self.p["policy"].items())
        return "\n".join([
            f"- host: {self.p['host']}; autonomy now: {s.autonomy}; policy: {pol}",
            f"- block TTL default {self.rules.ttl_default}s (allowed {self.rules.ttl_min}-{self.rules.ttl_max}s)",
            "- re-blocking an address this run blocked before doubles its last TTL automatically",
            f"- actions executed this run: {'; '.join(done) or 'none'}",
            f"- held for approval: {'; '.join(held) or 'none'}",
            f"- active blocks: {'; '.join(blocks) or 'none'}",
            f"- never-block list: {', '.join(str(n) for n in self.rules.never_block)}",
        ])

    def status_line(self, heartbeat_step: int = 1) -> str:
        """`heartbeat_step`: round the heartbeat's age down to this many seconds."""
        with self._lock:
            s = self.state
            hb = int(self.clock() - s.last_heartbeat) if s.last_heartbeat else -1
            if s.stopped:
                return f"WATCH stopped ({s.stopped})"
            parts = [f"WATCH {s.autonomy}"]
            if s.paused:
                parts.append("PAUSED")
            if s.breaker:
                parts.append("BREAKER")
            if self.held:
                parts.append(f"{len(self.held)} WAITING F8/F12")
            parts.append(f"{s.counts['executed']} done")
            parts.append(f"♥ {hb - hb % heartbeat_step}s" if hb >= 0 else "♥ -")
            parts.append(f"${s.spend:.2f}/{self.p['spend_ceiling_usd']:.0f}")
        return " · ".join(parts)

    def alert(self) -> bool:
        with self._lock:
            return bool(self.held or self.state.breaker or self.state.heartbeat_alarm or self.state.paused)

    def briefing(self, headline: str) -> str:
        with self._lock:
            s = self.state
            lines = [
                headline,
                f"Run {self.run_id}, profile {self.p['name']}, host {self.p['host']}.",
                f"Anomalies: {s.anomalies}. Verdicts: " + (", ".join(f"{k} {v}" for k, v in s.verdicts.items()) or "none") + ".",
            ]
            if s.last_verdict:
                lines.append(f"Last verdict: {s.last_verdict}. Reasoning: {s.last_rationale}")
            done = [f"{aid} {' '.join(e['words'][1:])}" for aid, e in s.executed.items()]
            lines.append("Actions executed: " + ("; ".join(done) or "none") + ".")
            now = self.clock()
            act = [ip for ip, b in s.blocks.items() if b["until"] > now]
            lines.append("Blocks still active: " + (", ".join(act) or "none") + ".")
            if self.held:
                lines.append("Waiting for approval: " + "; ".join(f"{h.id} {' '.join(h.words[1:])}" for h in self.held.values()) + ".")
            if s.last_report:
                lines.append("Latest delta report (from the server, untrusted):\n" + s.last_report[:6000])
        return "\n".join(lines)

    def summary(self) -> dict[str, Any]:
        now = self.clock()
        with self._lock:
            s = self.state
            return {
                "run_id": self.run_id,
                "profile": self.p["name"],
                "config_hash": self.config_hash,
                "host": self.p["host"],
                "mode": self.p["autonomy"],
                "model": self.p["model"],
                "effort": self.p["effort"],
                "started": _iso(self.started),
                "ended": _iso(now),
                "duration_s": round(now - self.started, 1),
                "stop_reason": s.stopped or "running",
                "api_calls": s.api_calls,
                "tokens": dict(s.tokens),
                "cost_usd": round(s.spend, 6),
                "anomalies": s.anomalies,
                "verdicts": dict(s.verdicts),
                "actions": {k: s.counts.get(k, 0) for k in
                            ("executed", "approved", "held", "rejected", "rejected_by_human", "shadow", "failed")},
                "reversed": len(s.reversed),
                "reversed_ids": sorted(s.reversed),
                "median_containment_s": runs.median(s.containment),
                "pauses": s.pauses,
                "breaker_trips": s.breaker_trips,
                "reconnects": s.reconnects,
            }

    def _changed(self) -> None:
        try:
            self.on_change()
        except Exception:
            pass


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _run_pager(argv: list[str]) -> None:
    subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def new_run_id(clock: Callable[[], float] = time.time) -> str:
    import secrets

    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(clock())) + "-" + secrets.token_hex(2)
