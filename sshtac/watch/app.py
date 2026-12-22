"""Watch mode in tmux: the F9 launcher and the processes of the watch window.

    ┌────────────────────────────┬──────────────────────┐
    │ diagnostic (_watch-diag)   │ log (_watch-log)     │
    │ ssh … sysx-agent diagnostic│ verdicts, actions,   │
    │ with reconnect + backoff;  │ rejections           │
    │ forwards lines to engine   ├──────────────────────┤
    │                            │ control (_watch-     │
    │                            │ engine): launcher,   │
    │                            │ status, approvals,   │
    │                            │ /note                │
    └────────────────────────────┴──────────────────────┘

F9 opens a `watch` window in the host's session and runs the launcher there;
once a run is going, F9 switches between the main window and the watch window.
Shift+F9 pauses/resumes, Ctrl+F9 stops. F8/F12 in the watch window approve or
reject a held action. The engine owns a Unix socket (<session>-w.sock) for the
diagnostic pane, the log pane and the key bindings.
"""

from __future__ import annotations

import contextlib
import copy
import hmac
import json
import os
import queue
import secrets
import select
import signal
import subprocess
import sys
import termios
import threading
import time
import tty
from pathlib import Path
from typing import Any

from sshtac import ipc, runtime
from sshtac.audit import AuditLog
from sshtac.config import Config
from sshtac.launcher import CREDENTIAL_VARS, ssh_destination, tac_argv, tac_env
from sshtac.pipeline import redact, strip
from sshtac.tmuxctl import Tmux, TmuxError
from sshtac.ui import ChatUI, style
from sshtac.watch import profile as P
from sshtac.watch import learn, runs
from sshtac.watch.engine import Engine, new_run_id
from sshtac.watch.helper import Helper, Target

WINDOW_NAME = "watch"
WINDOW_OPT = "@sshtac_watch_window"
STATUS_OPT = "@sshtac_watch_status"
ALERT_OPT = "@sshtac_watch_alert"
HEARTBEAT_STEP = 10  # the status line shows the heartbeat's age in steps this long
DEFAULT_PROFILE = "bedding-in"


def socket_path(cfg: Config, session: str) -> Path:
    return runtime.socket_path(cfg.tmux_socket, f"{session}-w")


def _pane_env_args(extra: dict[str, str]) -> list[str]:
    env = {**tac_env(), **extra}
    return [a for k, v in env.items() for a in ("-e", f"{k}={v}")]


def _window_alive(tmux: Tmux, window: str | None) -> bool:
    if not window:
        return False
    out = tmux.run("display-message", "-p", "-t", window, "#{window_id}", check=False).strip()
    return out == window


# ============================================================================ key handler

def key(session: str, cfg: Config, action: str, profile: str | None = None, start: bool = False) -> int:
    """`sshtac _watch-key --session S <action>`: what the F9 family of keys does.

    start: open a new watch window that starts `profile` without asking."""
    tmux = Tmux(cfg.tmux_socket)
    runtime.check_session_name(session)
    win = tmux.get_option(session, WINDOW_OPT)
    alive = _window_alive(tmux, win)
    if action == "open":
        if alive:
            current = tmux.display(f"={session}:", "#{window_id}")
            if current == win:
                shell = tmux.get_option(session, "@sshtac_shell_pane")
                target = tmux.display(shell, "#{window_id}") if shell else f"={session}:0"
                tmux.run("select-window", "-t", target, check=False)
            else:
                tmux.run("select-window", "-t", win)
            return 0
        argv = tac_argv() + ["--socket", cfg.tmux_socket, "_watch-engine", "--session", session]
        if profile:
            argv += ["--profile", profile]
            if start:
                argv.append("--start")
        out = tmux.run("new-window", "-t", f"={session}:", "-n", WINDOW_NAME, "-P", "-F", "#{window_id}",
                       *_pane_env_args({}), *argv).strip()
        tmux.set_option(session, WINDOW_OPT, out)
        tmux.run("set-option", "-w", "-t", out, "automatic-rename", "off", check=False)
        return 0
    msg = {"pause": {"cmd": "toggle_pause"}, "stop": {"cmd": "stop"},
           "approve": {"cmd": "approve"}, "reject": {"cmd": "reject"}}.get(action)
    if msg is None:
        print(f"sshtac: unknown watch key action {action!r}", file=sys.stderr)
        return 2
    try:
        reply = ipc.request(socket_path(cfg, session), msg, timeout=15)
    except (ipc.IPCError, runtime.RuntimeDirError, OSError):
        tmux.display_message(f"={session}:", "watch mode is not running (F9 starts it)")
        return 1
    if reply.get("message"):
        tmux.display_message(f"={session}:", f"watch: {reply['message']}")
    return 0 if reply.get("ok") else 1


def start_all(sessions: list[str], cfg: Config, profile: str, gap: float = 3.0) -> int:
    """`sshtac watch start`: start watch mode in running sessions, without the form.

    A session whose watch window is already open is left alone."""
    tmux = Tmux(cfg.tmux_socket)
    started = 0
    for session in sessions:
        if _window_alive(tmux, tmux.get_option(session, WINDOW_OPT)):
            print(f"{session}: its watch window is already open, left alone")
            continue
        if started:
            time.sleep(gap)  # not every connection at once: they may share a jump host
        key(session, cfg, "open", profile, start=True)
        started += 1
        print(f"{session}: starting with profile {profile}", flush=True)
    return 0


# ============================================================================ launcher

EDITABLE = (
    ("host", "target host (empty = this session's ssh host)"),
    ("ssh_user", "user the agent key logs in as"),
    ("ssh_key", "agent key"),
    ("ssh_port", "SSH port (0 = default)"),
    ("autonomy", "auto | propose | shadow"),
    ("policy.block_ip", "auto | approve"),
    ("policy.unblock_ip", "auto | approve"),
    ("policy.kill_pid", "auto | approve"),
    ("policy.revoke_session", "auto | approve"),
    ("policy.isolate_host", "auto | approve"),
    ("poll_interval", "seconds between diagnostic cycles"),
    ("thresholds", "overrides, e.g. SSH_FAIL_PER_IP=5,WEB_5XX=50 (empty = server defaults)"),
    ("block_ttl_default", "seconds"),
    ("ttl_warble", "min max: seconds added at random to each AI block (0 0 = exact)"),
    ("model", "model ID"),
    ("effort", "low | medium | high | xhigh | max"),
    ("thinking", "adaptive | off"),
    ("max_output_tokens", "per model call"),
    ("max_query_rounds", "read-only query rounds per anomaly"),
    ("objectives", "mission notes for the AI (end multi-line input with a line of just .)"),
    ("circuit_breaker.max_actions_per_hour", "then drop to propose and page"),
    ("circuit_breaker.max_repeat_invocations", "AI calls on the same anomaly (more within an hour trip the breaker)"),
    ("circuit_breaker.page_command", "{run_id} {host} {reason} are filled in"),
    ("duration_hours", "0 = until stopped"),
    ("spend_ceiling_usd", "stop the run at this API spend"),
)


def _get(p: dict[str, Any], field: str) -> Any:
    cur: Any = p
    for part in field.split("."):
        cur = cur[part]
    return cur


def _set(p: dict[str, Any], field: str, raw: str) -> None:
    parts = field.split(".")
    target = p
    for part in parts[:-1]:
        target = target[part]
    old = target[parts[-1]]
    if field == "thresholds":
        val: Any = {}
        for item in filter(None, (s.strip() for s in raw.replace(" ", ",").split(","))):
            k, sep, v = item.partition("=")
            if not sep or not v.strip().isdigit():
                raise P.ProfileError(f"thresholds: expected KEY=number, got {item!r}")
            val[k.strip().upper()] = int(v)
    elif field == "ttl_warble":
        try:
            val = [int(x) for x in raw.replace(",", " ").split()]
        except ValueError:
            val = []
        if len(val) != 2:
            raise P.ProfileError("ttl_warble: expected two whole numbers, min and max, e.g. -200 1000")
    elif isinstance(old, bool):
        val = raw.strip().lower() in ("1", "true", "yes", "on")
    elif isinstance(old, int):
        try:
            val = int(raw)
        except ValueError:
            raise P.ProfileError(f"{field} must be a whole number") from None
    elif isinstance(old, float):
        try:
            val = float(raw)
        except ValueError:
            raise P.ProfileError(f"{field} must be a number") from None
    else:
        val = raw.strip() if field != "objectives" else raw
    target[parts[-1]] = val


def _show(v: Any) -> str:
    if isinstance(v, list) and len(v) == 2 and all(isinstance(x, int) for x in v):
        return f"{v[0]} {v[1]}"
    if isinstance(v, dict):
        return ", ".join(f"{k}={x}" for k, x in v.items()) or "(server defaults)"
    if isinstance(v, str):
        one = v.strip().replace("\n", " ⏎ ")
        return (one[:70] + "…") if len(one) > 70 else (one or "(empty)")
    return str(v)


class Launcher:
    def __init__(self, ui: ChatUI, session_host: str | None, profile_name: str | None):
        self.ui = ui
        self.session_host = session_host
        self.name = profile_name or DEFAULT_PROFILE

    def say(self, text: str, colour: str | None = None) -> None:
        self.ui.say(text, colour, trusted=True)

    def ask(self, prompt: str) -> str:
        return self.ui.read_line(prompt)

    def pick_profile(self) -> dict[str, Any]:
        while True:
            names = [n for n, _ in P.available()]
            self.say("Watch-mode profiles: " + "  ".join(names), "dim")
            ans = self.ask(f"Profile [{self.name}]: ").strip() or self.name
            try:
                p = P.load(ans)
                self.name = ans
                return p
            except P.ProfileError as e:
                self.say(str(e), "red")

    def render(self, p: dict[str, Any], menu: bool = True) -> None:
        host = p["host"] or f"{self.session_host or '?'} (this session)"
        self.say("─" * 60, "dim")
        self.say(f"WATCH MODE — profile {p['name']}" + (f": {p['description']}" if p["description"] else ""), "bold")
        for i, (field, hint) in enumerate(EDITABLE, 1):
            val = host if field == "host" else _show(_get(p, field))
            colour = "boldyellow" if field == "autonomy" else None
            self.say(f" {i:2d}  {field:<40} {val}", colour)
        if menu:
            self.say("Enter = start (after a connection test) · <number> = edit · s = save as profile · "
                     "p = other profile · t = test connection · q = cancel", "dim")

    def edit(self, p: dict[str, Any], field: str, hint: str) -> None:
        self.say(f"{field} ({hint}). Current: {_show(_get(p, field))}", "dim")
        if field == "objectives":
            self.say("Type the objectives; end with a line containing just a dot. An empty first line keeps them.", "dim")
            lines = []
            while True:
                line = self.ask("… ")
                if line.strip() == "." or (not lines and not line.strip()):
                    break
                lines.append(line)
            if not lines:
                return
            raw = "\n".join(lines) + "\n"
        else:
            raw = self.ask(f"{field}: ")
            if raw == "" and field not in ("host", "thresholds", "circuit_breaker.page_command"):
                return
        trial = copy.deepcopy(p)
        try:
            _set(trial, field, raw)
            P.validate(trial)
        except (P.ProfileError, KeyError, TypeError) as e:
            self.say(f"not changed: {e}", "red")
            return
        p.clear()
        p.update(trial)

    def start_now(self, test: "callable", tries: int = 3, wait: float = 10.0) -> dict[str, Any] | None:
        """The profile as saved, once the connection test passes. None: show the form."""
        try:
            p = P.load(self.name)
            self.render(p, menu=False)
            P.resolve(p, self.session_host)
        except P.ProfileError as e:
            self.say(str(e), "red")
            return None
        for left in range(tries - 1, -1, -1):
            if test(p):
                return p
            if left:
                self.say(f"trying again in {wait:.0f} s", "dim")
                time.sleep(wait)
        self.say("Watch mode did not start by itself. You can start it here.", "boldyellow")
        return None

    def run(self, test: "callable", start: bool = False) -> dict[str, Any] | None:
        if start:
            p = self.start_now(test)
            if p is not None:
                return p
        p = self.pick_profile()
        while True:
            self.render(p)
            ans = self.ask("watch> ").strip()
            if ans.lower() in ("q", "quit", "cancel"):
                return None
            if ans.lower() == "p":
                p = self.pick_profile()
                continue
            if ans.lower() == "t":
                test(p)
                continue
            if ans.lower() == "s":
                name = self.ask("Save as profile name: ").strip()
                trial = copy.deepcopy(p)
                trial["name"] = name
                try:
                    path = P.save(trial)
                except (P.ProfileError, OSError) as e:
                    self.say(f"not saved: {e}", "red")
                    continue
                p = trial
                self.say(f"saved {path}", "green")
                continue
            if ans.isdigit() and 1 <= int(ans) <= len(EDITABLE):
                self.edit(p, *EDITABLE[int(ans) - 1])
                continue
            if ans:
                self.say("type a number to edit a field, Enter to start, or q to cancel", "yellow")
                continue
            try:
                resolved = P.resolve(p, self.session_host)
            except P.ProfileError as e:
                self.say(str(e), "red")
                continue
            if not test(p):
                continue
            ok = self.ask(f"Start watch mode on {resolved['host']} in {resolved['autonomy'].upper()} mode? [y/N] ")
            if ok.strip().lower() in ("y", "yes"):
                return p


# ============================================================================ engine / control pane

class WatchApp:
    """The control pane process: launcher, then engine + control prompt."""

    def __init__(self, session: str, cfg: Config, profile_name: str | None, start: bool = False):
        self.start = start  # skip the form
        self.session = runtime.check_session_name(session)
        self.cfg = cfg
        self.tmux = Tmux(cfg.tmux_socket)
        self.ui = ChatUI()
        self.ui.prompt = "watch> "
        self.profile_name = profile_name
        self.engine: Engine | None = None
        self.audit: AuditLog | None = None
        self.server: ipc.Server | None = None
        self.token = secrets.token_hex(16)
        self.lines: queue.Queue[tuple[str, Any] | None] = queue.Queue()
        self.panes: list[str] = []
        self.pipeline = cfg.pipeline()
        self.stopping = threading.Event()
        self._shown: dict[str, str] = {}  # tmux option -> the value last set
        self._show_lock = threading.Lock()
        self._asking = threading.Lock()  # one /ask at a time

    # ------------------------------------------------------------------ helpers

    def say(self, text: str, colour: str | None = None, trusted: bool = True) -> None:
        self.ui.say(text, colour, trusted=trusted)

    def session_host(self) -> str | None:
        raw = self.tmux.get_option(self.session, "@sshtac_ssh_args")
        try:
            args = json.loads(raw) if raw else []
        except json.JSONDecodeError:
            return None
        dest = ssh_destination([a for a in args if isinstance(a, str)]) if args else None
        if not dest:
            return None
        return dest.rsplit("@", 1)[-1].removeprefix("ssh://").split(":")[0] or None

    def redact(self, text: str) -> str:
        out, _ = redact(strip(text), self.pipeline.patterns, self.pipeline.entropy)
        return out

    def target(self, p: dict[str, Any]) -> Target:
        r = P.resolve(p, self.session_host())
        return Target(r["host"], r["ssh_user"], r["ssh_key"], r["ssh_port"])

    def test_connection(self, p: dict[str, Any]) -> bool:
        try:
            t = self.target(p)
        except P.ProfileError as e:
            self.say(str(e), "red")
            return False
        key = Path(os.path.expanduser(t.key))
        if not key.exists():
            self.say(f"agent key {key} not found. Create it with: ssh-keygen -t ed25519 -f {t.key} -C sshtac-agent", "red")
            return False
        self.say(f"testing: ssh -i {t.key} {t.user}@{t.host} status …", "dim")
        res = Helper(t, timeout=25).status()
        info = res.result
        if res.code != 0 or info.get("result") != "ok":
            detail = (res.stderr or res.stdout).strip().splitlines()
            self.say(f"connection test failed: {detail[-1] if detail else info.get('detail')}", "red")
            self.say("Check that sysx-agent is installed on the server (sysx-sentry/install.sh), the agent key is in its "
                     "authorized_keys, and you have accepted the host key (ssh once by hand).", "dim")
            return False
        self.say(f"connected: sysx-agent {info.get('version', '?')}, paused={info.get('paused')}, "
                 f"isolated={info.get('isolated')}", "green")
        return True

    def make_client(self) -> Any:
        if os.environ.get("SSHTAC_TEST_FAKE_MODEL") == "1":
            from sshtac.watch.agent import FakeWatchClient

            self.say("SSHTAC_TEST_FAKE_MODEL=1: scripted fake model, no API calls", "boldyellow")
            return FakeWatchClient()
        if not any(os.environ.get(v) for v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")):
            from sshtac import apikey

            try:
                k = apikey.read()
            except apikey.KeyFileError:
                k = None
            if k:
                os.environ["ANTHROPIC_API_KEY"] = k
        from sshtac.llm import make_client

        return make_client(float(self.cfg.ai["timeout"]))

    # ------------------------------------------------------------------ IPC

    def dispatch(self, msg: dict[str, Any], conn: ipc.Connection) -> dict[str, Any] | None:
        cmd = msg.get("cmd")
        eng = self.engine
        if cmd in ("line", "reconnect", "human_input"):
            if not hmac.compare_digest(str(msg.get("token", "")), self.token):
                return {"ok": False, "error": "bad token"}
            if cmd == "line" and isinstance(msg.get("text"), str):
                self.lines.put(("line", msg["text"][:20_000]))
                return None
            if cmd == "reconnect":
                self.lines.put(("reconnect", (int(msg.get("attempt", 0)), str(msg.get("detail", ""))[:300])))
                return None
            if cmd == "human_input" and eng:
                where = str(msg.get("where", "a pane"))[:40]
                if not eng.state.paused:
                    eng.pause(f"you typed in the {where} pane")
                return {"ok": True}
            return {"ok": True}
        if eng is None:
            return {"ok": False, "message": "the launcher is open; start the run first"}
        if cmd == "toggle_pause":
            return {"ok": True, "message": eng.toggle_pause("Shift+F9")}
        if cmd == "stop":
            threading.Thread(target=self.stop, args=("stopped with Ctrl+F9",), daemon=True).start()
            return {"ok": True, "message": "stopping"}
        if cmd == "approve":
            return {"ok": True, "message": eng.approve()}
        if cmd == "reject":
            return {"ok": True, "message": eng.reject()}
        return {"ok": False, "error": f"unknown command {cmd!r}"}

    # ------------------------------------------------------------------ run

    def run(self) -> int:
        signal.signal(signal.SIGHUP, lambda *a: self.stop("the watch window was closed"))
        self.say("sshtac watch mode — F9 switches windows · Shift+F9 pause/resume · Ctrl+F9 stop", "bold")
        launcher = Launcher(self.ui, self.session_host(), self.profile_name)
        try:
            p = launcher.run(self.test_connection, start=self.start)
        except (EOFError, KeyboardInterrupt):
            p = None
        if p is None:
            self.say("cancelled; closing the watch window", "dim")
            time.sleep(0.8)
            self._close_window()
            return 0
        try:
            return self._run(p)
        finally:
            if self.engine and not self.engine.state.stopped:
                self.stop("the watch process ended")
            if self.server:
                self.server.close()
            self._close_window()  # with its log pane, so F9 opens a fresh launcher

    def _run(self, p: dict[str, Any]) -> int:
        resolved = P.resolve(p, self.session_host())
        run_id = new_run_id()
        target = Target(resolved["host"], resolved["ssh_user"], resolved["ssh_key"], resolved["ssh_port"])
        helper = Helper(target, run_id=run_id)
        self.audit = AuditLog(f"{self.session}-watch")
        try:
            client = self.make_client()
        except Exception as e:
            from sshtac.llm import describe_error

            self.say(f"cannot start: {describe_error(e)}", "red")
            self.ui.read_line("press Enter to close ")
            self._close_window()
            return 1
        behaviour = None
        try:
            behaviour = learn.load(resolved["host"])
        except learn.LearnError as e:
            self.say(f"running without the server's behaviour summary: {e}", "yellow")
        eng = Engine(resolved, run_id=run_id, helper=helper, client=client, log=self.audit.event,
                     redact=self.redact, notify=self.notify, behaviour=behaviour)
        eng.on_change = self.update_status
        eng.on_briefing = self.send_briefing
        try:
            eng.start()
        except Exception as e:
            self.say(f"cannot start: {e}", "red")
            self.ui.read_line("press Enter to close ")
            self._close_window()
            return 1
        self.engine = eng
        if sys.stdout.isatty():
            sys.stdout.write("\x1b[2J\x1b[H")  # the launcher form is done with
            sys.stdout.flush()
        self.say(f"watch run {run_id}: profile {resolved['name']} ({resolved['autonomy']}), host {resolved['host']}, "
                 f"config {eng.config_hash}", "bold")
        self.say(f"behaviour summary: learned {behaviour.learned_at[:10] or 'at an unknown date'}, {len(behaviour.notes)} operator note(s)"
                 if behaviour else f"no behaviour summary for this server yet (sshtac learn {resolved['host']})", "dim")
        status = helper.status().result
        if status.get("paused"):
            eng.state.paused, eng.state.pause_reason = True, "the server's pause flag was already set"
            self.say("The server's pause flag is set (from an earlier run?). Actions are refused until you resume "
                     "with Shift+F9 or /resume.", "boldyellow")
        self.server = ipc.Server(socket_path(self.cfg, self.session), self.dispatch)
        self.server.start()
        self.say(f"audit log: {self.audit.path}", "dim")
        self._open_panes(helper, resolved)
        threading.Thread(target=self._worker, daemon=True).start()
        threading.Thread(target=self._ticker, daemon=True).start()
        self.update_status()
        self.say("Commands: /block <ip> [ttl] · /unblock <ip> · /note <text> · /pause · /resume · /approve [id] · /reject [id] · /status · "
                 "/breaker reset · /stop · /help. Typing anything else pauses watch mode.", "dim")
        self._control_loop()
        return 0

    def _open_panes(self, helper: Helper, resolved: dict[str, Any]) -> None:
        me = os.environ.get("TMUX_PANE", "")
        base = tac_argv() + ["--socket", self.cfg.tmux_socket]
        common = {"SSHTAC_WATCH_TOKEN": self.token, "SSHTAC_WATCH_SESSION": self.session}
        diag_env = {**common, "SSHTAC_WATCH_DIAG_ARGV": json.dumps(helper.diagnostic_argv(
            resolved["poll_interval"], resolved["thresholds"]))}
        try:
            diag = self.tmux.run("split-window", "-h", "-b", "-d", "-t", me, "-l", "55%", "-P", "-F", "#{pane_id}",
                                 *_pane_env_args(diag_env), *base, "_watch-diag").strip()
            logp = self.tmux.run("split-window", "-v", "-b", "-d", "-t", me, "-l", "60%", "-P", "-F", "#{pane_id}",
                                 *_pane_env_args({**common, "SSHTAC_WATCH_LOG": str(self.audit.path)}),
                                 *base, "_watch-log").strip()
        except TmuxError as e:
            self.say(f"could not open the watch panes: {e}", "red")
            return
        self.panes = [diag, logp]
        for pane, label in ((diag, f"DIAGNOSTIC {resolved['host']} (any key pauses)"), (logp, "WATCH LOG"),
                            (me, "WATCH CONTROL — type here")):
            if pane:
                self.tmux.set_pane_option(pane, "@sshtac_role", label.replace("#", "##"), check=False)
        if me:
            self.tmux.select_pane(me)

    def _worker(self) -> None:
        while (item := self.lines.get()) is not None:
            kind, data = item
            eng = self.engine
            if eng is None or eng.state.stopped:
                continue
            try:
                if kind == "line":
                    eng.feed_line(data)
                elif kind == "reconnect":
                    eng.reconnected(*data)
            except Exception as e:  # never let one bad report kill the loop
                self.say(f"error handling diagnostic output: {type(e).__name__}: {e}", "red")
                if self.audit:
                    self.audit.event("internal_error", run_id=eng.run_id, error=f"{type(e).__name__}: {e}")

    def _ticker(self) -> None:
        while not self.stopping.wait(1.0):
            eng = self.engine
            if eng:
                eng.tick()
                if eng.state.stopped and not self.stopping.is_set():
                    self.stop(eng.state.stopped)
                    return
                self.update_status()

    def _control_loop(self) -> None:
        eng = self.engine
        assert eng is not None
        while not self.stopping.is_set():
            try:
                line = self.ui.read_line()
            except KeyboardInterrupt:
                print()
                continue
            except EOFError:
                print()
                if self.stopping.is_set() or not sys.stdin.isatty():
                    break
                continue
            if self.stopping.is_set():
                break  # Enter after the summary: close
            line = line.strip()
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            if cmd == "/ask":
                self.ask(rest)
            elif cmd == "/note":
                self.say(eng.add_note(rest), "green")
            elif cmd in ("/block", "/unblock"):
                self.say(eng.operator_action(cmd[1:] + "_ip", rest.split()), "green")
            elif cmd == "/pause":
                self.say(eng.pause("/pause"), "dim")
            elif cmd == "/resume":
                self.say(eng.resume(), "dim")
            elif cmd == "/approve":
                self.say(eng.approve(rest.strip().upper() or None), "dim")
            elif cmd == "/reject":
                self.say(eng.reject(rest.strip().upper() or None), "dim")
            elif cmd == "/status":
                self.say(eng.status_line(), "bold")
                self.say(runs.format_summary(eng.summary()), "dim")
                for h in eng.held.values():
                    self.say(f"  waiting: {h.id} {' '.join(h.words[1:])} ({h.why_held}) — {h.reason}", "yellow")
            elif line == "/breaker reset":
                self.say(eng.reset_breaker(), "dim")
            elif cmd == "/stop":
                self.stop("/stop")  # the next Enter closes the window
            elif cmd in ("/help", "/?"):
                self.say("/ask [question]: a plain-English briefing from the AI (it takes no action) · "
                         "/block <ip> [ttl] /unblock <ip>: run now · /note <text>: context for the next AI "
                         "call, not a command (/note reversed A3 marks a false positive) · /pause /resume · /approve [id] /reject [id] (or F8/F12) · /status · "
                         "/breaker reset · /stop (or Ctrl+F9). F9 switches to your shell window.", "dim")
            else:
                self.say(eng.pause("you typed in the control pane") + ". Use /note to add context without pausing.",
                         "yellow")

    def ask(self, question: str) -> None:
        """/ask: answered in the background, so the prompt stays usable meanwhile."""
        eng = self.engine
        assert eng is not None
        if not self._asking.acquire(blocking=False):
            self.say("still answering the last /ask", "dim")
            return
        self.say("asking the AI… (the run carries on; the answer appears here)", "dim")

        def work() -> None:
            try:
                ok, text = eng.ask(question)
                # The model has read untrusted reports: shown as untrusted text.
                self.say(text if ok else f"no answer: {text}", "cyan" if ok else "yellow", trusted=False)
            finally:
                self._asking.release()
                self.update_status()

        threading.Thread(target=work, name="watch-ask", daemon=True).start()

    # ------------------------------------------------------------------ outputs

    PANE_COLOURS = ("bold", "boldred", "boldyellow", "boldgreen", "red", "green")

    def notify(self, colour: str, text: str) -> None:
        # The log pane shows everything; here only what needs attention.
        if colour in self.PANE_COLOURS:
            self.say(text, colour, trusted=False)

    def update_status(self) -> None:
        eng = self.engine
        if eng is None:
            return
        # Only what changed: every set-option makes tmux redraw all its clients. 14 runs
        # setting both each second kept tmux at 44% of a core.
        with self._show_lock:
            for opt, value in ((STATUS_OPT, eng.status_line(HEARTBEAT_STEP).replace("#", "##")),
                               (ALERT_OPT, "1" if eng.alert() else "")):
                if self._shown.get(opt) == value:
                    continue
                try:
                    self.tmux.set_option(self.session, opt, value)
                except TmuxError:
                    return
                self._shown[opt] = value

    def send_briefing(self, text: str) -> None:
        try:
            ipc.request(runtime.socket_path(self.cfg.tmux_socket, self.session),
                        {"cmd": "watch_briefing", "text": text[:20_000]}, timeout=5)
        except (ipc.IPCError, OSError, runtime.RuntimeDirError):
            pass

    def stop(self, reason: str) -> None:
        if self.stopping.is_set():
            return
        self.stopping.set()
        eng = self.engine
        if eng is not None:
            summary = eng.stop(reason)
            path = runs.save(summary)
            with contextlib.suppress(OSError):  # the window may be gone (SIGHUP)
                self.say("─" * 60, "dim")
                self.say(runs.format_summary(summary), "bold")
                self.say(f"saved to {path}", "dim")
        self.lines.put(None)
        for pane in self.panes[:1]:  # the diagnostic pane: ends its ssh loop
            self.tmux.run("kill-pane", "-t", pane, check=False)
        try:
            self.tmux.set_option(self.session, STATUS_OPT, f"WATCH stopped ({reason})".replace("#", "##"))
            self.tmux.set_option(self.session, ALERT_OPT, "")
        except TmuxError:
            pass
        with contextlib.suppress(OSError):
            self.say("Watch mode stopped. Press Enter to close the watch window (F9 then starts a new run).", "boldyellow")

    def _close_window(self) -> None:
        try:
            self.tmux.run("set-option", "-t", f"={self.session}:", "-u", WINDOW_OPT, check=False)
            me = os.environ.get("TMUX_PANE")
            if me:
                self.tmux.run("kill-window", "-t", me, check=False)
        except TmuxError:
            pass


def engine_main(session: str, cfg: Config, profile: str | None, start: bool = False) -> int:
    for var in ("SSHTAC_SSH_ARGV",):
        os.environ.pop(var, None)
    return WatchApp(session, cfg, profile, start).run()


# ============================================================================ diagnostic pane

class _Pipe:
    """One persistent connection to the engine for a stream of messages."""

    def __init__(self, path: Path, token: str):
        self.path, self.token = path, token
        self.sock = None
        self.lock = threading.Lock()

    def send(self, msg: dict[str, Any]) -> bool:
        import socket

        with self.lock:
            for _ in range(2):
                try:
                    if self.sock is None:
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        s.settimeout(5)
                        s.connect(str(self.path))
                        self.sock = s
                    self.sock.sendall(ipc.encode({**msg, "token": self.token}))
                    return True
                except OSError:
                    if self.sock is not None:
                        self.sock.close()
                    self.sock = None
            return False


def _watch_keys(pipe: _Pipe, where: str) -> None:
    """Any key in this pane pauses watch mode (sent to the engine)."""
    try:
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        tty.setcbreak(fd)
    except (OSError, termios.error, ValueError):
        return
    try:
        while True:
            r, _, _ = select.select([fd], [], [], 1.0)
            if r:
                data = os.read(fd, 64)
                if not data:
                    return
                # Mouse/focus reports start with ESC [ M / ESC [ < / ESC [ I|O; they aren't typing.
                if data.startswith((b"\x1b[M", b"\x1b[<", b"\x1b[I", b"\x1b[O")):
                    continue
                pipe.send({"cmd": "human_input", "where": where})
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, old)


def diag_main(cfg: Config) -> int:
    for var in (*CREDENTIAL_VARS, "SSHTAC_SSH_ARGV"):
        os.environ.pop(var, None)
    session = os.environ.get("SSHTAC_WATCH_SESSION", "")
    token = os.environ.pop("SSHTAC_WATCH_TOKEN", "")
    raw = os.environ.pop("SSHTAC_WATCH_DIAG_ARGV", "")
    try:
        argv = json.loads(raw)
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv) and argv[:1] == ["ssh"]
        runtime.check_session_name(session)
    except (ValueError, AssertionError):
        print("sshtac _watch-diag: bad environment", file=sys.stderr)
        return 2
    pipe = _Pipe(socket_path(cfg, session), token)
    threading.Thread(target=_watch_keys, args=(pipe, "diagnostic"), daemon=True).start()
    colour = sys.stdout.isatty()
    attempt, backoff = 0, 1.0
    i = argv.index("--") if "--" in argv else len(argv) - 1
    user = argv[argv.index("-l") + 1] if "-l" in argv else ""
    shown = f"ssh {user + '@' if user else ''}{' '.join(argv[i + 1:])}"
    while True:
        started = time.monotonic()
        print(style(f"[sshtac] {shown}", "dim", colour), flush=True)
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", bufsize=1)
        except OSError as e:
            print(f"[sshtac] cannot run ssh: {e}", flush=True)
            return 1
        assert proc.stdout is not None
        in_report = False
        for line in proc.stdout:
            line = line.rstrip("\n")
            pipe.send({"cmd": "line", "text": line})
            shown_line = strip(line)  # never let the server's bytes drive this terminal
            if shown_line.startswith("=== SYSX DELTA BEGIN"):
                in_report = True
                print(style(shown_line, "boldyellow", colour), flush=True)
            elif shown_line.startswith("=== SYSX DELTA END"):
                in_report = False
                print(style(shown_line, "boldyellow", colour), flush=True)
            elif shown_line.startswith("SYSX HEARTBEAT"):
                print(style(shown_line, "dim", colour), flush=True)
            else:
                print(style(shown_line, "cyan" if in_report else None, colour), flush=True)
        code = proc.wait()
        if time.monotonic() - started > 120:
            backoff = 1.0
        attempt += 1
        detail = f"ssh exited with {code}"
        print(style(f"[sshtac] diagnostic connection ended ({detail}); reconnecting in {backoff:.0f}s "
                    f"(attempt {attempt})", "boldred", colour), flush=True)
        time.sleep(backoff)
        pipe.send({"cmd": "reconnect", "attempt": attempt, "detail": detail})
        backoff = min(backoff * 2, 60.0)


# ============================================================================ log pane

def _fmt_event(e: dict[str, Any]) -> tuple[str, str | None] | None:
    k = e.get("event")
    ts = str(e.get("ts", ""))[11:19]
    if k == "run_start":
        return f"{ts} run {e.get('run_id')} started: profile {e.get('profile')} config {e.get('config_hash')}", "bold"
    if k == "delta_report":
        head = f"{ts} ANOMALY {e.get('report_id')}: {','.join(e.get('triggered') or []) or '?'}"
        body = "\n".join("    " + l for l in str(e.get("text", "")).splitlines()[1:12])
        return head + ("\n" + body if body else ""), "cyan"
    if k == "verdict":
        c = {"benign": "green", "suspicious": "yellow", "active_attack": "boldred"}.get(e.get("verdict"), None)
        return f"{ts} VERDICT {e.get('verdict')}: {e.get('rationale')}", c
    if k == "ask":
        return f"{ts} YOU ASKED: {e.get('question')}", "bold"
    if k == "answer":
        return f"{ts} ANSWER: {e.get('answer')}", "cyan"
    if k == "query":
        return f"{ts}   query: {' '.join(e.get('words') or [])} ({e.get('chars')} chars)", "dim"
    if k == "query_rejected":
        return f"{ts}   query rejected: {e.get('query')} {e.get('args')}: {e.get('reason')}", "red"
    if k == "action_executed":
        return f"{ts} RAN {e.get('action_id')} ({e.get('origin')}): {' '.join((e.get('words') or [])[1:])}", "boldgreen"
    if k == "action_failed":
        return f"{ts} FAILED {e.get('action_id')}: {' '.join((e.get('words') or [])[1:])}: {e.get('result')}", "red"
    if k == "action_held":
        return f"{ts} HELD {e.get('action_id')}: {' '.join((e.get('words') or [])[1:])} ({e.get('why')}) — {e.get('reason')}", "boldyellow"
    if k == "action_rejected":
        return f"{ts} REJECTED {e.get('action_id')} {e.get('verb')} {e.get('args')}: {e.get('reason')}", "red"
    if k == "action_shadow":
        return f"{ts} [shadow] would {e.get('would')}: {' '.join((e.get('words') or [])[1:])}", "magenta"
    if k in ("action_approved", "action_rejected_by_human"):
        return f"{ts} {'approved' if k == 'action_approved' else 'rejected by you'}: {e.get('action_id')}", "dim"
    if k == "api_usage":
        t = e.get("tokens") or {}
        return (f"{ts}   tokens in {t.get('input')} cached {t.get('cache_read')} out {t.get('output')} · "
                f"${e.get('cost_usd', 0):.4f} (run ${e.get('spend_usd', 0):.4f})"), "dim"
    if k in ("model_error", "model_failed"):
        return f"{ts} MODEL: {e.get('error')}", "red"
    if k in ("paused", "resumed", "breaker_tripped", "breaker_reset", "heartbeat_missing", "heartbeat_restored",
             "reconnect", "note", "page", "page_failed", "delta_skipped", "report_malformed", "run_end"):
        detail = {kk: v for kk, v in e.items() if kk not in ("ts", "seq", "session", "event", "run_id", "summary")}
        return f"{ts} {k.upper().replace('_', ' ')} {json.dumps(detail, ensure_ascii=False)[:300]}", \
            "boldred" if k in ("breaker_tripped", "heartbeat_missing", "page") else "yellow"
    return None


def log_main(cfg: Config) -> int:
    for var in (*CREDENTIAL_VARS, "SSHTAC_SSH_ARGV"):
        os.environ.pop(var, None)
    session = os.environ.get("SSHTAC_WATCH_SESSION", "")
    token = os.environ.pop("SSHTAC_WATCH_TOKEN", "")
    path = Path(os.environ.get("SSHTAC_WATCH_LOG", ""))
    try:
        runtime.check_session_name(session)
    except ValueError:
        return 2
    pipe = _Pipe(socket_path(cfg, session), token)
    threading.Thread(target=_watch_keys, args=(pipe, "log"), daemon=True).start()
    colour = sys.stdout.isatty()
    pos = 0
    buf = b""
    while True:
        try:
            with path.open("rb") as f:
                f.seek(pos)
                chunk = f.read()
                pos = f.tell()
        except OSError:
            chunk = b""
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for raw in lines:
            try:
                e = json.loads(raw)
            except json.JSONDecodeError:
                continue
            out = _fmt_event(e)
            if out:
                print(style(strip(out[0]), out[1], colour), flush=True)
        time.sleep(0.5)
