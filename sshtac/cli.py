"""Command-line entry point.

    sshtac [ssh args...]          start or attach (no args: a local shell)
    sshtac -- <ssh args...>       same, when the host is named like a subcommand
    sshtac --name NAME [...]      call the AI NAME, e.g. --name "HAL (Host Automation & Logging)"
    sshtac --version              show the version
    sshtac stop [--session S]     end a sshtac session
    sshtac config                 show which config file is used, and check it
    sshtac config --init          create ~/.config/sshtac/config.toml from the example
    sshtac config --example       print the documented example config
    sshtac config --set-key       save your API key to ~/.config/sshtac/api_key (private file)
    sshtac config --remove-key    delete that file
    sshtac report [LOG|--latest] [--full] [-o FILE]
                                  Markdown incident timeline of one audit log (default: latest)
    sshtac review [LOGS...|--all] replay proposed commands through the current policy and list
                                  where it disagrees with the AI's risk label (default: all logs)
    sshtac watch profiles         list watch-mode profiles
    sshtac watch start --profile NAME [--session S | --all]
                                  start watch mode in running sessions without the form
    sshtac watch --replay DIR --profile NAME [--fake-model] [--host H] [--json]
                                  run watch mode's decision loop on recorded delta reports
    sshtac runs [list]            watch-mode run summaries
    sshtac runs show RUN          one run's summary
    sshtac runs compare RUN_A RUN_B
                                  two runs side by side (for A/B tests of profiles)
    sshtac learn HOST [--logs-only] [--profile P]
                                  build or update HOST's behaviour summary for watch mode, and
                                  approve it (no HOST: list them; --show: print one)

Watch mode can also be started from inside a session: F9 (or /watch [profile] in the chat).

Internal (used by panes and key bindings):
    sshtac core|exec --session S
    sshtac send --selection|--results --session S
    sshtac copy --reply|--output --session S
    sshtac approve [--auto]|reject|edit --session S [--window W]
    sshtac _ssh | _shell
    sshtac _watch-key open|pause|stop --session S [--profile P]
    sshtac _watch-engine --session S [--profile P [--start]] | _watch-diag | _watch-log
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from sshtac import __version__

CLIENT_CMDS = {"send", "approve", "reject", "edit", "mark", "copy"}
WATCH_CMDS = {"watch", "runs", "learn", "_watch-key", "_watch-engine", "_watch-diag", "_watch-log"}
INTERNAL = {"core", "exec", "stop", "config", "report", "review", "_ssh", "_shell"} | CLIENT_CMDS | WATCH_CMDS
MAX_SELECTION_READ = 2 * 1024 * 1024


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sshtac", add_help=False)
    p.add_argument("--socket", help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("core", "exec"):
        sub.add_parser(name).add_argument("--session", required=True)
    s = sub.add_parser("send")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--selection", action="store_true")
    g.add_argument("--results", action="store_true")
    s.add_argument("--session")
    c = sub.add_parser("copy")
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--reply", action="store_true")
    g.add_argument("--output", action="store_true")
    c.add_argument("--session")
    a = sub.add_parser("approve")
    a.add_argument("--session")
    a.add_argument("--auto", action="store_true")
    a.add_argument("--window")
    for name in ("reject", "edit", "mark", "stop"):
        x = sub.add_parser(name)
        x.add_argument("--session")
        if name == "reject":
            x.add_argument("--window")
    wk = sub.add_parser("_watch-key")
    wk.add_argument("action", choices=["open", "pause", "stop"])
    wk.add_argument("--session", required=True)
    wk.add_argument("--profile")
    we = sub.add_parser("_watch-engine")
    we.add_argument("--session", required=True)
    we.add_argument("--profile")
    we.add_argument("--start", action="store_true")
    sub.add_parser("_watch-diag")
    sub.add_parser("_watch-log")
    w = sub.add_parser("watch")
    w.add_argument("what", nargs="?", choices=["profiles", "start"])
    w.add_argument("--replay", metavar="DIR")
    w.add_argument("--profile")
    w.add_argument("--session")
    w.add_argument("--all", action="store_true")
    w.add_argument("--fake-model", action="store_true")
    w.add_argument("--host", default="replay.invalid")
    w.add_argument("--json", action="store_true")
    rn = sub.add_parser("runs")
    rn.add_argument("what", nargs="?", default="list", choices=["list", "show", "compare"])
    rn.add_argument("ids", nargs="*")
    ln = sub.add_parser("learn")
    ln.add_argument("host", nargs="?")
    ln.add_argument("--show", action="store_true")
    ln.add_argument("--logs-only", action="store_true")
    ln.add_argument("--profile")
    c = sub.add_parser("config")
    g = c.add_mutually_exclusive_group()
    g.add_argument("--init", action="store_true")
    g.add_argument("--example", action="store_true")
    g.add_argument("--set-key", action="store_true")
    g.add_argument("--remove-key", action="store_true")
    r = sub.add_parser("report")
    g = r.add_mutually_exclusive_group()
    g.add_argument("log", nargs="?")
    g.add_argument("--latest", action="store_true")
    r.add_argument("--full", action="store_true")
    r.add_argument("-o", "--output")
    v = sub.add_parser("review")
    g = v.add_mutually_exclusive_group()
    g.add_argument("logs", nargs="*", default=[])
    g.add_argument("--all", action="store_true")
    sub.add_parser("_ssh")
    sub.add_parser("_shell")
    return p


def _load_config(socket: str | None):
    from sshtac import config

    cfg = config.load()
    if socket:
        cfg = config.from_dict({**cfg.raw, "tmux": {**cfg.raw["tmux"], "socket_name": socket}})
    return cfg


def _resolve_session(tmux, given: str | None) -> str:
    if given:
        return given
    # Inside a sshtac pane? Only trust TMUX_PANE if $TMUX points at the sshtac server;
    # a pane id from your normal tmux server means nothing on ours.
    tmux_env = os.environ.get("TMUX", "").split(",")[0]
    pane = os.environ.get("TMUX_PANE")
    if pane and os.path.basename(tmux_env) == tmux.socket_name:
        name = tmux.display(pane, "#{session_name}")
        if name:
            return name
    sessions = [s for s in tmux.list_sessions() if tmux.get_option(s, "@sshtac_session")]
    if len(sessions) == 1:
        return sessions[0]
    if not sessions:
        raise SystemExit("sshtac: no sshtac session is running")
    raise SystemExit(f"sshtac: several sshtac sessions running, pick one with --session: {', '.join(sessions)}")


def _client(args, cfg) -> int:
    from sshtac import ipc, runtime
    from sshtac.tmuxctl import Tmux

    tmux = Tmux(cfg.tmux_socket)
    session = _resolve_session(tmux, args.session)
    window = getattr(args, "window", None)
    if window and args.cmd in ("approve", "reject") and window == tmux.get_option(session, "@sshtac_watch_window"):
        # Pressed in the watch window: approve/reject the held watch action.
        from sshtac.watch import app

        return app.key(session, cfg, args.cmd)
    if args.cmd == "send":
        if args.selection:
            data = sys.stdin.buffer.read(MAX_SELECTION_READ + 1)
            if len(data) > MAX_SELECTION_READ:
                half = MAX_SELECTION_READ // 2
                data = data[:half] + b"\n[... selection too large, middle dropped ...]\n" + data[-half:]
            msg = {"cmd": "send", "source": "selection", "text": data.decode("utf-8", errors="replace")}
        else:
            msg = {"cmd": "send", "source": "results_buffer"}
    elif args.cmd == "copy":
        msg = {"cmd": "copy", "what": "reply" if args.reply else "output"}
    elif args.cmd == "approve" and args.auto:
        msg = {"cmd": "approve", "auto": True}
    else:
        msg = {"cmd": args.cmd}
    try:
        reply = ipc.request(runtime.socket_path(cfg.tmux_socket, session), msg)
    except ipc.IPCError as e:
        reply = {"ok": False, "error": str(e)}
    if not reply.get("ok"):
        err = f"sshtac: {reply.get('error', 'request failed')}"
        print(err, file=sys.stderr)
        tmux.display_message(f"={session}:", err)
        return 1
    return 0


def _stop(args, cfg) -> int:
    from sshtac.tmuxctl import Tmux

    tmux = Tmux(cfg.tmux_socket)
    session = _resolve_session(tmux, args.session)
    tmux.kill_session(session)
    print(f"sshtac: stopped {session}")
    return 0


def _key_status() -> str:
    from sshtac import apikey
    from sshtac.launcher import has_env_credentials

    if has_env_credentials():
        return "API key: from this terminal's environment (takes priority over the key file)"
    p = apikey.path()
    try:
        key = apikey.read()
    except apikey.KeyFileError as e:
        return f"API key: PROBLEM: {e}"
    if key:
        return f"API key: {p} (private, owner-only)"
    return f"API key: not set; sshtac will ask (save one with: sshtac config --set-key)"


def _config_cmd(args) -> int:
    from sshtac import apikey, config

    path = config.config_path()
    if args.set_key:
        import getpass

        p = apikey.path()
        if p.exists() and input(f"Replace the key in {p}? [y/N] ").strip().lower() not in ("y", "yes"):
            return 1
        key = getpass.getpass("Paste your API key (hidden): ").strip()
        if not key:
            print("sshtac: nothing saved", file=sys.stderr)
            return 1
        if not key.startswith("sk-ant-"):
            print("sshtac: warning: that doesn't look like an Anthropic key (they start with sk-ant-)", file=sys.stderr)
        print(f"sshtac: saved to {apikey.write(key)} (readable only by you)")
        return 0
    if args.remove_key:
        p = apikey.path()
        print(f"sshtac: removed {p}" if apikey.remove() else f"sshtac: there was no key file at {p}")
        return 0
    if args.example:
        print(config.EXAMPLE.read_text(), end="")
        return 0
    if args.init:
        if path.exists():
            print(f"sshtac: {path} already exists; not overwriting it", file=sys.stderr)
            return 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(config.EXAMPLE.read_text())
        print(f"sshtac: wrote {path}; edit it, then restart sshtac")
        return 0
    print(f"config file: {path} ({'found' if path.exists() else 'not found, using built-in defaults'})")
    try:
        cfg = config.load()
    except config.ConfigError as e:
        print(f"sshtac: config error: {e}", file=sys.stderr)
        return 1
    k = cfg.keys
    print(f"sshtac {__version__}")
    print(f"model: {cfg.model}   effort: {cfg.ai['effort']}   tmux server: -L {cfg.tmux_socket}")
    print("keys:  " + "  ".join(
        (f"{name}={key}" + (f" ({config.key_label(key)})" if config.key_label(key) != key else "")) if key
        else f"{name}=(unbound)"
        for name, key in k.items()
    ))
    print(_key_status())
    for w in cfg.warnings:
        print(f"warning: {w}")
    print("config OK" + (" (with warnings)" if cfg.warnings else ""))
    return 0


def _report_cmd(args) -> int:
    from sshtac import auditreport

    try:
        path = Path(args.log) if args.log else auditreport.latest()
        text = auditreport.render(auditreport.load(path), full=args.full)
    except OSError as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1
    if not args.output:
        sys.stdout.write(text)
        return 0
    # The report quotes the session, so keep it as private as the log itself.
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"sshtac: wrote {args.output} (from {path.name})", file=sys.stderr)
    return 0


def _review_cmd(args) -> int:
    from sshtac import auditreport, config, policy, review

    try:
        cfg = config.load()
    except config.ConfigError as e:
        print(f"sshtac: config error: {e}", file=sys.stderr)
        return 1
    pol = cfg.raw["policy"]
    classifier = policy.Classifier(pol["blocked_patterns"], pol["destructive_patterns"])
    paths = [Path(p) for p in args.logs] or auditreport.log_files()
    if not paths:
        print(f"sshtac: no audit logs in {auditreport.state_dir()}", file=sys.stderr)
        return 1
    extra = len(pol["blocked_patterns"]) + len(pol["destructive_patterns"])
    note = f" (plus {extra} pattern(s) from {cfg.source})" if extra else ""
    try:
        sys.stdout.write(review.run(paths, classifier, note))
    except OSError as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1
    return 0


def _watch_start(args) -> int:
    from sshtac import config
    from sshtac.tmuxctl import Tmux
    from sshtac.watch import app
    from sshtac.watch import profile as P

    if not args.profile:  # it may act on its own, so never guess which one
        print("sshtac: say which profile: sshtac watch start --profile NAME", file=sys.stderr)
        return 2
    try:
        P.load(args.profile)
        cfg = _load_config(args.socket)
    except (P.ProfileError, config.ConfigError) as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1
    tmux = Tmux(cfg.tmux_socket)
    known = [s for s in tmux.list_sessions() if tmux.get_option(s, "@sshtac_session")]
    if args.all:
        if not known:
            print("sshtac: no sshtac session is running", file=sys.stderr)
            return 1
        sessions = known
    else:
        sessions = [_resolve_session(tmux, args.session)]
        if sessions[0] not in known:
            print(f"sshtac: no session {sessions[0]}", file=sys.stderr)
            return 1
    return app.start_all(sessions, cfg, args.profile)


def _watch_cmd(args) -> int:
    from sshtac.watch import profile as P

    if args.what == "profiles":
        for name, path in P.available():
            try:
                p = P.load(str(path))
                print(f"{name:<16} {p['autonomy']:<8} {p['model']:<20} {p['description']}")
            except P.ProfileError as e:
                print(f"{name:<16} INVALID: {e}")
        print(f"\nyour profiles: {P.profiles_dir()}  (built-in examples are used when no file of that name is there)")
        return 0
    if args.what == "start":
        return _watch_start(args)
    if not args.replay:
        print("sshtac: watch mode starts inside a session with F9 (or /watch in the chat).\n"
              "Here: sshtac watch profiles | sshtac watch start --profile NAME [--all] | sshtac watch --replay DIR --profile NAME [--fake-model]", file=sys.stderr)
        return 2
    from sshtac.watch.replay import replay, summary_json
    from sshtac.watch.runs import format_summary

    try:
        prof = P.load(args.profile or "bedding-in")
    except P.ProfileError as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1
    if args.fake_model:
        from sshtac.watch.agent import FakeWatchClient

        client = FakeWatchClient()
    else:
        from sshtac import apikey, config
        from sshtac.launcher import has_env_credentials
        from sshtac.llm import make_client

        if not has_env_credentials():
            try:
                key = apikey.read()
            except apikey.KeyFileError:
                key = None
            if key:
                os.environ["ANTHROPIC_API_KEY"] = key
        client = make_client(float(config.load().ai["timeout"]))
    colours = sys.stdout.isatty() and not args.json
    from sshtac.ui import style

    def echo(colour, text):
        if not args.json:
            print(style(text, colour, colours))

    try:
        summary, _, log = replay(Path(args.replay), prof, client=client, host=args.host, echo=echo)
    except (FileNotFoundError, NotADirectoryError, P.ProfileError) as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(summary_json(summary))
    else:
        print()
        print(format_summary(summary))
        print(f"log: {log}")
    return 0


def _runs_cmd(args) -> int:
    from sshtac.watch import runs

    if args.what == "list":
        rows = runs.load_all()
        if not rows:
            print(f"no watch runs yet ({runs.runs_file()})")
            return 0
        for r in rows[-50:]:
            print(f"{r['run_id']:<34} {r['profile']:<14} {r['host'][:24]:<24} {r.get('mode', ''):<8} "
                  f"anomalies {r['anomalies']:<4} executed {r['actions']['executed']:<3} ${r['cost_usd']:.4f}  {r['stop_reason']}")
        return 0
    try:
        if args.what == "show" and len(args.ids) == 1:
            print(runs.format_summary(runs.find(args.ids[0])))
            return 0
        if args.what == "compare" and len(args.ids) == 2:
            print(runs.compare(runs.find(args.ids[0]), runs.find(args.ids[1])))
            return 0
    except KeyError as e:
        print(f"sshtac: {e.args[0]}", file=sys.stderr)
        return 1
    print("usage: sshtac runs [list] | runs show RUN | runs compare RUN_A RUN_B", file=sys.stderr)
    return 2


def _ask(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        print()
        return False


def _learn_cmd(args, helper=None) -> int:
    """Build a server's behaviour summary, show it, and save it if approved."""
    import difflib
    from datetime import datetime, timezone

    from sshtac.config import ConfigError
    from sshtac.pipeline import redact
    from sshtac.watch import learn
    from sshtac.watch import profile as P
    from sshtac.watch.helper import Helper, Target

    if not args.host:
        files = sorted(learn.servers_dir().glob("*.md"))
        for f in files:
            b = learn.parse(f.read_text(encoding="utf-8", errors="replace"))
            print(f"{f.stem:<40} learned {b.learned_at[:10] or '?':<10}  {len(b.notes)} operator note(s)")
        if not files:
            print("no behaviour summaries yet")
        print("\nsshtac learn HOST [--logs-only] [--profile P] builds or updates one; learn HOST --show prints it")
        return 0
    try:
        path = learn.summary_path(args.host)
        old = learn.load(args.host)
        if args.show:
            if old is None:
                print(f"sshtac: no summary for {args.host} (run: sshtac learn {args.host})", file=sys.stderr)
                return 1
            print(old.to_text(), end="")
            return 0
        prof = P.load(args.profile) if args.profile else P.DEFAULTS
        pipeline = _load_config(None).pipeline()
    except (learn.LearnError, P.ProfileError, ConfigError) as e:
        print(f"sshtac: {e}", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    snap = None
    if not args.logs_only:
        helper = helper or Helper(Target(args.host, prof["ssh_user"], prof["ssh_key"], prof["ssh_port"]))
        print(f"sshtac: reading a snapshot from {args.host} …", file=sys.stderr)
        r = helper.run(["query", "snapshot"])
        if r.code == 0:
            snap = learn.parse_snapshot(r.stdout)
        else:
            why = learn.one_line(r.stderr or r.stdout) or f"exit {r.code}"
            print(f"sshtac: no snapshot: {why}", file=sys.stderr)
            if "query must be one of" in r.stdout + r.stderr:
                print("sshtac: its sysx-agent is too old: upload sysx-sentry/ and run install.sh there again", file=sys.stderr)
            print("sshtac: carrying on with the logs alone", file=sys.stderr)
    hist = learn.history(args.host)
    if snap is None and not hist.runs:
        print(f"sshtac: nothing to learn from: no snapshot, and no watch runs for {args.host}", file=sys.stderr)
        return 1
    text, _ = redact(learn.render(args.host, hist, snap), pipeline.patterns, pipeline.entropy)
    new = learn.Behaviour(text, list(old.notes) if old else [], now)

    print(f"\n{text}\n")
    if old:
        diff = list(difflib.unified_diff(old.learned.splitlines(), text.splitlines(), "approved", "new", lineterm="", n=0))
        print("Changes since the approved summary:" if diff else "No changes since the approved summary.")
        print("\n".join(diff))
    if not sys.stdin.isatty():
        print("sshtac: not saved: approving a summary needs a terminal", file=sys.stderr)
        return 0
    try:
        notes = learn.new_notes(hist, old)
        if notes:
            print("Notes you typed in watch runs. Keep only lasting facts about this server: the AI trusts them in every run.")
        new.notes += [n for n in notes if _ask(f"  keep: {n}")]
        print("\nCheck that everything above belongs on this server: the AI will treat it as usual.")
        if not _ask("Use this summary?"):
            print("not saved" + ("; the approved summary stays in use" if old else ""))
            return 0
    except KeyboardInterrupt:
        print("\nnot saved")
        return 130
    learn.save(args.host, new)
    print(f"saved: {path}\nNew watch runs on {args.host} use it. Add your own facts under \"{learn.NOTES_HEADING}\" in that file.")
    return 0


def take_name(argv: list[str]) -> tuple[str | None, list[str]]:
    """Leading --name NAME / --name=NAME, before any ssh argument. Anything
    after the first other argument belongs to ssh and is left alone."""
    name = None
    while argv and (argv[0] == "--name" or argv[0].startswith("--name=")):
        if argv[0] == "--name":
            if len(argv) < 2:
                raise SystemExit("sshtac: --name needs a value")
            name, argv = argv[1], argv[2:]
        else:
            name, argv = argv[0].partition("=")[2], argv[1:]
    return name, argv


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__.strip())
        return 0
    if argv[:1] == ["--version"]:
        print(f"sshtac {__version__}")
        return 0

    first = argv[0] if argv else None
    if first == "--socket" and len(argv) > 2:
        first = argv[2]
    if first not in INTERNAL:
        agent_name, argv = take_name(argv)
        ssh_args = argv[1:] if argv[:1] == ["--"] else argv
        from sshtac.config import ConfigError, check_name, load
        from sshtac.launcher import launch
        from sshtac.runtime import RuntimeDirError
        from sshtac.tmuxctl import TmuxError

        try:
            if agent_name is not None:
                agent_name = check_name(agent_name)
            launch(ssh_args, load(), prompt_for_key=True, agent_name=agent_name)
        except (ConfigError, RuntimeDirError, TmuxError) as e:
            print(f"sshtac: {e}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("\nsshtac: interrupted; nothing was left running", file=sys.stderr)
            return 130
        except Exception as e:
            if os.environ.get("SSHTAC_DEBUG") == "1":
                raise
            print(f"sshtac: unexpected error: {type(e).__name__}: {e}", file=sys.stderr)
            print("sshtac: run with SSHTAC_DEBUG=1 for details", file=sys.stderr)
            return 1
        return 0

    args = _parser().parse_args(argv)
    if args.cmd == "config":
        return _config_cmd(args)
    if args.cmd == "report":
        return _report_cmd(args)
    if args.cmd == "review":
        return _review_cmd(args)
    if args.cmd == "watch":
        return _watch_cmd(args)
    if args.cmd == "runs":
        return _runs_cmd(args)
    if args.cmd == "learn":
        return _learn_cmd(args)
    if args.cmd == "_ssh":
        from sshtac.launcher import exec_ssh

        return exec_ssh()
    if args.cmd == "_shell":
        from sshtac.launcher import exec_shell

        return exec_shell()
    cfg = _load_config(args.socket)
    if args.cmd == "core":
        from sshtac.core import main as core_main

        return core_main(args.session, cfg)
    if args.cmd == "exec":
        from sshtac.executor import main as exec_main

        return exec_main(args.session, cfg)
    if args.cmd == "stop":
        return _stop(args, cfg)
    if args.cmd == "_watch-key":
        from sshtac.watch import app

        return app.key(args.session, cfg, args.action, args.profile)
    if args.cmd == "_watch-engine":
        from sshtac.watch import app

        return app.engine_main(args.session, cfg, args.profile, args.start)
    if args.cmd == "_watch-diag":
        from sshtac.watch import app

        return app.diag_main(cfg)
    if args.cmd == "_watch-log":
        from sshtac.watch import app

        return app.log_main(cfg)
    return _client(args, cfg)
