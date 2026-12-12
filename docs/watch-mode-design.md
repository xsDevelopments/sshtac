# Watch mode (0.4.0): design notes

Implementation plan for the spec in `sshtac-0.4.0-watch-mode.md`. These are the
decisions taken with the maintainer, and where the build differs from the spec.

## What exists today (0.3.0)

- Python 3.11+, stdlib plus the `anthropic` SDK; `unittest` tests; TOML config
  (`~/.config/sshtac/config.toml`, loaded with `tomllib`, unknown keys are errors).
- One private tmux server (`tmux -L sshtac`); one session per host
  (`sshtac-<host>`) with three panes: shell (left), chat/core (top right),
  execute (bottom right). Keys are root-table bindings that run
  `sshtac <cmd> --session #{session_name}`, which talks to the core process
  over a per-session Unix socket (`sshtac/ipc.py`).
- F7 sends shell output to the AI, F8 approves the proposed command, Shift+F8
  approves and lets the AI continue. The audit log is JSONL in
  `~/.local/state/sshtac/`.

## Decisions

| Topic | Decision |
|---|---|
| Profiles | **TOML**, not YAML (repo convention, no new dependency). `~/.config/sshtac/profiles/<name>.toml`; examples ship in the package. |
| Thinking budget | `budget_tokens` is rejected by Claude Sonnet 5.5, so profiles use `effort` (`low`..`max`) and `thinking = "adaptive" | "off"` (`off` = `between_tools`). |
| Where watch mode runs | A tmux **window** named `watch` in the existing host session. The main window (shell, chat, execute) is untouched. |
| How commands reach the server | Every `sysx-agent` call (diagnostic, query, action, pause) is its **own** `ssh -i <agent key> host <subcommand>` process, started with an argv list (no shell). Nothing is typed into a pane. |
| Keys | F9 = launcher, or switch between the main and watch windows once running; Shift+F9 = pause/resume; Ctrl+F9 = stop. "Send selection" moves from F9 to **Shift+F7** (copy mode). F8/F12 in the watch window approve/reject a held action. |
| Human input | Any key in the diagnostic or log pane pauses autonomy. In the control pane, `/note`, `/resume`, `/status`, `/stop` are commands; any other line pauses. |
| `isolate_host` | Takes no argument: it always isolates the server the helper runs on. |
| Never-block list | Fetched with a new read-only subcommand, `query neverblock`. |
| Run ID on the server | Passed as a leading `--run-id <id>` argument (SSH does not forward env vars without `AcceptEnv`). |
| Report framing | Report IDs are random; the parser only accepts an END whose ID matches the open BEGIN. The helper indents any content line that starts with `===` or `SYSX`, so log lines cannot forge markers. |
| Session log | The watch engine writes its own audit file, `audit-<session>-watch-<stamp>.jsonl`, with the same format; every event carries `run_id`. |
| Handoff | On pause, stop or a breaker trip the engine sends a briefing to the chat pane. It goes to the AI with your next message, wrapped as untrusted (`source="watch_briefing"`). |
| Helper language | Python 3 (stdlib only) for `sysx-agent`; bash for `sysx-agent-diagnostic.sh`. |

## Processes in the watch window

```
┌──────────────────────────┬───────────────────┐
│ diag   (sshtac _watch-diag)│ log  (_watch-log) │
│ owns ssh … diagnostic,     │ renders the run's │
│ reconnects with backoff,   │ audit file        │
│ forwards lines to engine   ├───────────────────┤
│                            │ engine + control  │
│                            │ (_watch-engine)   │
└──────────────────────────┴───────────────────┘
```

The engine owns a Unix socket (`<session>-watch.sock`). The diag pane sends it
lines; key bindings send pause/stop/approve/reject; the engine sets the
`@sshtac_watch_status` session option, which both windows show in the status line.

## Code layout

- `sysx-sentry/` (was `server/`): `sysx-agent`, `sysx-agent-diagnostic.sh`, `install.sh`, `README.md`, `etc/` defaults.
- `sshtac/watch/`:
  - `profile.py`: load and validate profiles, resolve them, hash the config
  - `validate.py`: argument rules, never-block CIDR matching, the action validator
  - `stream.py`: delta-marker parser
  - `helper.py`: SSH helper client (real and fake)
  - `agent.py`: the model call, with structured JSON output and query rounds
  - `engine.py`: the decision loop, autonomy/policy, circuit breaker, spend, pause, notes
  - `runs.py`: run summaries and `runs compare`
  - `replay.py`: the replay harness
  - `app.py`: tmux processes (launcher, diag, log, engine/control)
- `sshtac/prompts/watch-mode.md`: the versioned system prompt.

F8/Shift+F8/F7 code paths are not changed. The shared changes are additive: a
new IPC command for the briefing, new key bindings, and the moved send-selection
default.
