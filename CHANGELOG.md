# Changelog

## 0.4.2: Ask watch mode

- `/ask [question]` in the watch control pane gets a plain-English briefing from the AI, like a sysadmin catching up a colleague: what happened, what's still in effect, and what needs you. With no question, it gives a general briefing. It answers from the run's verdicts, actions, blocks, held items and latest report. It can't take actions, doesn't pause the run, and counts toward the spend ceiling.
- `sshtac watch start --profile NAME` starts watch mode in a running session (`--session S`) or in all of them
  (`--all`) without the form, e.g. after a restart. It still tests the connection first, and shows the form if that
  fails.
- `sshtac learn` says when each user and address last logged in, latest first, and that these logins succeeded and can
  be from any time. The dates need the new `sysx-agent` on the server.

## 0.4.1: Web logs

- The web check finds per-site logs in `/var/log/apache2/`, `/var/log/nginx/` and `/var/log/httpd/` by itself, reads
  Apache's `other_vhosts_access.log`, and skips PHP-FPM logs. `install.sh` updates `web_logs` unless you edited it.
- A run starts by listing the web logs it reads, one per line.
- It names log folders that `sysx-agent` can't open, which were missed without a word. `install.sh` prints the command
  that gives access to each.

## 0.4.0: Watch mode

Watch mode is a manually started, bounded autonomous mode. It monitors one server and can take a
small set of typed defensive actions, while staying visible and interruptible in the tmux session.
See the README's "Watch mode" section and `sysx-sentry/README.md`.

### Added

- **Server side (`sysx-sentry/`).** Copy this folder to each monitored server (as
  `~/sysx-sentry`, say) and run its `install.sh`.
  - `sysx-agent` is the forced command for the sshtac agent key. It parses requests strictly with
    no shell, and checks the never-block list, protected processes and users, and TTL bounds. Its
    nftables blocks expire, and its isolation always keeps the management path open.
  - A pause flag stops every action. All output is redacted, and every request goes to an
    append-only audit log.
  - `sysx-agent-diagnostic.sh` is the plain-code check loop (11 checks, baselines, thresholds,
    capped reports).
  - `install.sh` is idempotent and validates its sudoers drop-in with `visudo -c`.
- **Watch mode in sshtac.**
  - **F9** opens a launcher in a new `watch` window of the host's session. Every field of the
    profile can be edited, the connection is tested, and nothing starts without confirmation.
    Afterwards F9 switches between the windows.
  - **Shift+F9** pauses or resumes, in sshtac and on the server. **Ctrl+F9** stops the run and
    shows its summary. F8/F12 in the watch window approve or reject held actions.
  - `/watch [profile]` in the chat does the same as F9.
- Autonomy levels `auto`, `propose` and `shadow`, with a per-action policy (`auto` or `approve`).
- A circuit breaker (actions per hour, repeated invocations on the same anomaly) that drops the
  run to `propose` and pages. Also a spend ceiling, a duration limit and a heartbeat watchdog.
- The web check reads per-site logs (`web_logs` takes wildcards) and reports SQL injection requests that the server answered instead of refusing (`WEB_SQLI`).
- The firewall check ignores bans that fail2ban makes through ufw, as well as through its own chains and sets.
- A repeated anomaly that the AI judged benign every time is skipped without tripping the breaker.
- Any key in the diagnostic or log pane pauses the run. `/note` adds trusted context for the next
  model call, and `/note reversed <id>` marks a false positive.
- A handoff briefing to the chat pane when watch mode pauses, stops or trips its breaker. It goes
  to the AI with your next message (`/briefing` shows it).
- Profiles: `~/.config/sshtac/profiles/*.toml`, plus examples `tiered-a`, `bedding-in` and `shadow`.
- The system prompt lives in `sshtac/prompts/watch-mode.md`. Its hash is recorded in every run header.
- Run summaries go to `~/.local/state/sshtac/runs/runs.jsonl`. New commands: `sshtac runs`,
  `sshtac runs show`, `sshtac runs compare`.
- `sshtac watch --replay DIR --profile NAME [--fake-model]`: a replay harness for A/B tests and
  for the prompt-injection fixtures.
- The status line shows watch mode's state in every window, in red while something needs you.
- The terminal window's title shows the server, with `*!*` in front while watch mode needs you.
- `/block <ip> [ttl]` and `/unblock <ip>` in the control pane run at once. `/note` stays context for the AI's next call, which waits for the next anomaly.
- An attacker that comes back after its block expires is blocked for twice as long each time, up to `block_ttl_max`.
- `ttl_warble = [min, max]` in a profile (each -32768 to 32767) varies each AI block by a random number of seconds in that range. The default `[0, 0]` keeps TTLs exact.
- `sshtac learn HOST` builds a summary of what is normal on a server, from a snapshot (new read-only subcommand `query snapshot`) and its watch-mode logs. Once you approve it, watch mode gives it to the AI as background for that server.

### Changed

- **Send selection moved from F9 to Shift+F7** (copy mode), so F9 is free for watch mode.
  `send_selection` may now share a key with another action, because it only works in a
  selection: a config with `send_selection = "F9"` keeps working.
- If your config binds one of the new default keys (F9, Shift+F9, Ctrl+F9) to another action,
  your binding wins. The watch key stays unbound, and sshtac says so at start.
- The chat's `/help` lists the watch keys and commands.

### Fixed

- Watch mode updates tmux's status line only when it changes. Updating it every second cost about half a CPU core with 14 runs open.
- After `clear`, copying or sending new shell output could give only its last line, or miss its start.

### Deviations from the 0.4.0 spec

- **Profiles are TOML, not YAML.** That's the repo's config format, and it needs no new
  dependency.
- **There's no `thinking_budget`.** Claude Sonnet 5.5 rejects thinking budgets, so profiles set
  `effort` and `thinking = "adaptive" | "off"` instead.
- **Watch mode runs in its own window** of the host's session, not in the shell pane. Your shell
  stays yours.
- **Every helper call is its own SSH process** with the agent key, started from an argv list.
  Nothing is typed into a pane: the left pane is busy with the diagnostic loop.
- **`isolate_host` takes no argument.** It always isolates the server the helper runs on.
- **New read-only subcommand `query neverblock`**, so sshtac can fetch the never-block list.
- **The run ID is passed as `--run-id <id>`.** SSH doesn't forward environment variables by
  default.
- **Operator notes go in the user turn, not the system prompt.** This keeps the cached prefix
  stable. Objectives stay in the (cached) system blocks.
- **Typing in the control pane:** lines starting with `/` are commands, and any other line pauses.
  Keys in the diagnostic and log panes always pause.
