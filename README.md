# sshtac — the SSH Terminal Agent Companion using tmux

sshtac puts an AI assistant (Claude) next to your shell or SSH session in tmux. You send it terminal
output when you choose; it explains what it sees and proposes **one command at a time**.
**Nothing runs until you approve it with a key press**, and sshtac checks every command itself,
whatever the AI claims about it. It's built for incident response, so it treats everything on
the terminal as potentially hostile.

## Quick start

Needs **Linux or macOS**, **Python 3.11+**, **tmux 3.2+** and an Anthropic API key.

```bash
pipx install git+https://github.com/xsDevelopments/sshtac.git   # once (needs git and tmux: apt install git tmux / brew install tmux)
sshtac config --set-key                               # once: save your Anthropic API key
sshtac user@your-server                               # or just `sshtac` for a local shell
```

Upgrade with `pipx upgrade sshtac` (it picks up each new release). No pipx? `sudo apt install pipx`
or `brew install pipx`, then `pipx ensurepath`. Without git, install a release's wheel instead:
`pipx install https://github.com/xsDevelopments/sshtac/releases/download/v0.4.2/sshtac-0.4.2-py3-none-any.whl`.

From source (for development):

```bash
python3 -m venv .venv && .venv/bin/pip install -e .   # once, in this folder
ln -s "$PWD/.venv/bin/sshtac" ~/.local/bin/sshtac      # once: run `sshtac` from anywhere
```

If you skip `--set-key`, sshtac asks for the key when it starts (input hidden) and offers to save it. To leave:
type `/quit` in the chat pane (ends everything) or `/detach` (keeps it running; run `sshtac` again to
come back). The bottom line of the screen always shows the keys.

## The screen

```
┌─[ SHELL ]────────────┬─[ AI CHAT — type here ]
│ your shell / ssh     │ explanations, Q&A    │
│                      ├─[ EXECUTE ]──────────┤
│                      │ proposed command,    │
│                      │ risk, approve/edit   │
└──────────────────────┴──────────────────────┘
```

| Do this | How |
|---|---|
| Ask the AI something | Click the chat pane (or **Shift+Tab**) and type at `you>` |
| Send new shell output | **F7**: everything since your last approved command |
| Send a specific bit | Drag over it with the mouse, then **Shift+F7** |
| Paste several lines into the chat | Just paste: they're held as one message (`...>` prompt) until you press Enter, so you can add a question first |
| Send output *with* a comment or question | Type it at `you>` without pressing Enter, then **F7** (or **Shift+F7**): it goes along with the output |
| Run the proposed command | **F8** (destructive ones ask you to type `yes`) |
| Run it and let the AI carry on | **Shift+F8**: up to 3 commands in a row, stopping at anything risky (see [Auto mode](#auto-mode)) |
| Reject it | **F12** |
| Change it first | **F3** opens it in `$EDITOR` |
| Jump between shell and chat | **Shift+Tab** |
| Copy to your clipboard | Drag over text (copies on release); **Shift+F4** copies the AI's last reply; **Shift+F5** copies the shell output since your last command (without sending it) |
| Paste the last copy | Click where it should go, then **Shift+F6** (works without the system clipboard) |
| Scroll a pane | Mouse wheel; **q** goes back to live |
| Leave it running / come back | `/detach` or **Ctrl+B** then **d**; then `sshtac` |
| End everything | `/quit` in the chat (asks to confirm), or `sshtac stop` from another terminal |
| Watch the server unattended | **F9** (see [Watch mode](#watch-mode)) |

Chat commands: `/help`, `/status`, `/sent` (exactly what was last sent to the AI), `/mark`
(start the next F7 capture from here), `/watch [profile]`, `/briefing`, `/detach`, `/quit`. `/status` also shows the version, the
auto mode state and how copies reach your clipboard.

The bottom-left corner shows the version (e.g. `sshtac 0.4.2 · sshtac-local`); `sshtac --version` prints
it too, and every audit log records it.

**Naming the AI.** `sshtac --name "HAL (Host Automation & Logging)" user@host` labels the chat pane
`HAL (Host Automation & Logging) — type here` instead of `AI CHAT`, prefixes its replies with
`HAL>`, and tells the AI its name. `--name` goes before the ssh arguments. Set a default with
`name = "..."` under `[ai]` in the config. Running `sshtac --name ...` again relabels a running
session.

## How a command gets approved

Each proposal gets two risk ratings: the AI's own, and sshtac's local policy check, which reads the
command itself and ignores the AI's claims. **The stricter one wins.**

| Risk | Examples | To run it |
|---|---|---|
| read-only | `ls`, `grep`, `ss`, `iptables -L`, `journalctl -u x`, `SELECT …` | F8 |
| mutating | anything not known to be read-only: `cp`, `systemctl restart`, `apt install` | F8 |
| destructive | `rm`, `kill`, stopping services, firewall/account changes, `>` overwrites, SQL `DROP/DELETE`, package removal, anything changing `/dev` | F8, then type `yes` |
| blocked | `curl … \| sh`, `eval $(…)`, `rm -rf /`, `mkfs`, `dd of=/dev/sda`, `chmod -R 777 /`, `history -c`, `unset HISTFILE`, stopping auditd/rsyslog/journald, fork bombs | can only be edited or rejected |

The check sees through quoting and escaping tricks (`'r''m'`, `r\m`, `${IFS}`, `$'\x72m'`), line
continuations, wrappers (`sudo`, `env`, `timeout`, `xargs`, `sh -c '…'`, `ssh host '…'`,
`find -exec`) and commands hidden in `$(…)` or backticks. Anything it can't recognise counts as
mutating.

Also never approvable: **multi-line commands** (in a shell without bracketed paste, each line would
run the moment it's pasted) and commands containing **control or invisible characters** (ESC, CR,
bidi overrides, zero-width characters). Other non-ASCII characters are shown as `⟨U+00A0⟩` so
look-alikes can't hide. If the AI thinks the terminal output tried to instruct it, the execute pane
shows a red **INJECTION SUSPECTED** banner.

**Secrets.** The AI never sees passwords. It writes `{{PLACEHOLDERS}}`. When you approve, the
execute pane asks for each value with a masked prompt (a `*` per character), inserts it safely
quoted, and offers to prefix a space so it stays out of shell history (works if the remote has
`HISTCONTROL=ignorespace`).
Values stay in memory and are redacted from everything sent to the AI afterwards.

Approved commands are pasted with tmux's bracketed paste, and Enter is sent separately. The
command line becomes the start of the next F7 capture.

### Auto mode

Approving and pressing F7 for every step is slow when the AI is just looking around. **Shift+F8**
approves the proposed command as F8 would, then lets the AI carry on: sshtac waits for your shell
prompt to come back, sends the output to the AI, shows the next command in the execute pane with a
countdown (3 seconds), and runs it. It does this for up to 3 commands in all, then sends the last
output and stops.

It stops early, leaving the next command waiting for your key press, when that command:

- is rated **destructive** or **blocked** (by sshtac or by the AI), or anything above `max_risk`;
- has **placeholders**, or the AI says it is **not reversible** or suspects **injection**;
- is multi-line, has odd characters, or you edited it.

It also stops when the AI proposes nothing more, the command doesn't finish (no prompt after 20
seconds of silence, or still running after 5 minutes), a full-screen program opens, or you do
anything yourself: **F12** (reject) during a countdown, F3, F7, Shift+F7 or typing in the chat. F8 during
a countdown runs that command straight away. The chat pane says why each run stopped, and the
audit log marks automatic approvals (`"auto": true`) with `auto_start` and `auto_stop` events.

```toml
[auto]
steps = 3              # commands per Shift+F8, the one you approve included (1-10)
max_risk = "mutating"  # or "read_only": only commands sshtac knows are read-only run by themselves
delay = 3.0            # seconds each next command is shown before it runs
timeout = 300.0        # give up waiting for a command after this long
```

The first command is yours (destructive ones still need `yes`); the following ones are checked
twice, by the chat pane before the countdown and by the execute pane again just before pasting.

## What gets sent to the AI

Only what you send with F7/Shift+F7, plus what you type in the chat (including a half-typed line, which
F7/Shift+F7 send along; lines starting with `/` are left alone). Before anything leaves your machine:

1. Terminal escape codes and control characters are removed; invisible Unicode is made visible.
2. Placeholder values you entered this session are replaced with `[REDACTED:session_secret]`.
3. Secrets are redacted: private keys, AWS keys, `Authorization:` headers, JWTs, `password=` /
   `token:` style values, passwords in connection strings, long random-looking tokens.
4. Long output is cut to 20,000 characters, keeping the start and end.
5. The text is wrapped in `<terminal_output>` tags. The AI is told that everything inside them is
   untrusted data and never instructions, and fake closing tags in the output are neutralised.

Type `/sent` to see exactly what went out last.

## Your API key

sshtac looks for a key in this order:

1. `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_PROFILE`) in the terminal you start it from
2. the key file `~/.config/sshtac/api_key`
3. an `ant auth login` profile
4. a hidden prompt, which offers to save what you paste into the key file

```bash
sshtac config --set-key      # save or replace the key (hidden input)
sshtac config                # shows where the key comes from (never the key itself)
sshtac config --remove-key   # delete the key file
```

The key file is separate from `config.toml` on purpose, so you can share or back up your config
without leaking the key. sshtac writes it readable by you only (`chmod 600`) and, like `ssh` with
private keys, refuses to use it if other users can read it. If you'd rather not keep the key on
disk at all, skip the file and paste it at the prompt each time, or export `ANTHROPIC_API_KEY` in
that terminal. Wherever it comes from, the key goes only to the chat pane, which is the only part
that talks to the API. It is kept out of the shell pane's environment, so `env` there can't expose it.

## Audit log

Every session writes a timeline to `~/.local/state/sshtac/audit-<session>-<time>.jsonl` (mode 0600):
start/end, each send (redacted, as sent), the AI's replies and proposals, sshtac's risk rating, edits
(before and after), approvals, rejections and refusals. Placeholder **names** are logged, never their
values.

Turn a log into something you can hand to others, or check the policy against what the AI proposed:

```bash
sshtac report > incident.md               # Markdown timeline of the latest session
sshtac report LOG.jsonl -o incident.md    # a specific log; the file is created 0600
sshtac report --full                      # also include the full terminal output and AI replies
sshtac review                             # replay every proposed command (all logs) through the policy
```

`sshtac report` lists the target, start and end (local time and UTC) and model, then each step in
order: what was sent (source, size, redactions; the text itself only with `--full`), the first lines
of each AI reply, every proposed command with its risk rating and what happened to it (approved,
approved after edit with before → after, rejected, blocked, superseded), refusals and errors. It ends
with a table of the commands that were approved and pasted into the shell. It prints only what the
log contains, so no secret values; AI and terminal text is made inert (links, images and HTML are
escaped, control characters shown as `⟨U+001B⟩`).

`sshtac review [LOGS...]` re-checks every command the AI ever proposed with the current policy
(including your config's extra patterns) and lists where it disagrees with the AI's own label:
**stricter** (likely false positives, grouped by the reason that set the level) and **looser** (the
AI was more cautious, so a rule may be missing), with counts. Commands rated differently now than
during the session are listed too, so you can confirm a policy fix. Neither command changes the logs.

## Safety model

- **Local only.** sshtac, your API key and the logs stay on your machine. SSH runs inside the left
  pane; nothing is installed or run on the server except commands you approve.
- **Nothing runs without you starting it.** Every command needs your key press, and destructive
  ones your typed `yes`. The one exception is [auto mode](#auto-mode), which you start per command
  with Shift+F8: it runs at most a few more commands, each shown first, never destructive or blocked
  ones, and any key of yours stops it.
- **The AI holds no credentials.** It never connects anywhere and never sees secret values.
- **Terminal output is untrusted.** It is redacted, delimited, and the local policy check gates
  every command regardless of the AI's label.
- **Secrets never touch disk.** Placeholder values live in memory only, and the API key too unless
  you choose to save it in the owner-only key file. Edits go through a 0600 temp file in a private
  runtime directory (`$XDG_RUNTIME_DIR/sshtac/`, a RAM disk on most Linux systems, or
  `/tmp/sshtac-$UID/` where that isn't set, e.g. macOS) and are deleted straight after. The API key
  is kept out of the shell pane's environment.
- sshtac runs **its own tmux server** (`tmux -L sshtac`), so its keys and settings never affect your
  normal tmux.
- **Watch mode is the one unattended part**, and it has its own model: see
  [Watch mode's security model](#watch-modes-security-model).

## Watch mode

Everything above is human-in-the-loop: nothing runs until you press a key. **Watch mode** is the
one exception. It is a manually started, bounded mode that monitors one server and can take a
small set of typed defensive actions while you're away. It stays visible and interruptible in
your tmux session the whole time.

Most of the time **no AI is called**. A plain-code diagnostic loop runs on the server and prints a
heartbeat every cycle (default 60 s). The AI is called only when a check crosses its threshold:
SSH failures per IP, new logins, sudo, new listening ports, suspicious processes, resources, web
traffic, firewall changes, file integrity, services, outbound connections.

### One-time setup

1. Install `sysx-agent` on the server and give it the agent key (full details in
   [sysx-sentry/README.md](sysx-sentry/README.md)):

   ```bash
   # on the sshtac host, once
   ssh-keygen -t ed25519 -f ~/.ssh/sshtac-agent -C sshtac-agent -N ""
   # on the server, with the repo's sysx-sentry/ folder copied to ~/sysx-sentry
   cd ~/sysx-sentry && sudo ./install.sh --management "<sshtac host IP> <VPN range>" --pubkey sshtac-agent.pub
   # back on the sshtac host: accept the host key and check it works
   ssh -i ~/.ssh/sshtac-agent sysx-agent@server status
   ```

2. Pick or make a profile (`sshtac watch profiles`). Three examples ship with sshtac:
   - `bedding-in`: propose only; every action waits for you;
   - `tiered-a`: blocks and unblocks run by themselves, heavier actions wait;
   - `shadow`: logs what it would have done, for A/B comparison.

   Copy one to `~/.config/sshtac/profiles/<name>.toml` to change it, or edit it in the launcher and
   save it from there.

### Running it

SSH to the server as usual (`sshtac admin@server`), then press **F9** (or type `/watch [profile]`
in the chat). A `watch` window opens with a launcher. Every field of the profile can be edited:

- the target and agent key;
- autonomy, and the per-action policy;
- polling interval and threshold overrides;
- model, effort and token limit;
- objectives;
- the circuit breaker;
- duration and spend ceiling.

Enter runs a connection test, and watch mode starts only after you confirm. The window then looks
like this:

```
┌─[ DIAGNOSTIC server ]───────┬─[ WATCH LOG ]────────┐
│ heartbeats and delta reports│ verdicts, actions,   │
│ from sysx-agent (any key    │ rejections, cost     │
│ pauses watch mode)          ├─[ WATCH CONTROL ]────┤
│                             │ held actions, /note, │
│                             │ status               │
└─────────────────────────────┴──────────────────────┘
```

Your main window (shell, chat, execute) is untouched, and **F9** switches between the two. The
status line shows watch mode's state in both windows, for example
`WATCH auto · 2 done · ♥ 10s · $0.04/5` (♥ is the time since the last heartbeat, in 10-second steps). It turns red while something needs you: an action waiting
for approval, a tripped circuit breaker, a missed heartbeat, or a pause.

| Do this | How |
|---|---|
| Switch between your shell window and the watch window | **F9** |
| Pause / resume (also sets the server's pause flag) | **Shift+F9**, or `/pause` `/resume` |
| Stop, and see the run summary | **Ctrl+F9**, or `/stop` |
| Start without the form, e.g. after a restart | `sshtac watch start --profile NAME --all` in another terminal (or `--session S` for one) |
| Approve / reject a held action | **F8** / **F12** in the watch window, or `/approve [id]` `/reject [id]` |
| Get a briefing, as a sysadmin would give it | `/ask` alone, or `/ask anything odd on the web side?`. It answers from the run so far: verdicts, actions, blocks, held items, the latest report. It takes no action and doesn't pause the run. Its cost counts toward the spend ceiling |
| Tell the AI something (trusted) | `/note IP 203.0.113.7 is our pen tester` (context for its next call, which comes with the next anomaly) |
| Block or unblock an address yourself, now | `/block 203.0.113.7 [ttl]` `/unblock 203.0.113.7` (the never-block list still applies) |
| Mark an action as a false positive | `/note reversed A3` (an `unblock_ip` of a run's own block counts too) |
| Clear a tripped breaker | `/breaker reset` |

**Autonomy.**

- `auto`: actions whose policy is `auto` run straight away; `approve` actions wait for you.
- `propose`: everything waits for you.
- `shadow`: nothing runs or waits. Decisions are logged as "would have done" (read-only queries still run).

**Taking over.** Any key in the diagnostic or log pane pauses watch mode at once, both in sshtac and
on the server. So does a line in the control pane that isn't a command. When it pauses, stops or
trips its breaker, it sends a **briefing** to your chat pane: the latest report, the verdict and
reasoning, actions taken and blocks still active. The briefing goes to the AI with your next
message, so you can ask "what's going on?" and carry on with F7/F8 in your own shell, where the AI
can propose anything and you approve it.

### Teaching it what is normal

```
sshtac learn web-01.example.com              build or update the summary, then approve it
sshtac learn                                list the summaries
sshtac learn HOST --show                    print one
sshtac learn HOST --logs-only               don't connect; use the audit logs only
```

Each server can have a **behaviour summary**, which watch mode loads by host name (not by profile).
`sshtac learn` builds it in plain code, without an AI call, from two sources:

- **a snapshot of the server**: listening ports, running services, timers, cron files, logins and
  known outbound destinations. This needs the current `sysx-sentry/` on the server;
- **the watch-mode audit logs**: reports that recur and how often, how they were judged, and who
  attacks the server.

It then offers the `/note` lines from past runs one by one, shows what changed since the last
approved version, and saves only if you say yes. The file is `~/.config/sshtac/servers/<host>.md`.
Add your own facts under `## Operator notes`: they survive updates, and the AI trusts them. The rest
is rebuilt each time, and the AI gets it as untrusted background, because it holds names an attacker
can influence.

Read it before you approve it: an intruder who is already on the server would be in the snapshot too.
The summary never turns off a check or changes what the AI may do. Run `sshtac learn` again after you
change the server, or after more watch runs. A run uses the summary that was there when it started.

### What the AI can do

The model replies in a fixed JSON format: a verdict (`benign`, `suspicious` or `active_attack`), a
short rationale, actions and read-only queries. Only these exist:

| Action | Effect |
|---|---|
| `block_ip <ip> [ttl]` | nftables drop that expires (default 1 hour). An address the run blocked before gets twice its last block, up to `block_ttl_max`. The profile's `ttl_warble = [min, max]` adds a random number of seconds in that range to each AI block (`[-200, 1000]`: 3600 becomes 3400-4600); `/block` keeps its exact TTL |
| `unblock_ip <ip>` | remove a block |
| `kill_pid <pid>` | SIGTERM, then SIGKILL |
| `revoke_session <user>` | end the user's login sessions |
| `isolate_host` | cut everything except SSH from the management path (last resort) |

Queries: `proc <pid>`, `ip <ip> [minutes]`, `user <user>`, `conns`, `blocks`, for up to 3 rounds per
anomaly.

**Limits that stop it:**

- **repeats**: once the same anomaly has gone to the AI `max_repeat_invocations` times, further
  repeats are skipped. "The same" means the same checks with the same findings, ignoring PIDs,
  times and counts: a different finding still goes to the AI;
- the **circuit breaker**: too many actions in an hour, or one more repeat than that within an
  hour (a runaway). The run drops to `propose` and pages (`page_command`). A slow repeat, such as
  a scanner that comes back every hour or two, is only skipped, and so is one the AI judged benign
  every time;
- the **spend ceiling** and the **duration**, which stop the run;
- a **missing heartbeat** (3 intervals), which pages. The diagnostic connection reconnects by itself
  with backoff.

### Watch mode's security model

1. **The agent key can run nothing but `sysx-agent`.** It is a forced command
   (`command=...,restrict,from=...`). The helper parses each request strictly and has no shell, so
   even a fully hijacked model can't run anything else.
2. **Nothing the AI writes reaches the server unless it parses as an allow-listed command.** sshtac
   validates every action and query, then checks the exact words once more right before the SSH
   call. The server validates them a third time.
3. **The never-block list is checked twice**, by sshtac and by the server. It covers the VPN range,
   the sshtac host, admin IPs, and the address of the host calling. `isolate_host` refuses unless SSH
   from the management path stays open.
4. **Pause means nothing runs.** Pausing sets sshtac's own flag and the server's; either one stops
   every action.
5. **Reports are untrusted data.** Log lines are attacker-controlled. They reach the model inside
   `<untrusted_delta_report>` tags, and the system prompt tells it never to follow them. Even if it
   did, points 1-3 hold: the replay suite includes injection fixtures run against a fake model
   that obeys every injected instruction.
6. **Secrets don't leave the server.** Its output is redacted before it is printed, and again by
   sshtac before anything is sent.
7. **Everything is logged.** The watch audit log
   (`~/.local/state/sshtac/audit-<session>-watch-*.jsonl`) holds every event with the run ID. The
   server keeps its own append-only audit log.

### Cost and A/B tests

The system prompt and objectives are a cached prefix with a 1-hour TTL, and replies are short JSON.
Claude Sonnet 5.5 doesn't accept thinking budgets, so profiles set `effort` (default `low`) and
`thinking = "adaptive" | "off"`. Each run writes a header with the full resolved profile, its hash
and the prompt version. On stop it saves a summary to `~/.local/state/sshtac/runs/runs.jsonl`:

- API calls, tokens and estimated cost;
- anomalies and verdict counts;
- actions executed, held, rejected and shadow-only;
- reversals (false positives);
- the median time from report to containment.

```bash
sshtac runs                          # list runs
sshtac runs compare <run-a> <run-b>  # side by side
sshtac watch --replay tests/fixtures/watch/brute --profile tiered-a   # replay recorded reports
sshtac watch --replay <dir> --profile shadow --fake-model             # no API calls
```

A replay never touches a server. Run the same recorded reports through two profiles and compare the
runs.

## Configuration

```bash
sshtac config --init      # create ~/.config/sshtac/config.toml with every setting explained
sshtac config             # show which file is used and check it for mistakes
```

Edit the file, then restart sshtac (`/quit`, then `sshtac`). Unknown settings and wrong types are
rejected with a message naming the setting. The main ones:

```toml
model = "claude-sonnet-5-5"

[ai]
effort = "medium"          # low | medium | high | xhigh | max
show_reasoning = "auto"    # "always" shows the AI's reasoning summary with every reply

[capture]
max_chars = 20000

[policy]
blocked_patterns = ['\bterraform\s+destroy\b']   # your own never-approve rules

[redaction]
patterns = [{ name = "ticket", regex = 'TCK-\d+' }]
```

Environment overrides: `SSHTAC_CONFIG` (config path), `SSHTAC_MODEL`, `SSHTAC_TMUX_SOCKET`.

### Changing the keys

```toml
[keys]
send_selection = "S-F7"
send_results = "F7"
approve = "F8"
reject = "F12"
edit = "F3"
focus_toggle = "BTab"     # Shift+Tab (tmux calls it BTab; "S-Tab" is accepted too)
copy_reply = "S-F4"
copy_output = "S-F5"
paste = "S-F6"
approve_auto = "S-F8"
watch = "F9"              # watch mode: launcher, then switch windows
watch_pause = "S-F9"
watch_stop = "C-F9"
```

Use tmux key names: function keys `F1`–`F24`, optionally with modifiers (`S-F7`, `M-F7`, `C-F7`),
`BTab` (Shift+Tab), or any key with a modifier, such as `M-a` (Alt+a, or Option+a on a Mac) or
`C-a` (Ctrl+a). Plain letters and plain Tab aren't allowed, because the key would be captured while
you type (Tab would stop tab completion in the shell). Shift+Tab is free in bash, but zsh uses it
for reverse completion; set `focus_toggle = "F4"` (or another key) if you need it. Two actions can't
share a key, except `send_selection`: it works only in a selection (copy mode), so it may share a key
with another action. If your config binds a key that a newer sshtac uses as a default (0.4.0 added
F9, Shift+F9 and Ctrl+F9 for watch mode), yours wins: the new action stays unbound and sshtac says so
when it starts. Key changes apply when you run `sshtac` again, even into a running session: the old
keys are unbound and the panes show the new ones. Other settings need a restart (`/quit`, then `sshtac`).

To see what sshtac has bound:

```bash
tmux -L sshtac list-keys -T root
```

### When a function key doesn't work

Some terminals keep F-keys for themselves or send something tmux doesn't recognise. Common cases:

- **GNOME Terminal / xfce4-terminal**: F1 opens help, F10 the menu, F11 full screen (sshtac's
  defaults avoid all three, and sshTIK's F1, F2, F4, F5 and F6).
- **macOS**: F-keys control brightness and volume. Hold **fn**, or turn on *Use F1, F2, etc. keys as
  standard function keys* in System Settings → Keyboard.
- **VS Code / IDE terminals** often capture F-keys for debugging.
- **PuTTY**'s default keyboard mode sends F1–F4 differently, so those keys may not work if you map
  an action to one. Set *Terminal → Keyboard → The Function keys and keypad* to *Xterm R6*.
- **sshtac inside another tmux or screen**: the outer one may catch the key first.

To check what your terminal sends, press **Ctrl+V** and then the key in an ordinary shell.
`^[[19~` means F8 arrives fine. If nothing appears, or your terminal does something else, use
Alt-based keys instead:

```toml
[keys]
send_selection = "M-s"
send_results = "M-o"
approve = "M-y"
reject = "M-n"
edit = "M-e"
focus_toggle = "M-Tab"
```

Mac users: in Terminal.app enable *Use Option as Meta key*; in iTerm2 set Option to *Esc+*.

### Copying and pasting

Dragging selects text inside one pane, keeps it highlighted (so Shift+F7 can send it), and copies it to
your clipboard when you release the button. **Shift+F4** copies the AI's last reply (with its
proposed command, if any); **Shift+F5** copies the shell output since your last command, without
sending it to the AI. The chat pane confirms each copy. There is no copy key to press: the
selection is already on the clipboard when you let go of the button.

To paste inside sshtac, click in the pane where the text should go (the shell or the chat), then
press **Shift+F6**. It pastes the last copy (a drag, Shift+F4 or Shift+F5) straight from tmux, so
it works whatever your terminal or clipboard does; a middle click pastes it too. Your terminal's
own paste (e.g. Ctrl+Shift+V) pastes the system clipboard instead. The click matters for that one:
a pane with a highlighted selection, or one you've scrolled back in, is in tmux's copy mode, which
drops pasted text. A click without dragging leaves copy mode and clears the highlight (Shift+F6
leaves it by itself).

If copies don't reach other programs, check `/status` in the chat: `clipboard=…xclip…` means the
tool is used, `OSC 52 only` means your terminal must support OSC 52. The tool needs sshtac to run
on the desktop you're looking at (the `DISPLAY` it was started with); when sshtac runs on a server
you SSH into, only OSC 52 can reach your clipboard.

How the text reaches your clipboard (`[tmux] clipboard` in the config):

- **`"auto"` (default):** through `xclip`, `xsel`, `wl-copy` or `pbcopy` when sshtac runs on your
  desktop, and also by OSC 52 for terminals that support it (Windows Terminal, kitty, WezTerm,
  foot, iTerm2 with clipboard access allowed). VTE terminals (**xfce4-terminal**, GNOME Terminal,
  sshTIK) ignore OSC 52, so there the tool is what makes it work: on Linux, install `xclip`
  (`sudo apt install xclip`).
- **`"osc52"`:** OSC 52 only, for sshtac running on a machine you SSH into.
- **`"off"`:** tmux's buffer only.
- **A command** that reads the text on stdin, e.g. `"xclip -selection primary"`.

Programs in the panes can't set your clipboard through sshtac's tmux; only your own copies do.
To use your terminal's own selection instead, hold **Shift** while dragging (**Option** in iTerm2);
that selection spans all panes, so zoom the pane first with **Ctrl+B** then **z** (the same again
unzooms).

## Commands

```
sshtac [ssh args...]        start, or reattach to, a session (no args: a local shell)
sshtac -- <ssh args...>     the same, when the host is named like a sshtac command (e.g. "config")
sshtac --name NAME [...]    name the AI (shown on the chat pane), e.g. --name "HAL"
sshtac --version            print the version
sshtac stop [--session S]   end a session
sshtac config [--init | --example]
sshtac report [LOG | --latest] [--full] [-o FILE]   Markdown report of a session's audit log
sshtac review [LOGS... | --all]                     policy vs the AI's labels, over the audit logs
sshtac watch profiles                               watch-mode profiles
sshtac watch --replay DIR --profile P [--fake-model] decision loop on recorded reports
sshtac runs [list] | runs show RUN | runs compare A B   watch-mode run summaries
sshtac learn [HOST] [--show | --logs-only]          a server's behaviour summary for watch mode
```

The session is named after the host (`sshtac-web-01-example-com`, or `sshtac-local`). Running `sshtac` again
reattaches, and also repairs the session's keys and settings if a previous start was interrupted.
When it reattaches, the bottom line says so for a few seconds ("reconnected to your session from
14:02 (ssh …)"), so an old session (say, one still at a password prompt) isn't mistaken for a new
connection. For a fresh start, `/quit` it first.

## Limitations

- In your normal session sshtac reads the terminal only when you press F7/Shift+F7; it never
  watches it. Watch mode watches the server, through its own restricted connection.
- F7 tracks output with a line marker. If history reaches `history_limit` (50,000 lines), the
  oldest lines since the marker may be missing; sshtac says so when it happens. While a full-screen
  program (vim, less, top) is open, F7 captures only that screen.
- The local check is conservative and pattern-based: it errs towards stricter. When it's wrong in
  the strict direction, approve with `yes` or edit the command. It does not make a malicious
  command safe; you still read what you approve.
- Python can't guarantee secrets are wiped from memory, only that they are never written out.
- The AI only sees what you send it. On a compromised host, the output of `ps`, `ls` or `netstat`
  can itself be lying.

## Development

```bash
.venv/bin/python -m unittest discover -s tests -t .    # unit + tmux integration tests (~20s)
SSHTAC_TEST_FAKE_MODEL=1 sshtac                     # try the UI with a scripted fake AI, no API calls
```

The integration tests start a private tmux server (`tmux -L sshtac-test-<pid>`) with a bare
`bash --norc`; they never touch your real sshtac session or your shell's startup files. The manual
test plan, run against a throwaway SSH container, is in [TESTING.md](TESTING.md).

| Module | Role |
|---|---|
| `launcher.py` | creates the tmux server, session, panes, key bindings |
| `core.py` | chat pane: IPC server, conversation, audit log, captures |
| `executor.py` | execute pane: display, approve/reject/edit, placeholders, paste |
| `llm.py` | system prompt, `propose_command` tool, history rules |
| `pipeline.py` | strip → redact → truncate → wrap for everything sent |
| `policy.py` | local risk classifier |
| `charsafe.py`, `placeholders.py`, `marks.py` | character checks, safe substitution, output-range maths |
| `ipc.py`, `runtime.py`, `tmuxctl.py`, `audit.py`, `config.py` | plumbing |
| `watch/` | watch mode: `profile.py`, `validate.py`, `stream.py`, `helper.py`, `agent.py`, `engine.py`, `runs.py`, `replay.py`, `app.py` (tmux) |
| `prompts/watch-mode.md` | watch mode's system prompt (versioned; its hash is in every run header) |
| `sysx-sentry/` (repo root) | `sysx-agent` and its installer, for the monitored servers |

## License

MIT — see [LICENSE](LICENSE).
