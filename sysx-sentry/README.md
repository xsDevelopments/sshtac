# sysx-agent: the server side of sshtac watch mode

`sysx-agent` is what sshtac watch mode talks to on a monitored server. It is the
**only** program the sshtac agent key can run there. It does three things:

- runs a plain-code diagnostic loop (no AI) that reports anomalies;
- answers a few read-only queries;
- carries out five typed defensive actions.

Everything it prints is redacted first, and every request is written to an
append-only audit log.

```
sshtac host ──ssh -i sshtac-agent──▶ sysx-agent (forced command, user sysx-agent)
                                      ├─ diagnostic  → sysx-agent-diagnostic.sh (loop)
                                      ├─ query …     → read-only, redacted
                                      ├─ action …    → validated, then a fixed sudo argv
                                      └─ pause / resume / status
```

## Install

On the server (Debian/Ubuntu shown; it needs `python3` 3.9+, `nftables`, `sudo`,
`iproute2`, `procps` and systemd):

```bash
sudo apt install python3 nftables sudo
# copy the repo's sysx-sentry/ folder here first (scp -r sysx-sentry server:), or clone it:
git clone https://github.com/xsDevelopments/sshtac.git && cp -r sshtac/sysx-sentry ~/sysx-sentry
cd ~/sysx-sentry
sudo ./install.sh --management "203.0.113.10 10.8.0.0/24" --pubkey /path/to/sshtac-agent.pub
```

- `--management` is the sshtac host plus the xsNetworks VPN range. `isolate_host`
  keeps SSH open to exactly these addresses, and `block_ip` refuses them.
- `--pubkey` installs the agent key with the forced command and a `from=`
  restriction to the management path. Without it, the script prints the line to add.

The script is idempotent. Run it again to update the programs; it never
overwrites a config file you have edited. On the sshtac host, create the key
once:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/sshtac-agent -C sshtac-agent -N ""
ssh -i ~/.ssh/sshtac-agent sysx-agent@server status
```

## Subcommands

| Subcommand | Kind | What it does |
|---|---|---|
| `diagnostic [--interval N] [--threshold KEY=N]...` | loop | Runs the checks every N seconds (default 30) |
| `diagnostic --rebaseline` | human | Rebuilds the baselines from the current state, then exits |
| `query proc <pid>` | read | Process detail, its ancestors and children, its sockets |
| `query ip <ip> [--minutes N]` | read | Journal, web-log and connection lines mentioning the IP |
| `query user <user>` | read | Sessions, recent logins, sudo use, processes |
| `query conns` | read | Connection summary, top remote addresses, listening sockets |
| `query blocks` | read | Active blocks with time left, isolation state |
| `query neverblock` | read | The effective never-block list (sshtac fetches it at start) |
| `query snapshot` | read | What runs here normally: services, timers, cron files, listening ports, logins, outbound destinations (for `sshtac learn`) |
| `action block_ip <ip> <ttl>` | action | nftables drop that expires after `ttl` seconds |
| `action unblock_ip <ip>` | action | Removes a block |
| `action kill_pid <pid>` | action | SIGTERM, then SIGKILL after `kill_grace` seconds |
| `action revoke_session <user>` | action | `loginctl terminate-user` plus the user's sshd processes |
| `action isolate_host` | action | Drops all traffic except SSH to/from the management path |
| `pause` / `resume` / `status` | control | The pause flag every action checks |
| `unisolate` | human | Lifts `isolate_host` |

Any of these may be prefixed with `--run-id <id>`, which is recorded in the
audit log. sshtac sends its run ID this way.

Action results are one line: `SYSX RESULT {"result": "ok|paused|rejected|error", ...}`.
Exit codes: 0 ok, 1 error, 2 rejected, 3 paused.

## Security model

- **A forced command, with no shell.** The key's `authorized_keys` line is
  `command="/usr/local/bin/sysx-agent",restrict,from="<management>"`. sshd runs
  the helper whatever the client asks for. The helper splits
  `SSH_ORIGINAL_COMMAND` with `shlex`. It rejects any word outside
  `[A-Za-z0-9_.:/=,-]`, then parses against a fixed grammar. Anything
  unrecognised is rejected and logged.
- **Strict arguments.** IPs must be valid v4/v6 addresses. Loopback,
  unspecified, multicast and link-local addresses are refused, and
  `::ffff:a.b.c.d` is treated as `a.b.c.d`. PIDs are integers up to 4194304.
  Usernames must match `^[a-z_][a-z0-9_-]{0,31}$`. TTLs must fall between
  `ttl_min` and `ttl_max`.
- **Never-block.** `block_ip` refuses anything that overlaps
  `never-block.conf`, the management path, or the address of the host calling
  it right now. sshtac runs the same check before it sends anything.
- **Protected processes and users.** `kill_pid` refuses PID 1, kernel threads,
  its own process and callers, and anything named in `protected_processes`
  (sshd, systemd, ...). It re-checks the process start time before SIGKILL, so a
  reused PID is left alone. `revoke_session` refuses `protected_users`.
- **Isolation keeps the management path.** `isolate_host` loads
  `/etc/sysx-agent/isolate.nft`, which install.sh generates from the management
  list; the load is one atomic nft transaction. The helper refuses unless that
  file keeps SSH open to every management entry *and* to the calling host. Lift
  it with `sysx-agent unisolate`, or as root: `nft delete table inet sysx_isolate`.
- **Blocks expire.** Blocks are elements with timeouts in nftables sets
  (`table inet sysx_agent`), so the kernel removes them on time. The table is
  recreated at boot by `sysx-agent-nft.service`; blocks do not survive a reboot.
- **Pause.** While `/var/lib/sysx-agent/paused` exists, every `action` returns
  `paused` and does nothing. sshtac sets it whenever you pause watch mode.
- **Redaction.** Every report and query result is cleaned before it is
  printed. Escape sequences and control characters are stripped. Secrets are
  masked: private keys, connection-string passwords, JWTs, AWS keys,
  `Authorization:` headers, bearer tokens, `password=`/`--password`,
  `secret`/`token`/`api_key` values, GitHub, Slack and Anthropic tokens, and
  other high-entropy strings. Hex digests and paths are kept. Add or disable
  patterns in `redaction.conf`.
- **Report framing.** The diagnostic script indents all content, and the
  helper adds a random report ID to each `BEGIN`/`END` pair. Content lines that
  start like protocol lines (`===`, `SYSX`) are indented, so log text can't
  forge a report boundary or a heartbeat. Reports are capped at
  `REPORT_MAX_CHARS` (default 12000, about 3k tokens) and end with a
  `[truncated N lines]` note, so a log flood can't inflate AI cost.
- **Audit log.** `/var/log/sysx-agent/audit.log` holds one JSON line per
  request: time, run ID, calling IP, command, result and detail. Rejected
  requests are logged too. install.sh sets `chattr +a` where the filesystem
  supports it, so even the `sysx-agent` user can only append.
- **Least privilege.** `sysx-agent` is a system user with a locked password,
  in the `systemd-journal` and `adm` groups so it can read logs. Its sudoers
  drop-in (`/etc/sudoers.d/sysx-agent`, checked with `visudo -c`) allows only:
  - nft element add/delete on its own two sets;
  - listing those sets;
  - loading or deleting the isolation table;
  - `kill -TERM`/`-KILL`;
  - `loginctl terminate-user`;
  - `pkill -KILL -u <user> -x sshd`;
  - four fixed read-only calls to `sysx-agent-privread` (file hashes, `ss -p`,
    fail2ban status, the ruleset hash).

  The account has **no read or write access to backup paths or snapshot
  tooling**, and nothing in its sudoers rules reaches them. Keep it that way:
  don't add it to groups that own backups, and don't grant it more sudo.

### Limits worth knowing

- The sudoers wildcards (`kill -TERM [0-9]*`, `loginctl terminate-user *`) are
  broader than what the helper accepts. They are only reachable through the
  helper, which is the real boundary. Someone who can run commands as
  `sysx-agent` some other way could use them.
- Isolation also cuts the server's outbound DNS, NTP and package traffic until
  it is lifted.
- `revoke_session` ends sessions; it doesn't lock the account or remove keys.
  Do that by hand (sshtac proposes it in your normal session).

## Config files (`/etc/sysx-agent/`)

| File | What it holds |
|---|---|
| `agent.conf` | Management path, TTL bounds, kill grace, protected processes/users, web log paths, output caps |
| `never-block.conf` | IPs/CIDRs `block_ip` must never touch (VPN range, sshtac host, admin IPs) |
| `thresholds.conf` | When each diagnostic check reports (per interval), and the report cap |
| `redaction.conf` | Extra redaction patterns (`name<TAB>regex`) or `-name` to disable a default |
| `isolate.nft` | Generated by install.sh; don't edit. Re-run install.sh after changing `management` |
| `sysx-agent.nft` | The block table, loaded at boot |

Baselines and per-cycle state live in `/var/lib/sysx-agent/`. If a change is
intentional (a new service, updated sudoers), rebuild the baselines:

```bash
sudo -u sysx-agent /usr/local/bin/sysx-agent diagnostic --rebaseline
```

## The diagnostic checks

| # | Check | Reports when |
|---|---|---|
| 1 | `ssh_auth` | One IP fails `SSH_FAIL_PER_IP` logins in an interval, or a login succeeds from an address not seen before |
| 2 | `sudo` | Failed sudo attempts, or sudo by a user not seen before |
| 3 | `logins` | A user logs in who wasn't logged in at baseline time |
| 4 | `ports` | A listening port that isn't in the baseline (with its process) |
| 5 | `processes` | A new process with high CPU, running from `/tmp`, `/dev/shm`, `/var/tmp` or `./`, or with a known miner name |
| 6 | `resources` | Load per CPU, available memory or disk use crosses its limit |
| 7 | `web` | Requests from one IP, 5xx count or probe-looking paths cross their limits, or an SQL injection request wasn't refused (answered 2xx or 5xx). Reads every log in `web_logs` |
| 8 | `firewall` | The ruleset changes outside sysx-agent's own tables |
| 9 | `integrity` | passwd/shadow/group/sudoers/sshd_config/crontabs/systemd units/authorized_keys change, or a binary in `/usr/bin`/`/usr/sbin` changes |
| 10 | `services` | A unit newly fails, or a new unit or timer appears (reported once) |
| 11 | `outbound` | A new outbound connection to a port outside `OUTBOUND_OK_PORTS` |

Each report starts with `SUMMARY triggered=<checks> host=<name> interval=<s>`,
has one section per triggered check, and ends with a `[quiet]` line naming the
rest.

`web_logs` in `agent.conf` takes wildcards. By default it covers every access log in
`/var/log/nginx/`, `/var/log/apache2/`, `/var/log/httpd/` and `/var/www/html/*/logs/`,
except PHP-FPM's, up to 100 files. A run starts by listing the logs it reads, the
folders it can't open, and the files it has no permission to read, one per line. `install.sh`
also names the locked folders and prints a `setfacl` command for each; it changes no
permissions itself. If sites sit behind a proxy such as
Cloudflare, log the visitor's real address, or the proxy's is the one reported.

## Uninstall

```bash
sudo ./install.sh --uninstall
```

This removes the programs, the user, the nftables tables, the sudoers drop-in
and the state. It keeps `/etc/sysx-agent/` and the audit log; the script prints
how to remove those too. Remove the agent key's line from wherever you added it.
