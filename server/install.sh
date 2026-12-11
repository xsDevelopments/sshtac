#!/bin/bash
# install.sh: install (or update) sysx-agent on a server. Idempotent: running it
# again updates the programs and the generated files, and never overwrites a
# config file you have edited.
#
#   sudo ./install.sh --management "203.0.113.10 10.8.0.0/24" [--pubkey FILE]
#   sudo ./install.sh --uninstall
#
#   --management LIST  the sshtac host and the VPN range (IPs or CIDRs). Kept
#                      reachable on SSH by isolate_host and never blocked.
#                      Needed on the first install; later runs keep the value.
#   --pubkey FILE      the sshtac agent's public key: written to the sysx-agent
#                      user's authorized_keys with the forced command.
#   --ssh-port N       SSH port that isolate_host keeps open (default 22).
#   --uninstall        remove sysx-agent (keeps the audit log and the configs).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

HERE=$(cd "$(dirname "$0")" && pwd)
USER_NAME=sysx-agent
CONF=/etc/sysx-agent
STATE=/var/lib/sysx-agent
LOGDIR=/var/log/sysx-agent
LIB=/usr/local/lib/sysx-agent
BIN=/usr/local/bin/sysx-agent
SUDOERS=/etc/sudoers.d/sysx-agent
UNIT=/etc/systemd/system/sysx-agent-nft.service

MGMT=""
PUBKEY=""
SSH_PORT=22
UNINSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
    --management) MGMT=${2:?}; shift 2 ;;
    --pubkey) PUBKEY=${2:?}; shift 2 ;;
    --ssh-port) SSH_PORT=${2:?}; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh ...)"

# ----------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = 1 ]; then
    say "removing sysx-agent"
    systemctl disable --now sysx-agent-nft.service 2>/dev/null || true
    nft delete table inet sysx_agent 2>/dev/null || true
    nft delete table inet sysx_isolate 2>/dev/null || true
    rm -f "$UNIT" "$SUDOERS" "$BIN"
    rm -rf "$LIB" "$STATE"
    systemctl daemon-reload 2>/dev/null || true
    if id "$USER_NAME" >/dev/null 2>&1; then
        userdel "$USER_NAME" 2>/dev/null || true
    fi
    say "kept $CONF (your settings) and $LOGDIR/audit.log (append-only)."
    say "to remove them too: chattr -a $LOGDIR/audit.log; rm -r $CONF $LOGDIR"
    exit 0
fi

# ----------------------------------------------------------------- prerequisites
for t in python3 nft sudo bash journalctl ss ps visudo; do
    command -v "$t" >/dev/null || die "$t is required (apt install python3 nftables sudo iproute2 procps)"
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "python3 3.9 or newer is required"
[[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] || die "--ssh-port must be a number"

# ----------------------------------------------------------------- user
if ! id "$USER_NAME" >/dev/null 2>&1; then
    say "creating user $USER_NAME"
    # sshd runs a forced command through the login shell, so it needs a real
    # one; the account has no password and its key may run only sysx-agent.
    useradd --system --home-dir "$STATE" --no-create-home --shell /bin/sh "$USER_NAME"
fi
passwd -l "$USER_NAME" >/dev/null 2>&1 || true
for g in systemd-journal adm; do
    getent group "$g" >/dev/null && usermod -a -G "$g" "$USER_NAME"
done

# ----------------------------------------------------------------- files
say "installing programs"
install -d -m 0755 "$LIB"
install -m 0755 -o root -g root "$HERE/sysx-agent" "$BIN"
install -m 0755 -o root -g root "$HERE/sysx-agent-diagnostic.sh" "$LIB/sysx-agent-diagnostic.sh"
install -m 0755 -o root -g root "$HERE/sysx-agent-privread" "$LIB/sysx-agent-privread"

install -d -m 0750 -o root -g "$USER_NAME" "$CONF"
install -d -m 0750 -o "$USER_NAME" -g "$USER_NAME" "$STATE"
install -d -m 0750 -o root -g "$USER_NAME" "$LOGDIR"
for f in agent.conf never-block.conf thresholds.conf redaction.conf; do
    if [ ! -e "$CONF/$f" ]; then
        install -m 0640 -o root -g "$USER_NAME" "$HERE/etc/$f" "$CONF/$f"
        say "wrote default $CONF/$f"
    fi
done

if [ -n "$MGMT" ]; then
    for n in $MGMT; do
        python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$n" 2>/dev/null \
            || die "--management: $n is not an IP or CIDR"
    done
    sed -i "s|^management *=.*|management = $MGMT|" "$CONF/agent.conf"
fi
MGMT=$(sed -n 's/^management *= *//p' "$CONF/agent.conf" | sed 's/#.*//' | xargs || true)

# Validate the configs the helper reads.
python3 - "$CONF" <<'PY' || die "fix the config errors above and run install.sh again"
import ipaddress, re, sys
conf = sys.argv[1]
ok = True
for line in open(f"{conf}/never-block.conf"):
    for w in line.split("#", 1)[0].split():
        try:
            ipaddress.ip_network(w, strict=False)
        except ValueError:
            print(f"never-block.conf: bad entry {w!r}"); ok = False
for n, line in enumerate(open(f"{conf}/redaction.conf"), 1):
    line = line.rstrip("\n")
    if not line.strip() or line.lstrip().startswith("#") or line.startswith("-"):
        continue
    name, sep, rx = line.partition("\t")
    if not sep:
        print(f"redaction.conf:{n}: expected name<TAB>regex"); ok = False; continue
    try:
        re.compile(rx)
    except re.error as e:
        print(f"redaction.conf:{n}: bad regex: {e}"); ok = False
sys.exit(0 if ok else 1)
PY

# Audit log: append-only where the filesystem supports it.
if [ ! -e "$LOGDIR/audit.log" ]; then
    install -m 0640 -o "$USER_NAME" -g "$USER_NAME" /dev/null "$LOGDIR/audit.log"
fi
if chattr +a "$LOGDIR/audit.log" 2>/dev/null; then
    say "audit log is append-only (chattr +a)"
else
    say "warning: chattr +a not supported here; the audit log is not append-only"
fi

# ----------------------------------------------------------------- nftables
say "nftables: table inet sysx_agent (blocks with timeouts)"
cat > "$CONF/sysx-agent.nft" <<'EOF'
# Created by sysx-agent install.sh; loaded at boot by sysx-agent-nft.service.
table inet sysx_agent {
    set block4 { type ipv4_addr; flags timeout; }
    set block6 { type ipv6_addr; flags timeout; }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @block4 drop
        ip6 saddr @block6 drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr @block4 drop
        ip6 saddr @block6 drop
    }
}
EOF
chmod 0644 "$CONF/sysx-agent.nft"
nft list table inet sysx_agent >/dev/null 2>&1 || nft -f "$CONF/sysx-agent.nft"

# isolate_host loads this file. It allows only loopback and SSH to/from the
# management path; everything else in and out is dropped.
v4=""; v6=""
for n in $MGMT; do
    case "$n" in *:*) v6="${v6:+$v6, }$n" ;; *) v4="${v4:+$v4, }$n" ;; esac
done
{
    echo "# Generated by sysx-agent install.sh from agent.conf (management). Do not edit:"
    echo "# re-run install.sh after changing the management path."
    echo "table inet sysx_isolate"
    echo "delete table inet sysx_isolate"
    echo "table inet sysx_isolate {"
    echo "    set mgmt4 { type ipv4_addr; flags interval;${v4:+ elements = { $v4 };} }"
    echo "    set mgmt6 { type ipv6_addr; flags interval;${v6:+ elements = { $v6 };} }"
    echo "    chain input {"
    echo "        type filter hook input priority -20; policy drop;"
    echo "        iif \"lo\" accept"
    echo "        ip saddr @mgmt4 tcp dport $SSH_PORT accept"
    echo "        ip6 saddr @mgmt6 tcp dport $SSH_PORT accept"
    echo "        ip saddr @mgmt4 icmp type { echo-request, destination-unreachable, time-exceeded } accept"
    echo "        ip6 saddr @mgmt6 icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, nd-neighbor-solicit, nd-neighbor-advert } accept"
    echo "    }"
    echo "    chain output {"
    echo "        type filter hook output priority -20; policy drop;"
    echo "        oif \"lo\" accept"
    echo "        ip daddr @mgmt4 tcp sport $SSH_PORT accept"
    echo "        ip6 daddr @mgmt6 tcp sport $SSH_PORT accept"
    echo "        ip daddr @mgmt4 icmp type { echo-reply, destination-unreachable } accept"
    echo "        ip6 daddr @mgmt6 icmpv6 type { echo-reply, destination-unreachable, packet-too-big, nd-neighbor-solicit, nd-neighbor-advert } accept"
    echo "    }"
    echo "    chain forward {"
    echo "        type filter hook forward priority -20; policy drop;"
    echo "    }"
    echo "}"
} > "$CONF/isolate.nft"
chmod 0644 "$CONF/isolate.nft"
nft -c -f "$CONF/isolate.nft" || die "generated isolate.nft does not parse"

cat > "$UNIT" <<EOF
[Unit]
Description=sysx-agent nftables block table
After=nftables.service
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'nft list table inet sysx_agent >/dev/null 2>&1 || nft -f $CONF/sysx-agent.nft'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable sysx-agent-nft.service >/dev/null 2>&1 || true

# ----------------------------------------------------------------- sudoers
say "sudoers drop-in: $SUDOERS"
NFT=$(type -P nft); KILL=$(type -P kill); LOGINCTL=$(type -P loginctl || echo /usr/bin/loginctl)
PKILL=$(type -P pkill); PRIV="$LIB/sysx-agent-privread"
TMP=$(mktemp)
cat > "$TMP" <<EOF
# sysx-agent: the exact privileged commands its actions and checks need.
# The account is reachable only through the forced command, which validates
# every argument; these rules are a second line of defence. No access to
# backups or snapshot tooling is granted.
Defaults:$USER_NAME !requiretty, !lecture, env_reset, !syslog
Cmnd_Alias SYSX_BLOCK = $NFT add element inet sysx_agent block4 *, $NFT add element inet sysx_agent block6 *, \\
                        $NFT delete element inet sysx_agent block4 *, $NFT delete element inet sysx_agent block6 *, \\
                        $NFT list set inet sysx_agent block4, $NFT list set inet sysx_agent block6
Cmnd_Alias SYSX_ISOLATE = $NFT -f $CONF/isolate.nft, $NFT list table inet sysx_isolate, $NFT delete table inet sysx_isolate
Cmnd_Alias SYSX_KILL = $KILL -TERM [0-9]*, $KILL -KILL [0-9]*
Cmnd_Alias SYSX_REVOKE = $LOGINCTL terminate-user *, $PKILL -KILL -u * -x sshd
Cmnd_Alias SYSX_READ = $PRIV hashes, $PRIV ss, $PRIV fail2ban, $PRIV nfthash
$USER_NAME ALL=(root) NOPASSWD: SYSX_BLOCK, SYSX_ISOLATE, SYSX_KILL, SYSX_REVOKE, SYSX_READ
EOF
visudo -c -q -f "$TMP" || { rm -f "$TMP"; die "generated sudoers file failed visudo -c"; }
install -m 0440 -o root -g root "$TMP" "$SUDOERS"
rm -f "$TMP"

# ----------------------------------------------------------------- ssh key
LINE_OPTS='command="/usr/local/bin/sysx-agent",restrict'
FROM=$(printf '%s\n' $MGMT | paste -sd, -)
[ -n "$FROM" ] && LINE_OPTS="$LINE_OPTS,from=\"$FROM\""
if [ -n "$PUBKEY" ]; then
    key=$(head -1 "$PUBKEY")
    [[ "$key" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\ [A-Za-z0-9+/=]+ ]] || die "$PUBKEY does not look like a public key"
    install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE/.ssh"
    AK="$STATE/.ssh/authorized_keys"
    touch "$AK"
    grep -qF "$(echo "$key" | cut -d' ' -f2)" "$AK" || echo "$LINE_OPTS $key" >> "$AK"
    chown "$USER_NAME:$USER_NAME" "$AK"; chmod 0600 "$AK"
    say "added the agent key to $AK"
fi

# ----------------------------------------------------------------- done
say "installed. Checks:"
sudo -u "$USER_NAME" "$BIN" status || true
[ -n "$MGMT" ] || echo "    warning: no management path set: isolate_host will be refused (--management \"...\")"
echo
echo "Agent key line for $STATE/.ssh/authorized_keys (if you didn't pass --pubkey):"
echo "    $LINE_OPTS ssh-ed25519 AAAA... sshtac-agent"
echo
echo "Test from the sshtac host:  ssh -i ~/.ssh/sshtac-agent $USER_NAME@$(hostname -f 2>/dev/null || hostname) status"
