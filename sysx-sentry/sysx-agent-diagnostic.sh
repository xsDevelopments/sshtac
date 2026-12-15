#!/bin/bash
# sysx-agent-diagnostic.sh: the plain-code monitoring loop behind
# `sysx-agent diagnostic`. No AI is involved here.
#
# Every SYSX_INTERVAL seconds it runs the checks below, compares each with the
# previous cycle and the stored baseline, and:
#   - always prints        @@HEARTBEAT
#   - if a check crosses its threshold (/etc/sysx-agent/thresholds.conf, or
#     SYSX_T_<KEY> overrides from the helper), prints a report:
#                          @@BEGIN
#                            SUMMARY triggered=<checks> host=<name> interval=<s>
#                            [check] ...lines...
#                            [quiet] the checks that did not trigger
#                          @@END
#
# Protocol lines start with @@ at column 0; every content line is indented by
# two spaces, so nothing read from a log can be mistaken for one. sysx-agent
# turns this into the SYSX protocol, adds report IDs, redacts and caps it.
# It never exits on an anomaly.
#
# Checks: 1 ssh_auth  2 sudo  3 logins  4 ports  5 processes  6 resources
#         7 web  8 firewall  9 integrity  10 services  11 outbound
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

# suspicious_procs LIMIT SELF NEW_PIDS PS_FILE: the new processes worth a report.
# PS_FILE rows: pid ppid user etime pcpu pmem args. Skipped: our own ps (a child
# of SELF). The CPU limit only counts after 5 s, because a just-started process
# shows its CPU time over an age near zero (often "100%"). At any age: a program
# run from /tmp, /dev/shm, /var/tmp or ./, a shell or script interpreter whose
# script (or -c command) is there, or a known miner name. Other programs may take /tmp paths as
# arguments (rsync, mysql, tar in backup jobs do): that alone is not news.
suspicious_procs() {
    awk -v lim="$1" -v self="$2" 'NR==FNR {new[$1]=1; next}
        ($1 in new) {
            if ($2 == self && $7 == "ps") next
            n = split($4, t, /[-:]/)
            age = t[n] + 60 * t[n-1] + (n >= 3 ? 3600 * t[n-2] : 0) + (n >= 4 ? 86400 * t[n-3] : 0)
            cmd = ""; for (i = 7; i <= NF; i++) cmd = cmd " " $i
            tmp = "^(\\/tmp|\\/dev\\/shm|\\/var\\/tmp)(\\/|$)|^\\.\\/"
            exe = $7; sub(/.*\//, "", exe)
            bad = ($7 ~ tmp)
            if (!bad && exe ~ /^(sh|bash|dash|zsh|ksh|busybox|python[0-9.]*|perl|php[0-9.]*|ruby|node)$/)
                for (i = 8; i <= NF; i++) if ($i !~ /^-/) { bad = ($i ~ tmp); break }  # the script it runs
            if (($5 + 0 >= lim && age >= 5) || bad || cmd ~ /xmrig|kdevtmpfsi|kinsing|minerd|cpuminer/)
                print "new process:", $0
        }' "$3" "$4"
}
# new_ports BASELINE CURRENT LO HI: listening ports (proto/port lines, sorted) not
# in the baseline. UDP ports in the kernel's ephemeral range LO-HI are left out:
# those are client sockets (DNS lookups by amavis workers, timesyncd), opened on a
# random port and gone again, not services. TCP listeners count at any port.
new_ports() {
    comm -13 "$1" "$2" | awk -F/ -v lo="$3" -v hi="$4" '!($1 ~ /^udp/ && $2 + 0 >= lo && $2 + 0 <= hi)'
}
# web_log_files "PATTERN...": the access logs to read, one per line. Patterns may
# hold wildcards (per-site logs). Regular files only: a site's own user may be able
# to write its log folder, and a FIFO there would hang the loop. Not PHP-FPM's logs:
# they repeat the web server's requests in another format.
web_log_files() {
    local f
    for f in $1; do
        [[ "${f##*/}" =~ (^|[._-])fpm[._-] ]] && continue
        [ -f "$f" ] && [[ "$f" =~ ^[A-Za-z0-9_./:@+-]+$ ]] && printf '%s\n' "$f"
    done | awk '!seen[$0]++'
}
WEB_MAX=100  # logs read per cycle
# web_locked "PATTERN...": folders these patterns lead to that we can't list, so any
# logs in them are missing from web_log_files.
web_locked() {
    local p d
    for p in $(set -f; printf '%s\n' $1 | sed 's|/[^/]*$||'); do   # unquoted: the folder part is expanded here
        d=$p
        while [[ "$d" == *[*?[]* ]]; do d=${d%/*}; done       # no match: is the folder above locked?
        [ -d "$d" ] && { [ ! -r "$d" ] || [ ! -x "$d" ]; } && [[ "$d" =~ ^[A-Za-z0-9_./:@+-]+$ ]] && printf '%s\n' "$d"
    done | sort -u
}
# web_summary "PATTERN...": said once when a run starts: the logs read and what is
# missing, one per line.
web_summary() {
    local f n=0 ok="" no="" shut nl=$'\n'
    while IFS= read -r f; do
        n=$((n + 1)); [ "$n" -gt "$WEB_MAX" ] && continue
        if [ -r "$f" ]; then ok="$ok$f$nl"; else no="$no$f$nl"; fi
    done < <(web_log_files "$1")
    shut=$(web_locked "$1")
    web_list "web check: reading %d access logs" "$ok"
    [ "$n" -gt "$WEB_MAX" ] && echo "@@INFO web check: only the first $WEB_MAX of $n logs are used"
    [ -n "$shut" ] && web_list "web check: cannot open %d log folders" "$shut$nl"
    [ -n "$no" ] && web_list "web check: no permission to read %d logs" "$no"
    return 0
}
web_list() {  # web_list FORMAT LINES: a heading with the count, then "- item" lines
    local count
    count=$(printf %s "$2" | grep -c .)
    printf "@@INFO $1$([ "$count" -gt 0 ] && echo :)\n" "$count"
    printf %s "$2" | sed 's/^/@@INFO - /'
}
# web_findings FILE NAME REQS_PER_IP 5XX ODD_PATHS SQLI: what is worth reporting in
# these new log lines (combined format, with or without Apache's vhost:port in front),
# or nothing. SQL injection is matched on the
# decoded request and counted per address when the server answered it (2xx or 5xx):
# a 403 means it was refused, and fail2ban can deal with that.
web_findings() {
    awk -v ipl="$3" -v e5="$4" -v odd="$5" -v sql="$6" -v f="$2" '
        function decoded(r) {
            r = tolower(r)
            gsub(/%25/, "%", r); gsub(/%2f/, "/", r); gsub(/%2a/, "*", r); gsub(/%28/, "(", r); gsub(/%29/, ")", r)
            gsub(/%27/, "\047", r); gsub(/%3d/, "=", r); gsub(/%(20|09|0a|0b|0c|0d|a0)|\+/, " ", r)
            gsub(/\/\*[^*]*\*\//, " ", r); gsub(/  +/, " ", r)
            return r
        }
        {
            line = $0; gsub(/\\"/, "", line)   # a quote inside the request
            split(line, q, "\""); split(q[3], a, " ")
            # other_vhosts_access.log: "site:443 192.0.2.7 - - [...". Otherwise $2 is "-".
            ip = ($2 ~ /^[0-9A-Fa-f.:]+$/ && $2 ~ /[.:]/) ? $2 : $1
            s = a[1]; n[ip]++; total++; st[s]++
            if (s ~ /^5/) five++
            r = path = q[2]; inj = 0; refused = 1
            sub(/^[A-Z]+ /, "", path); sub(/ HTTP\/[0-9.]+$/, "", path)
            if (r ~ /[%+(\/]/) {
                r = decoded(r)
                inj = r ~ /union (all |distinct )?\(*select|(extractvalue|updatexml|load_file) ?\(|(sleep|benchmark) ?\([0-9]|waitfor delay|information_schema|xp_cmdshell|into (out|dump)file|[\047)] ?(or|and) \(?[0-9]+ ?= ?[0-9]+/
            }
            if (inj) {
                injected++
                if (s ~ /^[25]/) {
                    refused = 0
                    if (!(ip in got)) ips[++k] = ip
                    got[ip]++; answered++
                    if (index(" " codes[ip] " ", " " s " ") == 0) codes[ip] = codes[ip] (codes[ip] == "" ? "" : " ") s
                    if (++shown <= 5) seg = seg "    " ip " " s " " substr(path, 1, 200) "\n"
                }
            }
            if (inj || path ~ /\.\.\/|\/etc\/passwd|\.env|wp-login|xmlrpc|phpmyadmin|union.*select|<script|\/\.git|cgi-bin|\$\{jndi/) {
                o++
                if (refused && length(eg) < 400) eg = eg "    " ip " " substr(path, 1, 200) "\n"
            }
        }
        END {
            hit = 0
            for (ip in n) if (n[ip] >= ipl) { top = top sprintf("    %d requests from %s\n", n[ip], ip); hit = 1 }
            if (five >= e5 && e5 > 0) hit = 1
            if (o >= odd && odd > 0) hit = 1
            inject = (sql > 0 && answered >= sql)
            if (!hit && !inject) exit
            printf "%s: %d requests, %d 5xx, %d probe-looking paths\n", f, total, five, o
            printf "%s", top
            if (injected) printf "  SQL injection attempts: %d , not refused: %d\n", injected, answered
            if (inject) for (i = 1; i <= k && i <= 20; i++) printf "    %d SQL injection requests answered ( %s ) from %s\n", got[ips[i]], codes[ips[i]], ips[i]
            if (k > 20 && inject) printf "    and %d more addresses\n", k - 20
            printf "  status counts:"; for (s in st) printf " %s=%d", s, st[s]; printf "\n"
            if (inject || o) printf "  examples:\n%s%s", (inject ? seg : ""), eg
        }' "$1"
}
# Test hooks (no root, no loop):
#   sysx-agent-diagnostic.sh --filter-procs LIMIT SELF NEW_PIDS PS_FILE
#   sysx-agent-diagnostic.sh --new-ports BASELINE CURRENT LO HI
#   sysx-agent-diagnostic.sh --web-log-files "PATTERN..."
#   sysx-agent-diagnostic.sh --web-summary "PATTERN..."
#   sysx-agent-diagnostic.sh --web-locked "PATTERN..."   (install.sh uses this)
#   sysx-agent-diagnostic.sh --web-findings FILE NAME REQS_PER_IP 5XX ODD_PATHS SQLI
if [ "${1:-}" = "--filter-procs" ]; then
    shift
    suspicious_procs "$@"
    exit
fi
if [ "${1:-}" = "--new-ports" ]; then
    shift
    new_ports "$@"
    exit
fi
if [ "${1:-}" = "--web-log-files" ]; then
    shift
    web_log_files "$@"
    exit
fi
if [ "${1:-}" = "--web-summary" ]; then
    shift
    web_summary "$@"
    exit
fi
if [ "${1:-}" = "--web-locked" ]; then
    shift
    web_locked "$@"
    exit
fi
if [ "${1:-}" = "--web-findings" ]; then
    shift
    web_findings "$@"
    exit
fi

INTERVAL=${SYSX_INTERVAL:-30}
CONF=${SYSX_CONF_DIR:-/etc/sysx-agent}
STATE=${SYSX_STATE_DIR:-/var/lib/sysx-agent}
PRIVREAD=${SYSX_PRIVREAD:-/usr/local/lib/sysx-agent/sysx-agent-privread}
WEB_LOGS=${SYSX_WEB_LOGS:-/var/log/nginx/access.log /var/log/apache2/access.log}
BASE=$STATE/baseline
PREV=$STATE/prev
mkdir -p "$BASE" "$PREV" 2>/dev/null
HOST=$(hostname 2>/dev/null || echo unknown)

# ----------------------------------------------------------------- thresholds
declare -A T=(
    [SSH_FAIL_PER_IP]=10      # failed SSH logins from one IP in one interval
    [SSH_ACCEPT_NEW_IP]=1     # 1 = report a successful login from a new IP
    [SUDO_FAIL]=1             # failed sudo attempts in one interval
    [SUDO_NEW_USER]=1         # 1 = report sudo by a user not in the baseline
    [NEW_LISTEN_PORTS]=1      # listening ports not in the baseline
    [PROC_CPU_PCT]=90         # a new process using this much CPU
    [LOAD_PER_CPU]=4          # 1-minute load per CPU
    [MEM_AVAIL_MB_MIN]=100    # available memory floor
    [DISK_PCT]=95             # any filesystem this full
    [WEB_REQS_PER_IP]=600     # requests from one IP in one interval
    [WEB_5XX]=100             # 5xx responses in one interval
    [WEB_ODD_PATHS]=30        # probe-looking paths in one interval
    [WEB_SQLI]=1              # SQL injection requests the server answered (2xx, 5xx)
    [OUTBOUND_NEW_DESTS]=1    # new outbound destinations on unusual ports
    [FAILED_UNITS]=1          # newly failed systemd units
)
OUTBOUND_OK_PORTS=" 22 25 53 80 123 443 465 587 853 993 995 "
if [ -r "$CONF/thresholds.conf" ]; then
    while IFS='=' read -r k v; do
        k=${k%%#*}; k=${k//[[:space:]]/}; v=${v%%#*}; v=${v//[[:space:]]/}
        case "$k" in
        OUTBOUND_OK_PORTS) OUTBOUND_OK_PORTS=" ${v//,/ } " ;;
        *) [[ -n "$k" && -n "${T[$k]+x}" && "$v" =~ ^[0-9]+$ ]] && T[$k]=$v ;;
        esac
    done < "$CONF/thresholds.conf"
fi
for k in "${!T[@]}"; do
    var="SYSX_T_$k"
    [[ -n "${!var:-}" && "${!var}" =~ ^[0-9]+$ ]] && T[$k]=${!var}
done

# ----------------------------------------------------------------- helpers
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sysx-diag.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT
trap 'exit 0' TERM INT HUP

indent() { sed 's/^/  /'; }
# section NAME: append stdin to the report section for NAME and mark it triggered.
# It often runs in a pipeline subshell, so the triggered list lives in a file.
section() { { echo "[$1]"; cat; } >> "$WORK/report"; echo "$1" >> "$WORK/triggered"; }
journal() {  # journal <cursor-name> <journalctl match args...>: new entries since last cycle
    local cur="$PREV/cursor.$1"; shift
    if [ -s "$cur" ]; then
        journalctl --no-pager -q -o short-iso --cursor-file="$cur" "$@" 2>/dev/null
    else
        journalctl --no-pager -q -o short-iso --since "-${INTERVAL}s" --cursor-file="$cur" "$@" 2>/dev/null \
            || journalctl --no-pager -q -o short-iso --since "-${INTERVAL}s" "$@" 2>/dev/null
    fi
}
privread() { sudo -n "$PRIVREAD" "$1" 2>/dev/null; }

# ----------------------------------------------------------------- baselines
listen_ports() { ss -Htuln 2>/dev/null | awk '{n=split($5,a,":"); print $1 "/" a[n]}' | sort -u; }
unit_names() { systemctl list-unit-files --type=service,timer --no-legend --no-pager 2>/dev/null | awk '{print $1}' | sort -u; }

make_baseline() {
    listen_ports > "$BASE/ports"
    privread hashes > "$BASE/hashes"
    unit_names > "$BASE/units"
    # Who logs in today, and from where, is the normal state.
    { cat "$BASE/known_ips" 2>/dev/null; last -i -n 200 2>/dev/null | awk '$3 ~ /^[0-9a-fA-F.:]+$/ && $3 != "0.0.0.0" {print $3}'; } | sort -u > "$WORK/b" && mv "$WORK/b" "$BASE/known_ips"
    { cat "$BASE/login_users" 2>/dev/null; who 2>/dev/null | awk '{print $1}'; } | sort -u > "$WORK/b" && mv "$WORK/b" "$BASE/login_users"
    : >> "$BASE/sudo_users"
    : >> "$BASE/outbound"
    date -u +%FT%TZ > "$BASE/created"
}

if [ "${SYSX_REBASELINE:-}" = 1 ]; then
    make_baseline
    rm -f "$PREV"/* 2>/dev/null
    echo "@@INFO baseline rebuilt"
    exit 0
fi
if [ ! -s "$BASE/created" ]; then
    make_baseline
    echo "@@INFO no baseline found; created one from the current state"
fi

# ----------------------------------------------------------------- checks
check_ssh_auth() {
    journal ssh _COMM=sshd _COMM=sshd-session _COMM=sshd-auth > "$WORK/ssh" || true
    [ -s "$WORK/ssh" ] || return
    awk -v lim="${T[SSH_FAIL_PER_IP]}" '
        /Failed (password|publickey) for|Invalid user|authentication failure/ {
            for (i = 1; i <= NF; i++) if ($i == "from" || $i ~ /^rhost=/) { ip = ($i == "from") ? $(i+1) : substr($i, 7); n[ip]++; break }
        }
        END { for (ip in n) if (n[ip] >= lim) printf "failed logins: %d from %s\n", n[ip], ip }' "$WORK/ssh" > "$WORK/ssh.fail"
    : > "$WORK/ssh.new"
    if [ "${T[SSH_ACCEPT_NEW_IP]}" -gt 0 ]; then
        grep -E 'Accepted [a-z-]+ for ' "$WORK/ssh" | awk '{for (i=1;i<=NF;i++) if ($i=="for") u=$(i+1); else if ($i=="from") ip=$(i+1); print u, ip}' \
            | sort -u | while read -r u ip; do
                if ! grep -qxF -- "$ip" "$BASE/known_ips"; then
                    echo "accepted login for $u from NEW address $ip"
                    echo "$ip" >> "$BASE/known_ips"
                fi
            done > "$WORK/ssh.new"
    fi
    if [ -s "$WORK/ssh.fail" ] || [ -s "$WORK/ssh.new" ]; then
        { sort -t: -k2 -rn "$WORK/ssh.fail" | head -20; cat "$WORK/ssh.new"
          echo "accepted this interval: $(grep -c 'Accepted ' "$WORK/ssh")  failed: $(grep -cE 'Failed|Invalid user' "$WORK/ssh")"; } | section ssh_auth
    fi
}

check_sudo() {
    journal sudo _COMM=sudo > "$WORK/sudo" || true
    [ -s "$WORK/sudo" ] || return
    local fails new
    fails=$(grep -cE 'incorrect password attempt|NOT in sudoers|authentication failure' "$WORK/sudo")
    new=""
    if [ "${T[SUDO_NEW_USER]}" -gt 0 ]; then
        for u in $(awk '/ : (TTY|PWD)=/ {for (i=1;i<=NF;i++) if ($(i+1)==":") {print $i; break}}' "$WORK/sudo" | sort -u); do
            if ! grep -qxF -- "$u" "$BASE/sudo_users"; then
                new="$new $u"
                echo "$u" >> "$BASE/sudo_users"
            fi
        done
    fi
    if [ "$fails" -ge "${T[SUDO_FAIL]}" ] && [ "${T[SUDO_FAIL]}" -gt 0 ] || [ -n "$new" ]; then
        { echo "failed sudo attempts: $fails"; [ -n "$new" ] && echo "sudo by users not seen before:$new"
          grep -E 'COMMAND=|incorrect password|NOT in sudoers' "$WORK/sudo" | tail -15; } | section sudo
    fi
}

check_logins() {
    who > "$WORK/who" 2>/dev/null
    local new=""
    for u in $(awk '{print $1}' "$WORK/who" | sort -u); do
        if ! grep -qxF -- "$u" "$BASE/login_users"; then
            new="$new $u"
            echo "$u" >> "$BASE/login_users"
        fi
    done
    if [ -n "$new" ]; then
        { echo "logged in for the first time since the baseline:$new"; echo "who:"; cat "$WORK/who"
          echo "last:"; last -n 10 2>/dev/null | head -10; } | section logins
    fi
}

check_ports() {
    local n lo hi
    read -r lo hi 2>/dev/null < /proc/sys/net/ipv4/ip_local_port_range || { lo=32768; hi=60999; }
    listen_ports > "$WORK/ports"
    new_ports "$BASE/ports" "$WORK/ports" "$lo" "$hi" > "$WORK/ports.new"
    n=$(wc -l < "$WORK/ports.new")
    if [ "$n" -lt "${T[NEW_LISTEN_PORTS]}" ] || [ "$n" -eq 0 ]; then
        rm -f "$PREV/ports.reported"
    elif ! cmp -s "$WORK/ports.new" "$PREV/ports.reported"; then
        # Reported once per change, not every cycle until the next --rebaseline.
        cp "$WORK/ports.new" "$PREV/ports.reported"
        privread ss > "$WORK/ss"
        { echo "listening ports not in the baseline:"
          while read -r p; do
              port=${p#*/}
              echo "  $p  $(grep -E "[:.]$port[[:space:]]" "$WORK/ss" | grep -E 'LISTEN|UNCONN' | grep -o 'users:(([^)]*))' | head -1)"
          done < "$WORK/ports.new"; } | section ports
    fi
}

check_processes() {
    local me=$BASHPID  # the shell that runs ps: its ps is not news
    ps -eo pid=,ppid=,user=,etime=,pcpu=,pmem=,args= --sort=-pcpu 2>/dev/null > "$WORK/ps"
    awk '{print $1}' "$WORK/ps" | sort > "$WORK/pids"
    if [ -s "$PREV/pids" ]; then
        comm -13 "$PREV/pids" "$WORK/pids" > "$WORK/pids.new"
        suspicious_procs "${T[PROC_CPU_PCT]}" "$me" "$WORK/pids.new" "$WORK/ps" | head -20 > "$WORK/ps.sus"
        if [ -s "$WORK/ps.sus" ]; then
            { cat "$WORK/ps.sus"; echo "top by CPU (pid ppid user etime %cpu %mem cmd):"; head -20 "$WORK/ps"; } | section processes
        fi
    fi
    cp "$WORK/pids" "$PREV/pids"
}

check_resources() {
    local cpus load avail out=""
    cpus=$(nproc 2>/dev/null || echo 1)
    load=$(cut -d" " -f1 /proc/loadavg)
    avail=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
    awk -v l="$load" -v c="$cpus" -v lim="${T[LOAD_PER_CPU]}" 'BEGIN {exit !(l / c >= lim)}' && out+="load $load on $cpus CPUs"$'\n'
    [ -n "$avail" ] && [ "$avail" -lt "${T[MEM_AVAIL_MB_MIN]}" ] && out+="available memory ${avail} MB"$'\n'
    out+=$(df -hP -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | awk -v lim="${T[DISK_PCT]}" 'NR>1 {p=$5; sub("%","",p); if (p+0 >= lim) print "disk " $6 " " $5 " full"}')
    if [ -n "${out//[[:space:]]/}" ]; then
        { printf '%s\n' "$out" | sed '/^$/d'; uptime; free -m; } | section resources
    fi
}

check_web() {
    local f key size ino pino off
    while IFS= read -r f; do
        [ -r "$f" ] || continue
        key=$(printf '%s' "$f" | tr -c 'A-Za-z0-9' _)
        read -r ino size < <(stat -L -c '%i %s' "$f" 2>/dev/null)
        if [ -s "$PREV/web.$key" ]; then
            read -r pino off < "$PREV/web.$key"
            [ "$pino $off" = "$ino $size" ] && continue   # nothing new
            { [ "$pino" != "$ino" ] || [ "$off" -gt "$size" ]; } && off=0   # rotated or truncated
            tail -c +"$((off + 1))" "$f" 2>/dev/null | head -c 50000000 > "$WORK/web"
            web_findings "$WORK/web" "$f" "${T[WEB_REQS_PER_IP]}" "${T[WEB_5XX]}" "${T[WEB_ODD_PATHS]}" "${T[WEB_SQLI]}" >> "$WORK/web.out"
        fi
        echo "$ino $size" > "$PREV/web.$key"
    done < <(web_log_files "$WEB_LOGS" | head -n "$WEB_MAX")
    [ -s "$WORK/web.out" ] && section web < "$WORK/web.out"
    rm -f "$WORK/web.out"
}

check_firewall() {
    local h
    h=$(privread nfthash)
    [ -n "$h" ] || return
    if [ -s "$PREV/nfthash" ] && [ "$(cat "$PREV/nfthash")" != "$h" ]; then
        { echo "the firewall ruleset changed (outside sysx-agent's own tables)"; privread fail2ban | grep -E 'Currently banned|Total banned' | head -20; } | section firewall
    fi
    echo "$h" > "$PREV/nfthash"
}

check_integrity() {
    privread hashes > "$WORK/hashes"
    [ -s "$WORK/hashes" ] || return
    diff "$BASE/hashes" "$WORK/hashes" 2>/dev/null | grep -E '^[<>]' > "$WORK/hashes.diff"
    if [ ! -s "$WORK/hashes.diff" ]; then
        rm -f "$PREV/hashes.reported"
    elif ! cmp -s "$WORK/hashes" "$PREV/hashes.reported"; then
        { echo "files changed since the baseline (< baseline, > now):"; head -40 "$WORK/hashes.diff"
          [ "$(wc -l < "$WORK/hashes.diff")" -gt 40 ] && echo "($(wc -l < "$WORK/hashes.diff") lines in all)"; } | section integrity
        # Reported once per change, not every cycle until the next
        # --rebaseline (which is what moves the baseline).
        cp "$WORK/hashes" "$PREV/hashes.reported"
    fi
}

check_services() {
    systemctl --failed --plain --no-legend --no-pager 2>/dev/null | awk '{print $1}' | sort > "$WORK/failed"
    unit_names > "$WORK/units"
    local newfail newunits
    newfail=$(comm -13 "$PREV/failed" "$WORK/failed" 2>/dev/null)
    [ -f "$PREV/failed" ] || newfail=""
    # Reported once, when it appears, not every cycle until the next --rebaseline.
    comm -13 "$BASE/units" "$WORK/units" > "$WORK/units.new"
    newunits=$(comm -13 "$PREV/units.reported" "$WORK/units.new" 2>/dev/null)
    [ -f "$PREV/units.reported" ] || newunits=$(cat "$WORK/units.new")
    if { [ -n "$newfail" ] && [ "$(printf '%s\n' "$newfail" | wc -l)" -ge "${T[FAILED_UNITS]}" ]; } || [ -n "$newunits" ]; then
        { [ -n "$newfail" ] && { echo "newly failed units:"; printf '  %s\n' $newfail; }
          [ -n "$newunits" ] && { echo "units/timers not in the baseline:"; printf '  %s\n' $newunits; }
          echo "timers:"; systemctl list-timers --all --no-legend --no-pager 2>/dev/null | head -15; } | section services
    fi
    cp "$WORK/failed" "$PREV/failed"
    cp "$WORK/units.new" "$PREV/units.reported"
}

check_outbound() {
    [ "${T[OUTBOUND_NEW_DESTS]}" -gt 0 ] || return
    privread ss > "$WORK/ss"
    listen_ports | sed 's|.*/||' | sort -u > "$WORK/lports"
    awk '$2 == "ESTAB" {
            nl = split($5, l, ":"); nr = split($6, r, ":")
            lp = l[nl]; rp = r[nr]; addr = $6; sub(":" rp "$", "", addr)
            proc = "-"; pid = "-"
            if (match($0, /users:\(\("[^"]*"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
            if (match($0, /users:\(\("[^"]*",pid=[0-9]+/)) { pid = substr($0, RSTART, RLENGTH); sub(/.*=/, "", pid) }
            gsub(/[ \t]/, "_", proc)
            print lp, rp, addr, pid, proc
        }' "$WORK/ss" | while read -r lp rp addr pid proc; do
            grep -qx -- "$lp" "$WORK/lports" && continue        # inbound to one of our services
            case "$addr" in 127.*|"[::1]"|"[::ffff:127."*) continue ;; esac  # loopback stays on the host
            case "$OUTBOUND_OK_PORTS" in *" $rp "*) continue ;; esac
            dest="$addr:$rp"
            grep -qxF -- "$dest" "$BASE/outbound" && continue
            echo "$dest" >> "$BASE/outbound"
            if [ "$pid" = - ]; then who="unknown process"; else who="$proc, pid $pid"; fi
            echo "new outbound connection to $dest ($who)"
        done > "$WORK/out.new"
    if [ "$(wc -l < "$WORK/out.new")" -ge "${T[OUTBOUND_NEW_DESTS]}" ] && [ -s "$WORK/out.new" ]; then
        head -20 "$WORK/out.new" | section outbound
    fi
}

ALL_CHECKS=(ssh_auth sudo logins ports processes resources web firewall integrity services outbound)

# ----------------------------------------------------------------- loop
web_summary "$WEB_LOGS"
while :; do
    : > "$WORK/report"
    : > "$WORK/triggered"
    for c in "${ALL_CHECKS[@]}"; do
        "check_$c" 2>/dev/null
    done
    mapfile -t TRIGGERED < "$WORK/triggered"
    echo "@@HEARTBEAT"
    if [ ${#TRIGGERED[@]} -gt 0 ]; then
        quiet=()
        for c in "${ALL_CHECKS[@]}"; do
            [[ " ${TRIGGERED[*]} " == *" $c "* ]] || quiet+=("$c")
        done
        echo "@@BEGIN"
        {
            echo "SUMMARY triggered=$(IFS=,; echo "${TRIGGERED[*]}") host=$HOST interval=$INTERVAL"
            cat "$WORK/report"
            echo "[quiet] ${quiet[*]:-none}"
        } | indent
        echo "@@END"
    fi
    sleep "$INTERVAL" &
    wait $!
done
