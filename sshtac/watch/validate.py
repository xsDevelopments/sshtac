"""Client-side validation of everything the model proposes in watch mode.

The same rules as the server helper (sysx-sentry/sysx-agent), applied in sshtac
before anything is sent: a proposal becomes a fixed list of helper words, or it
is rejected with a reason. Nothing the model writes reaches the server
except through `check_action` / `check_query`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable

ACTIONS = ("block_ip", "unblock_ip", "kill_pid", "revoke_session", "isolate_host")
QUERIES = ("proc", "ip", "user", "conns", "blocks")
USER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9._-]{0,31}")  # same as sysx-agent's
PID_RE = re.compile(r"[1-9][0-9]{0,9}")
INT_RE = re.compile(r"[0-9]{1,9}")
PID_MAX = 4_194_304

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class Invalid(ValueError):
    """A proposal that may not run. The message says why."""


def parse_ip(text: object) -> Address:
    if not isinstance(text, str):
        raise Invalid("IP must be a string")
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        raise Invalid(f"not a valid IP address: {text!r}") from None
    if text.strip() != text:
        raise Invalid(f"not a valid IP address: {text!r}")
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:
        raise Invalid(f"refusing special address {ip}")
    return ip


def parse_networks(entries: Iterable[str]) -> list[Network]:
    nets: list[Network] = []
    for e in entries:
        try:
            net = ipaddress.ip_network(e.strip(), strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped and net.prefixlen >= 96:
            net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
        nets.append(net)
    return nets


def overlapping(target: Network, entries: Iterable[Network]) -> Network | None:
    for net in entries:
        if net.version == target.version and net.overlaps(target):
            return net
    return None


def parse_pid(text: object) -> int:
    s = str(text) if isinstance(text, int) and not isinstance(text, bool) else text
    if not isinstance(s, str) or not PID_RE.fullmatch(s) or int(s) > PID_MAX:
        raise Invalid(f"not a valid PID: {text!r}")
    return int(s)


def parse_user(text: object) -> str:
    if not isinstance(text, str) or not USER_RE.fullmatch(text):
        raise Invalid(f"not a valid username: {text!r}")
    return text


@dataclass
class Rules:
    never_block: list[Network] = field(default_factory=list)
    ttl_min: int = 60
    ttl_max: int = 86400
    ttl_default: int = 3600


def check_action(verb: object, args: object, rules: Rules) -> list[str]:
    """Return the helper words for a valid action (`action <verb> ...`)."""
    if verb not in ACTIONS:
        raise Invalid(f"{verb!r} is not an allowed action (allowed: {', '.join(ACTIONS)})")
    if not isinstance(args, list) or not all(isinstance(a, (str, int)) and not isinstance(a, bool) for a in args):
        raise Invalid("args must be a list of strings")
    args = [str(a) for a in args]
    if verb == "block_ip":
        if len(args) not in (1, 2):
            raise Invalid("block_ip takes <ip> [ttl_seconds]")
        ip = parse_ip(args[0])
        hit = overlapping(ipaddress.ip_network(str(ip)), rules.never_block)
        if hit is not None:
            raise Invalid(f"{ip} is on the never-block list ({hit})")
        ttl = rules.ttl_default
        if len(args) == 2:
            if not INT_RE.fullmatch(args[1]):
                raise Invalid(f"ttl must be a whole number of seconds, not {args[1]!r}")
            ttl = int(args[1])
        if not rules.ttl_min <= ttl <= rules.ttl_max:
            raise Invalid(f"ttl {ttl}s is outside {rules.ttl_min}-{rules.ttl_max}s")
        return ["action", "block_ip", str(ip), str(ttl)]
    if verb == "unblock_ip":
        if len(args) != 1:
            raise Invalid("unblock_ip takes <ip>")
        return ["action", "unblock_ip", str(parse_ip(args[0]))]
    if verb == "kill_pid":
        if len(args) != 1:
            raise Invalid("kill_pid takes <pid>")
        pid = parse_pid(args[0])
        if pid in (1, 2):
            raise Invalid(f"PID {pid} is protected")
        return ["action", "kill_pid", str(pid)]
    if verb == "revoke_session":
        if len(args) != 1:
            raise Invalid("revoke_session takes <user>")
        return ["action", "revoke_session", parse_user(args[0])]
    if args:
        raise Invalid("isolate_host takes no arguments")
    return ["action", "isolate_host"]


def check_query(what: object, args: object) -> list[str]:
    """Return the helper words for a valid read-only query."""
    if what not in QUERIES:
        raise Invalid(f"{what!r} is not an allowed query (allowed: {', '.join(QUERIES)})")
    if not isinstance(args, list) or not all(isinstance(a, (str, int)) and not isinstance(a, bool) for a in args):
        raise Invalid("args must be a list of strings")
    args = [str(a) for a in args]
    if what == "proc":
        if len(args) != 1:
            raise Invalid("query proc takes <pid>")
        return ["query", "proc", str(parse_pid(args[0]))]
    if what == "ip":
        if len(args) not in (1, 2):
            raise Invalid("query ip takes <ip> [minutes]")
        words = ["query", "ip", str(parse_ip(args[0]))]
        if len(args) == 2:
            if not INT_RE.fullmatch(args[1]) or not 1 <= int(args[1]) <= 1440:
                raise Invalid("minutes must be 1-1440")
            words += ["--minutes", args[1]]
        return words
    if what == "user":
        if len(args) != 1:
            raise Invalid("query user takes <user>")
        return ["query", "user", parse_user(args[0])]
    if args:
        raise Invalid(f"query {what} takes no arguments")
    return ["query", str(what)]


def is_allowed_words(words: list[str]) -> bool:
    """Invariant 2: only allow-listed helper commands with valid arguments are
    ever sent. Used as a final check right before the SSH call."""
    if words in (["pause"], ["resume"], ["status"], ["query", "neverblock"], ["query", "snapshot"]):
        return True
    try:
        if words[:1] == ["action"] and len(words) >= 2:
            check_action(words[1], words[2:], Rules(ttl_min=1, ttl_max=30 * 86400))
            return True
        if words[:1] == ["query"] and len(words) >= 2:
            rest = words[2:]
            if words[1] == "ip" and len(rest) == 3 and rest[1] == "--minutes":
                rest = [rest[0], rest[2]]
            check_query(words[1], rest)
            return True
    except Invalid:
        return False
    return False
