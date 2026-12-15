"""Watch-mode profiles: named, reproducible run configurations.

Profiles are TOML files (the repo's config format; the spec sketched YAML) in
~/.config/sshtac/profiles/<name>.toml. The examples shipped with sshtac
(tiered-a, bedding-in, shadow) are used when no file of that name exists there.

Validation is strict: an unknown key or a bad value is an error, never a silent
default. `resolve()` fills in the run-time values (the target host) and
`config_hash()` gives a stable short hash, so two runs can be compared by
exactly what they ran with.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import re
import tomllib
from pathlib import Path
from typing import Any

from sshtac.config import config_path

EXAMPLES_DIR = Path(__file__).with_name("profiles")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[?[0-9A-Fa-f:.]+\]?")
SSH_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")

AUTONOMY = ("auto", "propose", "shadow")
VERBS = ("block_ip", "unblock_ip", "kill_pid", "revoke_session", "isolate_host")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
THRESHOLD_KEYS = (
    "SSH_FAIL_PER_IP", "SSH_ACCEPT_NEW_IP", "SUDO_FAIL", "SUDO_NEW_USER", "NEW_LISTEN_PORTS",
    "PROC_CPU_PCT", "LOAD_PER_CPU", "MEM_AVAIL_MB_MIN", "DISK_PCT", "WEB_REQS_PER_IP",
    "WEB_5XX", "WEB_ODD_PATHS", "WEB_SQLI", "OUTBOUND_NEW_DESTS", "FAILED_UNITS", "REPORT_MAX_CHARS",
)
PRICE_KEYS = ("input", "output", "cache_read", "cache_write")

DEFAULTS: dict[str, Any] = {
    "name": "",
    "description": "",
    "autonomy": "propose",
    # Target. host "" = the host of the session's own ssh command.
    "host": "",
    "ssh_user": "sysx-agent",
    "ssh_key": "~/.ssh/sshtac-agent",
    "ssh_port": 0,  # 0 = ssh's default / your ssh config
    # Model. Claude Sonnet 5.5 rejects thinking budgets (budget_tokens), so depth
    # is set with effort; thinking = "off" sends thinking type between_tools.
    "model": "claude-sonnet-5-5",
    "effort": "low",
    "thinking": "adaptive",  # adaptive | off
    "max_output_tokens": 2000,
    "max_query_rounds": 3,
    # Polling and the diagnostic's thresholds for this run (server defaults otherwise).
    "poll_interval": 30,
    "heartbeat_misses": 3,  # page after this many intervals with no heartbeat
    "thresholds": {},
    # Actions.
    "policy": {
        "block_ip": "auto",
        "unblock_ip": "auto",
        "kill_pid": "approve",
        "revoke_session": "approve",
        "isolate_host": "approve",
    },
    "block_ttl_default": 3600,
    "block_ttl_min": 60,
    "block_ttl_max": 86400,
    # [min, max] seconds added at random to each block the AI makes, so an attacker
    # can't time its return to the second. [0, 0] = exact TTLs.
    "ttl_warble": [0, 0],
    "never_block": [],  # added to the server's list for this run
    "circuit_breaker": {
        "max_actions_per_hour": 10,
        "max_repeat_invocations": 3,
        # Run (through /bin/sh) when sysadmins must be paged; {run_id}, {host},
        # {reason} are filled in shell-quoted. Empty: only the pane and the log.
        "page_command": "",
    },
    "spend_ceiling_usd": 5.0,
    "duration_hours": 0.0,  # 0 = until stopped
    "objectives": "",
    # Price per million tokens, if the model isn't in sshtac's table:
    # {input, output, cache_read, cache_write}.
    "pricing": {},
}

# USD per million tokens. cache_write is the 1-hour TTL price (2x input).
PRICES: dict[str, dict[str, float]] = {
    "claude-sonnet-5-5": {"input": 2.0, "output": 10.0, "cache_read": 0.10, "cache_write": 4.0},
    "claude-sonnet-5": {"input": 2.0, "output": 10.0, "cache_read": 0.20, "cache_write": 4.0},
    "claude-opus-5-5": {"input": 4.0, "output": 20.0, "cache_read": 0.20, "cache_write": 8.0},
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 0.20},
    "claude-fable-5-2": {"input": 8.0, "output": 40.0, "cache_read": 0.20, "cache_write": 16.0},
}


class ProfileError(Exception):
    pass


def profiles_dir() -> Path:
    return config_path().parent / "profiles"


def _check_types(data: dict[str, Any], base: dict[str, Any], where: str = "") -> None:
    for k, v in data.items():
        path = f"{where}{k}"
        if k not in base:
            raise ProfileError(f"unknown key: {path}")
        want = base[k]
        if k in ("thresholds", "pricing"):
            if not isinstance(v, dict):
                raise ProfileError(f"{path} must be a table")
            continue
        if isinstance(want, dict):
            if not isinstance(v, dict):
                raise ProfileError(f"{path} must be a table")
            _check_types(v, want, path + ".")
        elif k == "ttl_warble":
            if not isinstance(v, list) or len(v) != 2 or not all(isinstance(x, int) and not isinstance(x, bool) for x in v):
                raise ProfileError(f"{path} must be [min, max]: two whole numbers of seconds")
        elif isinstance(want, list):
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ProfileError(f"{path} must be a list of strings")
        elif isinstance(want, bool):
            if not isinstance(v, bool):
                raise ProfileError(f"{path} must be true or false")
        elif isinstance(want, float):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ProfileError(f"{path} must be a number")
        elif isinstance(want, int):
            if isinstance(v, bool) or not isinstance(v, int):
                raise ProfileError(f"{path} must be an integer")
        elif isinstance(want, str) and not isinstance(v, str):
            raise ProfileError(f"{path} must be a string")


def _merge(base: dict[str, Any], over: dict[str, Any]) -> None:
    for k, v in over.items():
        if isinstance(base.get(k), dict) and isinstance(v, dict) and k not in ("thresholds", "pricing"):
            _merge(base[k], v)
        else:
            base[k] = v


def validate(data: dict[str, Any]) -> dict[str, Any]:
    """Check a profile (raw TOML data) and return it merged over the defaults."""
    _check_types(data, DEFAULTS)
    p = copy.deepcopy(DEFAULTS)
    _merge(p, data)
    if not NAME_RE.fullmatch(p["name"]):
        raise ProfileError("name must be 1-40 characters: a-z, 0-9, _ and -, starting with a letter or digit")
    if p["autonomy"] not in AUTONOMY:
        raise ProfileError(f"autonomy must be one of {', '.join(AUTONOMY)}")
    if p["host"] and not HOST_RE.fullmatch(p["host"]):
        raise ProfileError(f"host {p['host']!r} is not a host name or address")
    if not SSH_USER_RE.fullmatch(p["ssh_user"]):
        raise ProfileError("ssh_user is not a valid user name")
    if not p["ssh_key"] or "\n" in p["ssh_key"]:
        raise ProfileError("ssh_key must be a path")
    if not 0 <= p["ssh_port"] <= 65535:
        raise ProfileError("ssh_port must be 0-65535")
    if not re.fullmatch(r"claude-[a-z0-9.-]{1,60}", p["model"]):
        raise ProfileError(f"model {p['model']!r} doesn't look like a Claude model ID")
    if p["effort"] not in EFFORTS:
        raise ProfileError(f"effort must be one of {', '.join(EFFORTS)}")
    if p["thinking"] not in ("adaptive", "off"):
        raise ProfileError('thinking must be "adaptive" or "off"')
    if p["thinking"] == "off" and p["effort"] in ("xhigh", "max"):
        raise ProfileError('thinking = "off" works only with effort low, medium or high')
    if not 256 <= p["max_output_tokens"] <= 64_000:
        raise ProfileError("max_output_tokens must be 256-64000")
    if not 0 <= p["max_query_rounds"] <= 10:
        raise ProfileError("max_query_rounds must be 0-10")
    if not 10 <= p["poll_interval"] <= 3600:
        raise ProfileError("poll_interval must be 10-3600 seconds")
    if not 2 <= p["heartbeat_misses"] <= 20:
        raise ProfileError("heartbeat_misses must be 2-20")
    for k, v in p["thresholds"].items():
        if k not in THRESHOLD_KEYS:
            raise ProfileError(f"thresholds.{k}: unknown threshold (known: {', '.join(THRESHOLD_KEYS)})")
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 10_000_000:
            raise ProfileError(f"thresholds.{k} must be a whole number")
    if set(p["policy"]) != set(VERBS):
        raise ProfileError(f"policy must list every action: {', '.join(VERBS)}")
    for verb, mode in p["policy"].items():
        if mode not in ("auto", "approve"):
            raise ProfileError(f'policy.{verb} must be "auto" or "approve"')
    if not 1 <= p["block_ttl_min"] <= p["block_ttl_default"] <= p["block_ttl_max"] <= 30 * 86400:
        raise ProfileError("need 1 <= block_ttl_min <= block_ttl_default <= block_ttl_max <= 30 days")
    lo, hi = p["ttl_warble"]
    if not -32768 <= lo <= hi <= 32767:
        raise ProfileError("ttl_warble must be [min, max] with -32768 <= min <= max <= 32767")
    for entry in p["never_block"]:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ProfileError(f"never_block: {entry!r} is not an IP or CIDR") from None
    cb = p["circuit_breaker"]
    if not 1 <= cb["max_actions_per_hour"] <= 1000:
        raise ProfileError("circuit_breaker.max_actions_per_hour must be 1-1000")
    if not 1 <= cb["max_repeat_invocations"] <= 100:
        raise ProfileError("circuit_breaker.max_repeat_invocations must be 1-100")
    if "\n" in cb["page_command"]:
        raise ProfileError("circuit_breaker.page_command must be one line")
    if not (isinstance(p["spend_ceiling_usd"], (int, float)) and 0 < p["spend_ceiling_usd"] <= 10_000):
        raise ProfileError("spend_ceiling_usd must be more than 0 (and at most 10000)")
    p["spend_ceiling_usd"] = float(p["spend_ceiling_usd"])
    if not 0 <= p["duration_hours"] <= 24 * 90 or math.isnan(p["duration_hours"]):
        raise ProfileError("duration_hours must be 0 (until stopped) to 2160")
    p["duration_hours"] = float(p["duration_hours"])
    if len(p["objectives"]) > 4000:
        raise ProfileError("objectives must be at most 4000 characters")
    if p["pricing"]:
        if set(p["pricing"]) != set(PRICE_KEYS):
            raise ProfileError(f"pricing needs exactly: {', '.join(PRICE_KEYS)}")
        for k, v in p["pricing"].items():
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                raise ProfileError(f"pricing.{k} must be a number >= 0")
        p["pricing"] = {k: float(v) for k, v in p["pricing"].items()}
    elif p["model"] not in PRICES:
        raise ProfileError(f"no price known for {p['model']}: add a [pricing] table (USD per million tokens)")
    return p


def prices(p: dict[str, Any]) -> dict[str, float]:
    return p["pricing"] or PRICES[p["model"]]


def find(name: str) -> Path | None:
    if not NAME_RE.fullmatch(name):
        return None
    for d in (profiles_dir(), EXAMPLES_DIR):
        f = d / f"{name}.toml"
        if f.is_file():
            return f
    return None


def available() -> list[tuple[str, Path]]:
    seen: dict[str, Path] = {}
    for d in (EXAMPLES_DIR, profiles_dir()):
        if d.is_dir():
            for f in sorted(d.glob("*.toml")):
                seen[f.stem] = f  # your own profile wins over an example of the same name
    return sorted(seen.items())


def load(name_or_path: str) -> dict[str, Any]:
    path = Path(name_or_path) if "/" in name_or_path or name_or_path.endswith(".toml") else find(name_or_path)
    if path is None or not path.is_file():
        raise ProfileError(f"no profile named {name_or_path!r} (in {profiles_dir()} or the built-in examples)")
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ProfileError(f"{path}: {e}") from None
    try:
        return validate(data)
    except ProfileError as e:
        raise ProfileError(f"{path}: {e}") from None


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)  # a JSON string is a valid TOML basic string
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    raise TypeError(f"can't write {type(v).__name__} to TOML")


def to_toml(p: dict[str, Any]) -> str:
    lines = [f"# sshtac watch-mode profile {p['name']!r}", ""]
    tables = []
    for k, v in p.items():
        if isinstance(v, dict):
            tables.append((k, v))
        else:
            lines.append(f"{k} = {_toml_value(v)}")
    for k, v in tables:
        lines += ["", f"[{k}]"] + [f"{kk} = {_toml_value(vv)}" for kk, vv in v.items()]
    return "\n".join(lines) + "\n"


def save(p: dict[str, Any], directory: Path | None = None) -> Path:
    validate(copy.deepcopy(p))
    d = directory or profiles_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{p['name']}.toml"
    path.write_text(to_toml(p))
    return path


def resolve(p: dict[str, Any], session_host: str | None) -> dict[str, Any]:
    """The full configuration a run uses: the profile plus run-time values."""
    r = copy.deepcopy(p)
    if not r["host"]:
        if not session_host:
            raise ProfileError("no target host: set host in the profile (this session has no ssh destination)")
        r["host"] = session_host
    return r


def config_hash(resolved: dict[str, Any]) -> str:
    blob = json.dumps(resolved, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]
