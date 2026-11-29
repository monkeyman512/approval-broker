"""Configuration and secrets loading."""

from __future__ import annotations

import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_UNTRUSTED_PATHS = ["/home", "/tmp", "/var/tmp", "/dev/shm", "/run/user"]
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
PLACEHOLDER_RE = re.compile(r"\{([a-z0-9_]+)\}")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ParamSpec:
    name: str
    pattern: re.Pattern[str]
    description: str = ""


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    argv: tuple[str, ...]
    params: dict[str, ParamSpec]
    run_as: str
    cwd: str
    timeout_seconds: int


@dataclass(frozen=True)
class RawSpec:
    enabled: bool
    run_as: str
    cwd: str
    timeout_seconds: int
    allowed_executables: tuple[str, ...]


@dataclass(frozen=True)
class Policy:
    request_ttl_seconds: int = 600
    max_pending: int = 3
    max_requests_per_hour: int = 20
    totp_max_failures: int = 5
    totp_lockout_seconds: int = 900
    output_limit_bytes: int = 16000
    max_reason_chars: int = 1000
    max_command_chars: int = 1500
    untrusted_paths: tuple[str, ...] = tuple(DEFAULT_UNTRUSTED_PATHS)


@dataclass(frozen=True)
class Secrets:
    discord_token: str
    totp_secret: str
    api_token: str = ""


@dataclass(frozen=True)
class Config:
    listen_host: str
    listen_port: int
    discord_channel_id: int
    approver_user_ids: frozenset[int]
    state_dir: Path
    audit_log: Path
    policy: Policy
    actions: dict[str, ActionSpec]
    raw: RawSpec
    secrets_file: Path
    discord_file: Path | None = None
    secrets: Secrets | None = field(default=None, compare=False)


def _int(table: dict, key: str, default: int, minimum: int = 0) -> int:
    value = table.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ConfigError(f"{key} must be an integer >= {minimum}")
    return value


def _str(table: dict, key: str, default: str | None = None) -> str:
    value = table.get(key, default)
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a string")
    return value


def _parse_action(name: str, table: dict, default_run_as: str) -> ActionSpec:
    if not NAME_RE.match(name):
        raise ConfigError(f"action name {name!r} must match {NAME_RE.pattern}")
    argv = table.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ConfigError(f"action {name}: argv must be a non-empty list of strings")
    if PLACEHOLDER_RE.search(argv[0]):
        raise ConfigError(f"action {name}: the executable (argv[0]) cannot be a parameter")
    params: dict[str, ParamSpec] = {}
    for pname, ptable in (table.get("params") or {}).items():
        if not isinstance(ptable, dict) or "pattern" not in ptable:
            raise ConfigError(f"action {name}: param {pname} needs a pattern")
        try:
            pattern = re.compile(_str(ptable, "pattern"))
        except re.error as e:
            raise ConfigError(f"action {name}: param {pname} pattern: {e}") from e
        params[pname] = ParamSpec(pname, pattern, _str(ptable, "description", ""))
    used = {m for a in argv for m in PLACEHOLDER_RE.findall(a)}
    if used != set(params):
        raise ConfigError(
            f"action {name}: placeholders {sorted(used)} must match declared params {sorted(params)}"
        )
    cwd = _str(table, "cwd", "/")
    if not os.path.isabs(cwd):
        raise ConfigError(f"action {name}: cwd must be absolute")
    return ActionSpec(
        name=name,
        description=_str(table, "description", ""),
        argv=tuple(argv),
        params=params,
        run_as=_str(table, "run_as", default_run_as),
        cwd=cwd,
        timeout_seconds=_int(table, "timeout_seconds", 120, 1),
    )


def load_config(path: Path, load_secrets_file: bool = True) -> Config:
    with open(path, "rb") as f:
        data = tomllib.load(f)
    server = data.get("server", {})
    discord = data.get("discord", {})
    pol = data.get("policy", {})
    raw = data.get("raw", {})

    untrusted = pol.get("untrusted_paths", DEFAULT_UNTRUSTED_PATHS)
    if not isinstance(untrusted, list) or not all(isinstance(p, str) and os.path.isabs(p) for p in untrusted):
        raise ConfigError("policy.untrusted_paths must be a list of absolute paths")
    policy = Policy(
        request_ttl_seconds=_int(pol, "request_ttl_seconds", 600, 30),
        max_pending=_int(pol, "max_pending", 3, 1),
        max_requests_per_hour=_int(pol, "max_requests_per_hour", 20, 1),
        totp_max_failures=_int(pol, "totp_max_failures", 5, 1),
        totp_lockout_seconds=_int(pol, "totp_lockout_seconds", 900, 0),
        output_limit_bytes=_int(pol, "output_limit_bytes", 16000, 256),
        max_reason_chars=_int(pol, "max_reason_chars", 1000, 1),
        max_command_chars=_int(pol, "max_command_chars", 1500, 16),
        untrusted_paths=tuple(os.path.normpath(p) for p in untrusted),
    )

    default_run_as = _str(data.get("defaults", {}), "run_as", "")
    actions = {
        name: _parse_action(name, table, default_run_as)
        for name, table in (data.get("actions") or {}).items()
    }

    allowed_exes = raw.get("allowed_executables", [])
    if not isinstance(allowed_exes, list) or not all(isinstance(p, str) and os.path.isabs(p) for p in allowed_exes):
        raise ConfigError("raw.allowed_executables must be a list of absolute paths")
    raw_cwd = _str(raw, "cwd", "/")
    if not os.path.isabs(raw_cwd):
        raise ConfigError("raw.cwd must be absolute")
    raw_spec = RawSpec(
        enabled=bool(raw.get("enabled", False)),
        run_as=_str(raw, "run_as", default_run_as),
        cwd=raw_cwd,
        timeout_seconds=_int(raw, "timeout_seconds", 120, 1),
        allowed_executables=tuple(allowed_exes),
    )

    # Discord IDs may live in a separate host-local file, so the main config
    # (including the actions) can be kept in the repo without them.
    discord_file = data.get("discord_file")
    if discord_file is not None:
        if not isinstance(discord_file, str) or not os.path.isabs(discord_file):
            raise ConfigError("discord_file must be an absolute path")
        try:
            with open(discord_file, "rb") as f:
                local = tomllib.load(f)
        except FileNotFoundError:
            raise ConfigError(f"{discord_file} does not exist (setup-secrets.sh creates it)") from None
        unknown = set(local) - {"channel_id", "approver_user_ids"}
        if unknown:
            raise ConfigError(f"{discord_file}: unexpected keys {sorted(unknown)}")
        discord = {**discord, **local}

    approvers = discord.get("approver_user_ids", [])
    if not isinstance(approvers, list) or not approvers or not all(isinstance(u, int) and not isinstance(u, bool) and u > 0 for u in approvers):
        raise ConfigError("discord.approver_user_ids must be a non-empty list of positive integer user IDs")
    channel_id = discord.get("channel_id")
    if not isinstance(channel_id, int) or isinstance(channel_id, bool) or channel_id <= 0:
        raise ConfigError("discord.channel_id must be a positive integer (the channel ID)")

    state_dir = Path(_str(data, "state_dir", "/var/lib/approval-broker"))
    cfg = Config(
        listen_host=_str(server, "listen_host", "127.0.0.1"),
        listen_port=_int(server, "listen_port", 8787, 1),
        discord_channel_id=channel_id,
        approver_user_ids=frozenset(approvers),
        state_dir=state_dir,
        audit_log=Path(_str(data, "audit_log", str(state_dir / "audit.jsonl"))),
        policy=policy,
        actions=actions,
        raw=raw_spec,
        secrets_file=Path(_str(data, "secrets_file", "/etc/approval-broker/secrets.toml")),
        discord_file=Path(discord_file) if discord_file else None,
    )
    if load_secrets_file:
        cfg = Config(**{**cfg.__dict__, "secrets": load_secrets(cfg.secrets_file)})
    return cfg


def load_secrets(path: Path) -> Secrets:
    st = path.stat()
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(f"{path} must not be accessible by group or others (chmod 600)")
    if st.st_uid != os.getuid():
        raise ConfigError(f"{path} must be owned by the broker user")
    with open(path, "rb") as f:
        data = tomllib.load(f)
    try:
        return Secrets(
            discord_token=_str(data, "discord_token"),
            totp_secret=_str(data, "totp_secret"),
            api_token=_str(data, "api_token", ""),
        )
    except ConfigError as e:
        raise ConfigError(f"{path}: {e}") from e
