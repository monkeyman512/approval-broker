"""Turn a request into the exact command the broker will run.

The plan built here is what the approver sees, what the fingerprint covers,
and what the executor runs. Nothing is re-parsed or re-resolved later.
"""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import shlex
import shutil
from dataclasses import dataclass

from .config import PLACEHOLDER_RE, Config

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MAX_PARAM_CHARS = 256
MAX_RAW_ARGS = 64


class RequestError(ValueError):
    """The request is malformed or not allowed by policy."""


@dataclass(frozen=True)
class CommandPlan:
    kind: str  # "action" or "raw"
    action: str  # action name, or "" for raw
    params: dict[str, str]
    argv: tuple[str, ...]  # command with absolute executable, before any sudo prefix
    exec_argv: tuple[str, ...]  # what is passed to execve
    run_as: str  # "" means the broker's own user
    cwd: str
    timeout_seconds: int

    @property
    def display(self) -> str:
        return shlex.join(self.argv)

    @property
    def fingerprint(self) -> str:
        blob = json.dumps(
            {"exec_argv": self.exec_argv, "cwd": self.cwd, "timeout": self.timeout_seconds},
            sort_keys=True,
        ).encode()
        return hashlib.sha256(blob).hexdigest()[:16]


def _under(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def _path_candidates(arg: str) -> list[str]:
    """Pieces of an argument that could name a file (best effort)."""
    pieces = {arg}
    for sep in ("=", ":", ","):
        for p in list(pieces):
            pieces.update(p.split(sep))
    return [p for p in pieces if "/" in p or p.startswith("~")]


def check_untrusted_paths(argv: tuple[str, ...], cwd: str, roots: tuple[str, ...]) -> None:
    """Refuse commands that reference files the requester may be able to change.

    A file Claude can write could be edited between approval and execution, so
    the approved text would no longer describe what runs. This is a heuristic:
    list every requester-writable location in policy.untrusted_paths.
    """
    for arg in argv:
        for cand in _path_candidates(arg):
            if cand.startswith("~"):
                raise RequestError(f"argument {arg!r} uses '~'; give an absolute path")
            joined = os.path.normpath(os.path.join(cwd, cand))
            for p in {joined, os.path.realpath(joined)}:
                if _under(p, roots):
                    raise RequestError(
                        f"argument {arg!r} refers to {p}, which is under an untrusted path; "
                        "commands may not reference files the requester can modify"
                    )


def _resolve_executable(name: str, roots: tuple[str, ...]) -> str:
    if os.path.isabs(name):
        path = name
    elif "/" in name:
        raise RequestError(f"executable {name!r} must be a bare name or an absolute path")
    else:
        found = shutil.which(name, path=SAFE_PATH)
        if not found:
            raise RequestError(f"executable {name!r} not found in {SAFE_PATH}")
        path = found
    if not (os.path.isfile(path) and os.access(path, os.X_OK)):
        raise RequestError(f"{path} is not an executable file")
    real = os.path.realpath(path)
    if _under(os.path.normpath(path), roots) or _under(real, roots):
        raise RequestError(f"executable {path} is under an untrusted path")
    return path


def _wrap_run_as(argv: tuple[str, ...], run_as: str) -> tuple[str, ...]:
    if not run_as or run_as == pwd.getpwuid(os.getuid()).pw_name:
        return argv
    sudo = shutil.which("sudo", path=SAFE_PATH)
    if not sudo:
        raise RequestError("run_as is set but sudo is not installed")
    return (sudo, "-n", "-u", run_as, "--", *argv)


def _finish(cfg: Config, kind, action, params, argv, run_as, cwd, timeout) -> CommandPlan:
    roots = cfg.policy.untrusted_paths
    exe = _resolve_executable(argv[0], roots)
    argv = (exe, *argv[1:])
    check_untrusted_paths(argv, cwd, roots)
    plan = CommandPlan(kind, action, params, argv, _wrap_run_as(argv, run_as), run_as, cwd, timeout)
    if len(plan.display) > cfg.policy.max_command_chars:
        raise RequestError(
            f"command is {len(plan.display)} characters; the limit is {cfg.policy.max_command_chars} "
            "so it stays reviewable"
        )
    return plan


def plan_action(cfg: Config, name: str, params: dict) -> CommandPlan:
    spec = cfg.actions.get(name)
    if spec is None:
        raise RequestError(f"unknown action {name!r}")
    if not isinstance(params, dict) or not all(isinstance(k, str) for k in params):
        raise RequestError("params must be an object of strings")
    extra = set(params) - set(spec.params)
    missing = set(spec.params) - set(params)
    if extra or missing:
        raise RequestError(f"action {name}: missing params {sorted(missing)}, unexpected params {sorted(extra)}")
    values: dict[str, str] = {}
    for pname, pspec in spec.params.items():
        value = params[pname]
        if not isinstance(value, str) or len(value) > MAX_PARAM_CHARS or "\x00" in value:
            raise RequestError(f"param {pname} must be a string of at most {MAX_PARAM_CHARS} characters")
        if not pspec.pattern.fullmatch(value):
            raise RequestError(f"param {pname}={value!r} does not match {pspec.pattern.pattern}")
        values[pname] = value
    argv = tuple(PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], a) for a in spec.argv)
    return _finish(cfg, "action", name, values, argv, spec.run_as, spec.cwd, spec.timeout_seconds)


def plan_raw(cfg: Config, argv: list) -> CommandPlan:
    raw = cfg.raw
    if not raw.enabled:
        raise RequestError("free-form commands are disabled; use a predefined action")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise RequestError("argv must be a non-empty list of strings")
    if len(argv) > MAX_RAW_ARGS or any("\x00" in a for a in argv):
        raise RequestError(f"argv must have at most {MAX_RAW_ARGS} arguments and no NUL bytes")
    plan = _finish(cfg, "raw", "", {}, tuple(argv), raw.run_as, raw.cwd, raw.timeout_seconds)
    if raw.allowed_executables and plan.argv[0] not in raw.allowed_executables:
        raise RequestError(f"{plan.argv[0]} is not in raw.allowed_executables")
    return plan
