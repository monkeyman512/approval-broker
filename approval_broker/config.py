"""Configuration and secrets loading."""

from __future__ import annotations

import dataclasses
import ipaddress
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


REVERT_KINDS = ("none", "transient", "irreversible", "own")  # plus "inverse": another action undoes it
UPDATER = "approval-broker-update"  # the self-update entry point: never pre-approvable, never a flow step


@dataclass(frozen=True)
class Revert:
    """What undoes one use of an action.

    none: read-only. transient: a brief change with nothing to undo afterwards (a restart). irreversible: no
    action undoes it (take a restore point first). own: undone by its own mechanism (self-update's rollback).
    inverse: run `action` with `params`, templates over the original action's parameters only.
    """

    kind: str
    action: str = ""
    params: dict[str, str] = field(default_factory=dict)

    def describe(self) -> str:
        if self.kind != "inverse":
            return self.kind
        return f"{self.action} " + " ".join(f"{k}={v}" for k, v in sorted(self.params.items()))


IRREVERSIBLE = Revert("irreversible")


@dataclass(frozen=True)
class RevertSpec:
    """One Revert for every use, or one per value of a parameter (`by`). Unlisted values without a
    `default` count as irreversible: the cautious assumption."""

    simple: Revert | None = None
    by: str = ""
    cases: dict[str, Revert] = field(default_factory=dict)
    default: Revert | None = None

    def resolve(self, params: dict[str, str]) -> Revert:
        if self.simple is not None:
            return self.simple
        return self.cases.get(params.get(self.by, ""), self.default or IRREVERSIBLE)

    def all(self) -> list[Revert]:
        if self.simple is not None:
            return [self.simple]
        return [*self.cases.values(), self.default or IRREVERSIBLE]

    def describe(self) -> str:
        if self.simple is not None:
            return self.simple.describe()
        cases = [f"{v}: {r.describe()}" for v, r in sorted(self.cases.items())]
        return f"by {self.by} (" + "; ".join(cases + [f"other: {(self.default or IRREVERSIBLE).describe()}"]) + ")"


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    argv: tuple[str, ...]
    params: dict[str, ParamSpec]
    run_as: str
    cwd: str
    timeout_seconds: int
    preapprovable: bool = False  # the action's own opt-in; a [[preapproved]] rule is still needed
    revert: RevertSpec = RevertSpec(simple=IRREVERSIBLE)
    target: str = ""  # template naming what it acts on (e.g. "{guest}"): flow locks and the restore-point rule
    restore_point: bool = False  # it creates a restore point (a snapshot) for its target
    unchanged_exit: int | None = None  # this exit code means "succeeded, changed nothing" (its revert is skipped)
    ok_exit: tuple[int, ...] = (0,)  # exit codes that count as success (e.g. 10 = "a reboot is required")
    flow_only: bool = False  # only usable as a step of a flow, never requested on its own
    before_accept: bool = False  # read-only, and may run in a flow before anyone has accepted (or entered a code)
    callers: tuple[str, ...] | None = None  # who may request it; None = no caller model (any client)
    lease_callers: tuple[str, ...] = ()  # who may use it under a lease (not built yet; a subset of callers)
    output_limit_bytes: int | None = None  # per stream, returned to the requester; None = [policy] output_limit_bytes

    @property
    def is_updater(self) -> bool:
        return os.path.basename(self.argv[0]) == UPDATER


@dataclass(frozen=True)
class Caller:
    """An agent host allowed to use the API: requests must come from one of its addresses and, when
    require_token is set, carry its token (only the token's SHA-256 is stored, in the secrets file)."""

    name: str
    addresses: tuple[str, ...]
    require_token: bool = True


REVIEW_MODES = ("none", "block-allow", "block-deny")
REQUESTER = "requester"  # the built-in entity: whichever caller asked for the flow
ENTITY_KINDS = ("human",)  # [entities.<name>] kind; "human" is the approver (the Discord IDs and the TOTP secret)
CODE_AT = ("start", "accept")  # where a flow takes the approver's code
ACCEPT_CHOICES = ("accept", "deny")
ACCEPT_RE = re.compile(r"no|(optional|required)\(([1-9][0-9]{0,3})m\)")


@dataclass(frozen=True)
class AcceptEntry:
    """One entity asked at an accept step. Without an answer in time, required means deny and optional accept."""

    entity: str
    kind: str  # REQUESTER or one of ENTITY_KINDS
    required: bool
    seconds: int

    def describe(self) -> str:
        return f"{self.entity} {'required' if self.required else 'optional'}({self.seconds // 60}m)"


@dataclass(frozen=True)
class GateSpec:
    """A pause in a flow: Claude (or the approver) picks one of the declared choices. Later steps test the
    choice with `when = {gate, choice}`. With no answer in time, on_timeout is taken (usually the safe one).
    A choice's review mode decides whether Claude's answer waits for the approver:
    none = shown and logged only; block-allow = goes ahead after review_seconds unless denied;
    block-deny = goes ahead only if allowed within review_seconds. A denied answer takes on_timeout."""

    prompt: str
    choices: tuple[str, ...]
    timeout_seconds: int
    on_timeout: str
    review: dict[str, str]  # every choice -> its review mode
    review_seconds: int
    show: str = ""  # an earlier action step whose output the gate's message shows (from the broker, not the agent)
    accept: tuple[AcceptEntry, ...] = ()  # an accept step: who must agree before the flow changes anything, in order
    takes_code: bool = False  # accept steps: the human's accept needs the code (none was given at the start)


@dataclass(frozen=True)
class FlowStepSpec:
    id: str
    action: str  # "" for a gate
    params: dict[str, str]  # templates over the flow's parameters
    ok_exit: tuple[int, ...] = (0,)
    when_step: str = ""  # run only if this earlier step ran and exited with one of when_exit
    when_exit: tuple[int, ...] = ()
    gate: GateSpec | None = None
    when_gate: str = ""  # run only if this earlier gate's choice is one of when_choice
    when_choice: tuple[str, ...] = ()
    on_failure: tuple["FlowStepSpec", ...] = ()  # run only if THIS step fails, before the flow's failure path


@dataclass(frozen=True)
class FlowSpec:
    """A reviewed sequence of existing actions, approved once as a whole."""

    name: str
    description: str
    params: dict[str, ParamSpec]
    steps: tuple[FlowStepSpec, ...]
    on_failure: tuple[FlowStepSpec, ...] = ()  # explicit failure steps, run in order, best effort
    revert_on_failure: bool = False  # on_failure = "revert": undo the completed steps, newest first
    timeout_seconds: int = 3600
    irreversible_ok: str = ""  # why irreversible steps without a restore point are acceptable
    callers: tuple[str, ...] | None = None
    code_at: str = "start"  # "accept": it starts without a code; the code is given at its accept step


ANNOUNCE = ("silent", "none")


@dataclass(frozen=True)
class PreapprovalRule:
    """Requests for exactly this action with exactly these parameter values run without a decision."""

    name: str
    action: str  # the action's name, or the flow's name when kind == "flow"
    params: dict[str, frozenset[str]]  # every parameter of the action (or flow) -> its allowed exact values
    announce: str = "silent"  # "silent": a Discord message without a notification; "none": audit log only
    kind: str = "action"  # "action" or "flow"
    callers: tuple[str, ...] | None = None  # who it applies to; None = no caller model

    def matches(self, action: str, params: dict[str, str], kind: str = "action", caller: str = "") -> bool:
        return (kind == self.kind and action == self.action and set(params) == set(self.params)
                and all(params[k] in self.params[k] for k in params)
                and (self.callers is None or caller in self.callers))


@dataclass(frozen=True)
class RawSpec:
    enabled: bool
    run_as: str
    cwd: str
    timeout_seconds: int
    allowed_executables: tuple[str, ...]
    callers: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Policy:
    request_ttl_seconds: int = 600
    max_pending: int = 3
    max_requests_per_hour: int = 20
    totp_max_failures: int = 5
    totp_lockout_seconds: int = 900
    output_limit_bytes: int = 16000
    output_spool_bytes: int = 8 << 20  # per stream kept on disk in full, fetchable later; 0 = no spool
    output_spool_days: int = 7
    output_spool_total_bytes: int = 512 << 20
    max_reason_chars: int = 1000
    max_command_chars: int = 1500
    max_preapproved_per_hour: int = 120
    untrusted_paths: tuple[str, ...] = tuple(DEFAULT_UNTRUSTED_PATHS)
    default_callers: tuple[str, ...] = ()  # callers of actions, flows and rules that don't name their own
    gate_review: str = "block-allow"  # review mode of a gate choice that doesn't set one (except on_timeout's)
    gate_review_minutes: int = 5


@dataclass(frozen=True)
class Secrets:
    discord_token: str
    totp_secret: str
    api_token: str = ""
    caller_tokens: dict[str, str] = field(default_factory=dict)  # caller name -> SHA-256 hex of its token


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
    preapproved: tuple[PreapprovalRule, ...] = ()
    callers: dict[str, Caller] = field(default_factory=dict)  # empty: no caller model (one client, api_token)
    flows: dict[str, FlowSpec] = field(default_factory=dict)
    entities: dict[str, str] = field(default_factory=dict)  # who accept steps can ask besides the requester: name -> kind
    secrets: Secrets | None = field(default=None, compare=False)

    def may_use(self, caller: str, allowed: tuple[str, ...] | None) -> bool:
        """Without [callers] every client that passes the API token may use everything (as before v0.4)."""
        return allowed is None or caller in allowed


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


ACTION_KEYS = {"description", "argv", "params", "run_as", "cwd", "timeout_seconds", "preapprovable", "revert",
               "target", "restore_point", "unchanged_exit", "ok_exit", "flow_only", "callers", "lease_callers",
               "output_limit_bytes", "before_accept"}
MAX_SPOOL_BYTES = 64 << 20   # per stream on the broker's disk
MAX_ACTION_OUTPUT = 4 << 20   # an action may return more than [policy] allows (an export), but not without bound


def _placeholders(text: str) -> set[str]:
    return set(PLACEHOLDER_RE.findall(text))


def _parse_revert_one(where: str, value, params: set[str]) -> Revert:
    if isinstance(value, str):
        if value not in REVERT_KINDS:
            raise ConfigError(f"{where}: revert must be one of {REVERT_KINDS} or a table {{action, params}}")
        return Revert(value)
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: revert must be a string or a table")
    unknown = set(value) - {"action", "params"}
    if unknown:
        raise ConfigError(f"{where}: unknown keys in revert: {sorted(unknown)}")
    action = value.get("action")
    rparams = value.get("params", {})
    if not isinstance(action, str) or not NAME_RE.match(action):
        raise ConfigError(f"{where}: revert.action must name an action")
    if not isinstance(rparams, dict) or not all(isinstance(v, str) for v in rparams.values()):
        raise ConfigError(f"{where}: revert.params must be a table of strings")
    for k, v in rparams.items():
        if not _placeholders(v) <= params:
            raise ConfigError(f"{where}: revert param {k}={v!r} may only use this action's own parameters "
                              f"({sorted(params)}): a revert can't depend on the action's output")
    return Revert("inverse", action, dict(rparams))


def _parse_revert(name: str, table: dict, params: dict[str, ParamSpec]) -> RevertSpec:
    if "revert" not in table:
        raise ConfigError(f"action {name}: revert is required: one of {REVERT_KINDS}, an inverse "
                          "{action, params}, or {by = <param>, <value> = ...} (see the README)")
    value = table["revert"]
    where = f"action {name}"
    if isinstance(value, dict) and "by" in value:
        by = value["by"]
        if by not in params:
            raise ConfigError(f"{where}: revert.by must name one of its parameters ({sorted(params)})")
        cases = {}
        for k, v in value.items():
            if k in ("by", "default"):
                continue
            if not params[by].pattern.fullmatch(k):
                raise ConfigError(f"{where}: revert case {k!r} doesn't match the pattern of {by}")
            cases[k] = _parse_revert_one(f"{where} ({by}={k})", v, set(params))
        if not cases:
            raise ConfigError(f"{where}: revert.by needs at least one value")
        default = _parse_revert_one(f"{where} (default)", value["default"], set(params)) if "default" in value else None
        return RevertSpec(by=by, cases=cases, default=default)
    return RevertSpec(simple=_parse_revert_one(where, value, set(params)))


def _names(where: str, value) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and NAME_RE.match(v) for v in value):
        raise ConfigError(f"{where} must be a list of caller names")
    return tuple(value)


def _parse_action(name: str, table: dict, default_run_as: str) -> ActionSpec:
    if not NAME_RE.match(name):
        raise ConfigError(f"action name {name!r} must match {NAME_RE.pattern}")
    if not isinstance(table, dict):
        raise ConfigError(f"action {name} must be a table")
    unknown = set(table) - ACTION_KEYS
    if unknown:
        raise ConfigError(f"action {name}: unknown keys {sorted(unknown)}")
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
    preapprovable = table.get("preapprovable", False)
    if not isinstance(preapprovable, bool):
        raise ConfigError(f"action {name}: preapprovable must be true or false")
    if preapprovable and os.path.basename(argv[0]) == UPDATER:
        raise ConfigError(f"action {name}: updating the broker itself can never be pre-approved")
    revert = _parse_revert(name, table, params)
    if preapprovable and not (revert.simple is not None and revert.simple.kind == "none"):
        raise ConfigError(f"action {name}: only read-only actions (revert = \"none\") can be preapprovable")
    target = _str(table, "target", "")
    if not _placeholders(target) <= set(params):
        raise ConfigError(f"action {name}: target may only use its parameters ({sorted(params)})")
    flags = {}
    for key in ("restore_point", "flow_only", "before_accept"):
        flags[key] = table.get(key, False)
        if not isinstance(flags[key], bool):
            raise ConfigError(f"action {name}: {key} must be true or false")
    if flags["restore_point"] and not target:
        raise ConfigError(f"action {name}: restore_point needs a target (what it makes a restore point for)")
    if flags["before_accept"] and not (revert.simple is not None and revert.simple.kind == "none"):
        raise ConfigError(f"action {name}: only read-only actions (revert = \"none\") can be before_accept")
    if flags["before_accept"] and os.path.basename(argv[0]) == UPDATER:
        raise ConfigError(f"action {name}: the updater can't be before_accept")
    if flags["flow_only"] and preapprovable:
        raise ConfigError(f"action {name}: a flow_only action can't be preapprovable")
    ok_exit = table.get("ok_exit", [0])
    if not isinstance(ok_exit, list) or not ok_exit or not all(
            isinstance(c, int) and not isinstance(c, bool) and 0 <= c < 256 for c in ok_exit):
        raise ConfigError(f"action {name}: ok_exit must be a non-empty list of exit codes (0-255)")
    unchanged = table.get("unchanged_exit")
    if unchanged is not None and (not isinstance(unchanged, int) or isinstance(unchanged, bool) or not 0 < unchanged < 256):
        raise ConfigError(f"action {name}: unchanged_exit must be an exit code from 1 to 255")
    limit = table.get("output_limit_bytes")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or not 256 <= limit <= MAX_ACTION_OUTPUT):
        raise ConfigError(f"action {name}: output_limit_bytes must be a whole number from 256 to {MAX_ACTION_OUTPUT}")
    return ActionSpec(
        name=name,
        description=_str(table, "description", ""),
        argv=tuple(argv),
        params=params,
        run_as=_str(table, "run_as", default_run_as),
        cwd=cwd,
        timeout_seconds=_int(table, "timeout_seconds", 120, 1),
        preapprovable=preapprovable,
        revert=revert,
        target=target,
        restore_point=flags["restore_point"],
        unchanged_exit=unchanged,
        ok_exit=tuple(ok_exit),
        flow_only=flags["flow_only"],
        before_accept=flags["before_accept"],
        callers=_names(f"action {name}: callers", table["callers"]) if "callers" in table else None,
        lease_callers=_names(f"action {name}: lease_callers", table["lease_callers"]) if "lease_callers" in table else (),
        output_limit_bytes=limit,
    )


def _check_reverts(actions: dict[str, ActionSpec]) -> None:
    """Inverse reverts must name an existing action and give it exactly its parameters."""
    for a in actions.values():
        for r in a.revert.all():
            if r.kind != "inverse":
                continue
            target = actions.get(r.action)
            if target is None:
                raise ConfigError(f"action {a.name}: revert names unknown action {r.action!r}")
            if target.is_updater:
                raise ConfigError(f"action {a.name}: a revert can't update the broker")
            if set(r.params) != set(target.params):
                raise ConfigError(f"action {a.name}: revert must give {r.action} exactly its params {sorted(target.params)}")
            for k, v in r.params.items():
                if not _placeholders(v) and not target.params[k].pattern.fullmatch(v):
                    raise ConfigError(f"action {a.name}: revert param {k}={v!r} doesn't match {r.action}'s pattern")


def _parse_callers(table) -> dict[str, Caller]:
    if table is None:
        return {}
    if not isinstance(table, dict):
        raise ConfigError("callers must be tables: [callers.<name>]")
    callers = {}
    for name, t in table.items():
        if not NAME_RE.match(name) or not isinstance(t, dict):
            raise ConfigError(f"caller {name!r}: the name must match {NAME_RE.pattern} and it must be a table")
        unknown = set(t) - {"addresses", "require_token"}
        if unknown:
            raise ConfigError(f"caller {name}: unknown keys {sorted(unknown)}")
        addrs = t.get("addresses")
        if not isinstance(addrs, list) or not addrs:
            raise ConfigError(f"caller {name}: addresses must be a non-empty list")
        try:
            norm = tuple(str(ipaddress.ip_address(a)) for a in addrs)
        except (ValueError, TypeError) as e:
            raise ConfigError(f"caller {name}: {e}") from None
        require = t.get("require_token", True)
        if not isinstance(require, bool):
            raise ConfigError(f"caller {name}: require_token must be true or false")
        callers[name] = Caller(name, norm, require)
    seen: dict[str, str] = {}
    for c in callers.values():
        for a in c.addresses:
            if a in seen:
                raise ConfigError(f"address {a} belongs to both {seen[a]} and {c.name}")
            seen[a] = c.name
    return callers


def _resolve_callers(where: str, given: tuple[str, ...] | None, callers: dict[str, Caller],
                     default: tuple[str, ...]) -> tuple[str, ...] | None:
    """None without a caller model; otherwise the given list (checked) or the policy default."""
    if not callers:
        if given is not None:
            raise ConfigError(f"{where}: callers needs [callers.<name>] tables first")
        return None
    unknown = set(given or ()) - set(callers)
    if unknown:
        raise ConfigError(f"{where}: unknown callers {sorted(unknown)}")
    return default if given is None else given


def _render(template: str, values: dict[str, str]) -> str:
    return PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], template)


def _parse_when(where: str, w, earlier: list[FlowStepSpec]) -> tuple[str, tuple[int, ...], str, tuple[str, ...]]:
    if isinstance(w, dict) and set(w) == {"gate", "choice"}:
        gate = next((e for e in earlier if e.id == w["gate"] and e.gate is not None), None)
        if gate is None:
            raise ConfigError(f"{where}: when.gate must name an earlier gate")
        ch = w["choice"]
        if not isinstance(ch, list) or not ch or not set(ch) <= set(gate.gate.choices):
            raise ConfigError(f"{where}: when.choice must be a non-empty list of {gate.id}'s choices {list(gate.gate.choices)}")
        return "", (), gate.id, tuple(ch)
    if not isinstance(w, dict) or set(w) != {"step", "exit"}:
        raise ConfigError(f"{where}: when must be {{step = <earlier step id>, exit = [codes]}} or {{gate = <earlier gate>, choice = [...]}}")
    if w["step"] not in {e.id for e in earlier if e.gate is None}:
        raise ConfigError(f"{where}: when.step must name an earlier (non-gate) step")
    ex = w["exit"]
    if not isinstance(ex, list) or not ex or not all(isinstance(c, int) and not isinstance(c, bool) for c in ex):
        raise ConfigError(f"{where}: when.exit must be a non-empty list of exit codes")
    return w["step"], tuple(ex), "", ()


def _parse_gate(where: str, g, policy: "Policy", earlier: list[FlowStepSpec] | None = None) -> GateSpec:
    if not isinstance(g, dict):
        raise ConfigError(f"{where}: gate must be a table")
    unknown = set(g) - {"prompt", "choices", "timeout_minutes", "on_timeout", "review", "review_minutes", "show"}
    if unknown:
        raise ConfigError(f"{where}: unknown keys in gate: {sorted(unknown)}")
    choices = g.get("choices")
    if (not isinstance(choices, list) or not choices or len(set(choices)) != len(choices)
            or not all(isinstance(c, str) and NAME_RE.match(c) for c in choices)):
        raise ConfigError(f"{where}: gate.choices must be a list of distinct names")
    on_timeout = g.get("on_timeout")
    if on_timeout not in choices:
        raise ConfigError(f"{where}: gate.on_timeout must be one of its choices (what happens without an answer)")
    review = g.get("review", {})
    if not isinstance(review, dict) or not set(review) <= set(choices) or not all(m in REVIEW_MODES for m in review.values()):
        raise ConfigError(f"{where}: gate.review maps choices to one of {REVIEW_MODES}")
    modes = {c: review.get(c, "none" if c == on_timeout else policy.gate_review) for c in choices}
    show = g.get("show", "")
    if not isinstance(show, str) or (show and not any(s.id == show and s.gate is None for s in (earlier or []))):
        raise ConfigError(f"{where}: gate.show must name an earlier step that runs an action")
    return GateSpec(
        prompt=_str(g, "prompt", ""),
        choices=tuple(choices),
        timeout_seconds=_int(g, "timeout_minutes", 30, 1) * 60,
        on_timeout=on_timeout,
        review=modes,
        review_seconds=_int(g, "review_minutes", policy.gate_review_minutes, 1) * 60,
        show=show,
    )


def _parse_entities(data) -> dict[str, str]:
    """[entities.<name>] tables: who an accept step can ask besides the requester. Name -> kind."""
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError("entities must be tables ([entities.<name>])")
    out: dict[str, str] = {}
    for name, t in data.items():
        if not NAME_RE.match(name) or name == REQUESTER:
            raise ConfigError(f"entity {name!r}: the name must match {NAME_RE.pattern} and not be {REQUESTER!r}")
        if not isinstance(t, dict) or set(t) != {"kind"} or t["kind"] not in ENTITY_KINDS:
            raise ConfigError(f"entity {name}: give exactly kind = one of {ENTITY_KINDS}")
        out[name] = t["kind"]
    if len(out) > 1:
        raise ConfigError("only one human entity is supported: the broker has one TOTP secret, so it couldn't tell "
                          "whose code it was given")
    return out


def _parse_accept(where: str, t: dict, entities: dict[str, str], earlier: list[FlowStepSpec], takes_code: bool) -> GateSpec:
    """accept = {requester = "required(30m)", <human> = "required(180m)"}: a gate whose choices are accept and deny."""
    raw = t["accept"]
    if not isinstance(raw, dict) or not raw:
        raise ConfigError(f"{where}: accept must map entities to \"no\", \"optional(5m)\" or \"required(10m)\"")
    unknown = set(raw) - {REQUESTER} - set(entities)
    if unknown:
        raise ConfigError(f"{where}: accept names unknown entities {sorted(unknown)} (define them in [entities.<name>])")
    entries = []
    for name, setting in raw.items():
        m = ACCEPT_RE.fullmatch(setting) if isinstance(setting, str) else None
        if m is None:
            raise ConfigError(f"{where}: {name} = {setting!r}: use \"no\", \"optional(5m)\" or \"required(10m)\" (minutes)")
        if setting != "no":
            entries.append(AcceptEntry(name, REQUESTER if name == REQUESTER else entities[name], m[1] == "required", int(m[2]) * 60))
    if not entries:
        raise ConfigError(f"{where}: accept asks nobody")
    entries.sort(key=lambda e: e.kind != REQUESTER)  # the requester first: the others see what it found
    show = t.get("show", "")
    if not isinstance(show, str) or (show and not any(s.id == show and s.gate is None for s in earlier)):
        raise ConfigError(f"{where}: show must name an earlier step that runs an action")
    return GateSpec(prompt=_str(t, "prompt", ""), choices=ACCEPT_CHOICES, timeout_seconds=sum(e.seconds for e in entries),
                    on_timeout="deny", review={c: "none" for c in ACCEPT_CHOICES}, review_seconds=0, show=show,
                    accept=tuple(entries), takes_code=takes_code)


def _check_accept(where: str, steps: list[FlowStepSpec], actions: dict[str, ActionSpec], code_at: str, irreversible_ok: str) -> None:
    """What makes an accept step safe. Every rule fails closed: a config that breaks one doesn't load."""
    at = [i for i, s in enumerate(steps) if s.gate is not None and s.gate.accept]
    if not at:
        if code_at == "accept":
            raise ConfigError(f"{where}: code_at = \"accept\" needs an accept step")
        return
    if len(at) > 1:
        raise ConfigError(f"{where}: only one accept step per flow")
    step = steps[at[0]]
    for s in steps[:at[0]]:
        if s.gate is not None:
            raise ConfigError(f"{where}: gate {s.id} comes before the accept step {step.id}; nothing but read-only steps may")
        if not actions[s.action].before_accept:
            raise ConfigError(f"{where}: step {s.id} runs before anyone accepts, but {s.action} isn't marked before_accept = true")
        if s.on_failure:
            raise ConfigError(f"{where}: step {s.id} runs before anyone accepts, so it can't have failure steps")
    human = next((e for e in step.gate.accept if e.kind == "human"), None)
    if code_at == "accept" and (human is None or not human.required):
        raise ConfigError(f"{where}: it starts without a code, so its accept step must have a required human (who gives the code)")
    if irreversible_ok and (human is None or not human.required):
        raise ConfigError(f"{where}: it declares irreversible_ok, so its accept step must have a required human")


def _parse_step(flow: str, t, actions: dict[str, ActionSpec], fparams: dict[str, ParamSpec],
                earlier: list[FlowStepSpec], failure: bool, policy: "Policy | None" = None,
                entities: dict[str, str] | None = None, code_at: str = "start") -> FlowStepSpec:
    if not isinstance(t, dict):
        raise ConfigError(f"flow {flow}: steps must be tables")
    sid = t.get("id")
    where = f"flow {flow}, step {sid!r}"
    if not isinstance(sid, str) or not NAME_RE.match(sid):
        raise ConfigError(f"{where}: id must match {NAME_RE.pattern}")
    if "accept" in t:
        if failure:
            raise ConfigError(f"{where}: a failure path can't wait for answers")
        unknown = set(t) - {"id", "accept", "when", "show", "prompt"}
        if unknown:
            raise ConfigError(f"{where}: an accept step has no {sorted(unknown)}")
        gate = _parse_accept(where, t, entities or {}, earlier, code_at == "accept")
        when = _parse_when(where, t["when"], earlier) if "when" in t else ("", (), "", ())
        return FlowStepSpec(sid, "", {}, (0,), when[0], when[1], gate, when[2], when[3])
    if "gate" in t:
        if failure:
            raise ConfigError(f"{where}: a failure path can't wait for answers")
        unknown = set(t) - {"id", "gate", "when"}
        if unknown:
            raise ConfigError(f"{where}: a gate step has no {sorted(unknown)}")
        gate = _parse_gate(where, t["gate"], policy or Policy(), earlier)
        when = _parse_when(where, t["when"], earlier) if "when" in t else ("", (), "", ())
        return FlowStepSpec(sid, "", {}, (0,), when[0], when[1], gate, when[2], when[3])
    unknown = set(t) - ({"id", "action", "params", "ok_exit"} | (set() if failure else {"when", "on_failure"}))
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    spec = actions.get(t.get("action"))
    if spec is None:
        raise ConfigError(f"{where}: no action {t.get('action')!r}")
    if spec.is_updater:
        raise ConfigError(f"{where}: updating the broker can't be a flow step")
    params = t.get("params", {})
    if not isinstance(params, dict) or not all(isinstance(v, str) for v in params.values()):
        raise ConfigError(f"{where}: params must be a table of strings")
    if set(params) != set(spec.params):
        raise ConfigError(f"{where}: give {spec.name} exactly its params {sorted(spec.params)}")
    for k, v in params.items():
        if not _placeholders(v) <= set(fparams):
            raise ConfigError(f"{where}: {k}={v!r} may only use the flow's params ({sorted(fparams)})")
        if not _placeholders(v) and not spec.params[k].pattern.fullmatch(v):
            raise ConfigError(f"{where}: {k}={v!r} doesn't match {spec.name}'s pattern")
    ok = t.get("ok_exit", list(spec.ok_exit))  # default: what the action itself counts as success
    if not isinstance(ok, list) or not ok or not all(isinstance(c, int) and not isinstance(c, bool) and 0 <= c < 256 for c in ok):
        raise ConfigError(f"{where}: ok_exit must be a non-empty list of exit codes")
    when = _parse_when(where, t["when"], earlier) if "when" in t else ("", (), "", ())
    handlers: list[FlowStepSpec] = []
    raw_handlers = t.get("on_failure", [])
    if not isinstance(raw_handlers, list):
        raise ConfigError(f"{where}: on_failure must be an array of step tables (run only if this step fails)")
    for h in raw_handlers:
        handlers.append(_parse_step(flow, h, actions, fparams, earlier, failure=True, policy=policy))
    return FlowStepSpec(sid, spec.name, dict(params), tuple(ok), when[0], when[1], None, when[2], when[3], tuple(handlers))


def restore_point_problems(steps: list[tuple[str, ActionSpec, str, Revert | None]]) -> list[str]:
    """Steps are (id, action, target, revert or None when not known yet). An irreversible step needs an
    earlier step that makes a restore point for the same target."""
    problems, protected = [], set()
    for sid, spec, target, revert in steps:
        if spec.restore_point and target:
            protected.add(target)  # a step that makes a restore point is covered by it (e.g. replacing a checkpoint)
        if revert is not None and revert.kind == "irreversible" and not (target and target in protected):
            problems.append(f"step {sid} ({spec.name}) is irreversible"
                            + (f" on {target}" if target else "") + " and no earlier step makes a restore point for it")
    return problems


def _parse_flow(name: str, t, actions: dict[str, ActionSpec], callers: dict[str, Caller],
                default_callers: tuple[str, ...], policy: "Policy | None" = None,
                entities: dict[str, str] | None = None) -> FlowSpec:
    where = f"flow {name}"
    if not NAME_RE.match(name) or not isinstance(t, dict):
        raise ConfigError(f"{where}: the name must match {NAME_RE.pattern} and it must be a table")
    unknown = set(t) - {"description", "params", "steps", "on_failure", "timeout_minutes", "irreversible_ok", "callers", "code_at"}
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    code_at = t.get("code_at", "start")
    if code_at not in CODE_AT:
        raise ConfigError(f"{where}: code_at must be one of {CODE_AT}")
    fparams: dict[str, ParamSpec] = {}
    for pname, ptable in (t.get("params") or {}).items():
        if not isinstance(ptable, dict) or "pattern" not in ptable:
            raise ConfigError(f"{where}: param {pname} needs a pattern")
        try:
            fparams[pname] = ParamSpec(pname, re.compile(_str(ptable, "pattern")), _str(ptable, "description", ""))
        except re.error as e:
            raise ConfigError(f"{where}: param {pname} pattern: {e}") from e
    raw_steps = t.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ConfigError(f"{where}: steps must be a non-empty array of tables ([[flows.{name}.steps]])")
    steps: list[FlowStepSpec] = []
    for st in raw_steps:
        steps.append(_parse_step(name, st, actions, fparams, steps, failure=False, policy=policy, entities=entities,
                                 code_at=code_at))
    of = t.get("on_failure", [])
    revert_on_failure = of == "revert"
    failure: list[FlowStepSpec] = []
    if not revert_on_failure:
        if not isinstance(of, list):
            raise ConfigError(f"{where}: on_failure must be \"revert\" or an array of step tables")
        for st in of:
            failure.append(_parse_step(name, st, actions, fparams, steps, failure=True))
    handlers = [h for s in steps for h in s.on_failure]
    ids = [s.id for s in steps + failure + handlers]
    if len(ids) != len(set(ids)):
        raise ConfigError(f"{where}: step ids must be unique")
    used = {p for s in steps + failure + handlers for v in s.params.values() for p in _placeholders(v)}
    if set(fparams) - used:
        raise ConfigError(f"{where}: params {sorted(set(fparams) - used)} aren't used by any step")
    irreversible_ok = _str(t, "irreversible_ok", "")
    if not irreversible_ok:
        # Where the kind is known without the values, check now; per-value reverts are checked per request.
        known = []
        for s in steps:
            if s.gate is not None:
                continue
            spec = actions[s.action]
            target = _render(spec.target, s.params)  # symbolic: in terms of the flow's params
            known.append((s.id, spec, target, spec.revert.simple))
        problems = restore_point_problems(known)
        if problems:
            raise ConfigError(f"{where}: {problems[0]}; add one, or set irreversible_ok = \"<why>\"")
    _check_accept(where, steps, actions, code_at, irreversible_ok)
    minutes = _int(t, "timeout_minutes", 60, 1)
    return FlowSpec(
        name=name,
        description=_str(t, "description", ""),
        params=fparams,
        steps=tuple(steps),
        on_failure=tuple(failure),
        revert_on_failure=revert_on_failure,
        timeout_seconds=minutes * 60,
        irreversible_ok=irreversible_ok,
        callers=_resolve_callers(where, _names(f"{where}: callers", t["callers"]) if "callers" in t else None,
                                 callers, default_callers),
        code_at=code_at,
    )


def _parse_preapproved(items, actions: dict[str, ActionSpec], flows: dict[str, FlowSpec] | None = None,
                       callers: dict[str, Caller] | None = None,
                       default_callers: tuple[str, ...] = ()) -> tuple[PreapprovalRule, ...]:
    """[[preapproved]] tables. Each names one preapprovable action (or a flow of read-only steps) and exact
    values for all its params."""
    flows, callers = flows or {}, callers or {}
    if items is None:
        return ()
    if not isinstance(items, list) or not all(isinstance(t, dict) for t in items):
        raise ConfigError("preapproved must be an array of tables ([[preapproved]])")
    rules, names = [], set()
    for t in items:
        name = t.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise ConfigError(f"preapproved rule name {name!r} must match {NAME_RE.pattern}")
        if name in names:
            raise ConfigError(f"preapproved rule {name}: the name is used twice")
        names.add(name)
        unknown = set(t) - {"name", "action", "flow", "params", "announce", "callers"}
        if unknown:
            raise ConfigError(f"preapproved rule {name}: unknown keys {sorted(unknown)}")
        if ("action" in t) == ("flow" in t):
            raise ConfigError(f"preapproved rule {name}: give exactly one of action or flow")
        kind = "flow" if "flow" in t else "action"
        if kind == "flow":
            spec = flows.get(t["flow"])
            if spec is None:
                raise ConfigError(f"preapproved rule {name}: no flow {t['flow']!r}")
            for s in [*spec.steps, *spec.on_failure, *(h for st in spec.steps for h in st.on_failure)]:
                if s.gate is not None:
                    raise ConfigError(f"preapproved rule {name}: flow {spec.name} waits for answers (gate {s.id}); "
                                      "it can't be pre-approved")
                a = actions[s.action]
                if not a.preapprovable:
                    raise ConfigError(f"preapproved rule {name}: step {s.id} of flow {spec.name} uses {a.name}, "
                                      "which isn't preapprovable (only flows of read-only steps can be)")
        else:
            spec = actions.get(t.get("action"))
            if spec is None:
                raise ConfigError(f"preapproved rule {name}: no action {t.get('action')!r}")
            if not spec.preapprovable:
                raise ConfigError(f"preapproved rule {name}: action {spec.name} isn't marked preapprovable = true")
        rule_callers = _resolve_callers(f"preapproved rule {name}",
                                        _names(f"preapproved rule {name}: callers", t["callers"]) if "callers" in t else None,
                                        callers, default_callers)
        if rule_callers is not None and not set(rule_callers) <= set(spec.callers or ()):
            raise ConfigError(f"preapproved rule {name}: callers {sorted(set(rule_callers) - set(spec.callers or ()))} "
                              f"may not use {spec.name} at all")
        raw = t.get("params", {})
        if not isinstance(raw, dict):
            raise ConfigError(f"preapproved rule {name}: params must be a table")
        if set(raw) != set(spec.params):
            raise ConfigError(f"preapproved rule {name}: give exact values for every param of {spec.name} "
                              f"({sorted(spec.params)}), and only those")
        params: dict[str, frozenset[str]] = {}
        for pname, value in raw.items():
            values = [value] if isinstance(value, str) else value
            if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
                raise ConfigError(f"preapproved rule {name}: {pname} must be a string or a list of strings")
            for v in values:
                if not spec.params[pname].pattern.fullmatch(v):
                    raise ConfigError(f"preapproved rule {name}: {pname}={v!r} doesn't match the action's pattern")
            params[pname] = frozenset(values)
        announce = t.get("announce", "silent")
        if announce not in ANNOUNCE:
            raise ConfigError(f"preapproved rule {name}: announce must be one of {ANNOUNCE}")
        rules.append(PreapprovalRule(name, spec.name, params, announce, kind, rule_callers))
    return tuple(rules)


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
        output_spool_bytes=_int(pol, "output_spool_bytes", 8 << 20, 0),
        output_spool_days=_int(pol, "output_spool_days", 7, 1),
        output_spool_total_bytes=_int(pol, "output_spool_total_bytes", 512 << 20, 0),
        max_reason_chars=_int(pol, "max_reason_chars", 1000, 1),
        max_command_chars=_int(pol, "max_command_chars", 1500, 16),
        max_preapproved_per_hour=_int(pol, "max_preapproved_per_hour", 120, 1),
        untrusted_paths=tuple(os.path.normpath(p) for p in untrusted),
    )
    if policy.output_spool_bytes > MAX_SPOOL_BYTES:
        raise ConfigError(f"policy.output_spool_bytes must be at most {MAX_SPOOL_BYTES}")
    if policy.output_spool_total_bytes < policy.output_spool_bytes * 2:
        raise ConfigError("policy.output_spool_total_bytes must hold at least one command's two streams")
    callers = _parse_callers(data.get("callers"))
    default_callers = _names("policy.default_callers", pol.get("default_callers", []))
    if default_callers and not callers:
        raise ConfigError("policy.default_callers needs [callers.<name>] tables")
    if set(default_callers) - set(callers):
        raise ConfigError(f"policy.default_callers: unknown callers {sorted(set(default_callers) - set(callers))}")
    gate_review = pol.get("gate_review", "block-allow")
    if gate_review not in REVIEW_MODES:
        raise ConfigError(f"policy.gate_review must be one of {REVIEW_MODES}")
    policy = dataclasses.replace(policy, default_callers=default_callers, gate_review=gate_review,
                                 gate_review_minutes=_int(pol, "gate_review_minutes", 5, 1))

    default_run_as = _str(data.get("defaults", {}), "run_as", "")
    actions = {
        name: _parse_action(name, table, default_run_as)
        for name, table in (data.get("actions") or {}).items()
    }
    _check_reverts(actions)
    for name, a in list(actions.items()):
        given = a.callers
        if a.flow_only:
            if given:
                raise ConfigError(f"action {name}: a flow_only action can't have callers; it runs only inside flows")
            given = () if callers else None
        resolved = _resolve_callers(f"action {name}", given, callers, default_callers)
        if not callers and a.lease_callers:
            raise ConfigError(f"action {name}: lease_callers needs [callers.<name>] tables first")
        if not set(a.lease_callers) <= set(resolved or ()):
            raise ConfigError(f"action {name}: lease_callers must be a subset of callers")
        actions[name] = dataclasses.replace(a, callers=resolved)
    entities = _parse_entities(data.get("entities"))
    flows = {name: _parse_flow(name, t, actions, callers, default_callers, policy, entities)
             for name, t in (data.get("flows") or {}).items()}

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
        callers=_resolve_callers("raw", _names("raw.callers", raw["callers"]) if "callers" in raw else None,
                                 callers, default_callers),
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
        preapproved=_parse_preapproved(data.get("preapproved"), actions, flows, callers, default_callers),
        callers=callers,
        flows=flows,
        entities=entities,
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
        tokens = data.get("caller_tokens", {})
        if not isinstance(tokens, dict) or not all(
                isinstance(v, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", v) for v in tokens.values()):
            raise ConfigError("caller_tokens must map caller names to \"sha256:<64 hex digits>\" "
                              "(approval-broker gen-caller-token prints the line)")
        return Secrets(
            discord_token=_str(data, "discord_token"),
            totp_secret=_str(data, "totp_secret"),
            api_token=_str(data, "api_token", ""),
            caller_tokens={k: v.split(":", 1)[1] for k, v in tokens.items()},
        )
    except ConfigError as e:
        raise ConfigError(f"{path}: {e}") from e
