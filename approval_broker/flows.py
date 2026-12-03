"""Plan a flow: every step, condition and failure path rendered to exact commands before approval.

Like a single request, the plan built here is what the approver sees, what the fingerprint covers and
what runs. Step parameters come only from the flow's parameters and literals in the reviewed config;
one step's output never becomes another step's argument.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .commands import MAX_PARAM_CHARS, CommandPlan, RequestError, plan_action
from .config import PLACEHOLDER_RE, ActionSpec, Config, FlowStepSpec, Revert, restore_point_problems


@dataclass(frozen=True)
class StepPlan:
    id: str
    action: str
    params: dict[str, str]
    plan: CommandPlan
    ok_exit: tuple[int, ...]
    when_step: str
    when_exit: tuple[int, ...]
    revert: Revert
    revert_plan: CommandPlan | None  # the inverse, ready to run, when revert.kind == "inverse"
    target: str
    unchanged_exit: int | None

    def summary(self) -> str:
        return f"{self.action} " + " ".join(f"{k}={v}" for k, v in self.params.items())

    def digest(self) -> dict:
        return {"id": self.id, "fp": self.plan.fingerprint, "ok": self.ok_exit, "when": [self.when_step, self.when_exit],
                "revert": self.revert_plan.fingerprint if self.revert_plan else self.revert.kind}


@dataclass(frozen=True)
class FlowPlan:
    flow: str
    description: str
    params: dict[str, str]
    steps: tuple[StepPlan, ...]
    on_failure: tuple[StepPlan, ...]
    revert_on_failure: bool
    timeout_seconds: int
    irreversible_ok: str

    @property
    def targets(self) -> tuple[str, ...]:
        """What this flow locks while it runs: the targets of steps that change something (read-only steps
        lock nothing, so a pre-approved sweep never holds up real work)."""
        return tuple(sorted({s.target for s in self.steps + self.on_failure if s.target and s.revert.kind != "none"}))

    @property
    def fingerprint(self) -> str:
        blob = json.dumps({
            "flow": self.flow, "params": self.params, "steps": [s.digest() for s in self.steps],
            "on_failure": [s.digest() for s in self.on_failure], "revert": self.revert_on_failure,
            "timeout": self.timeout_seconds,
        }, sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()[:16]

    def view(self) -> dict:
        def step(s: StepPlan) -> dict:
            return {"id": s.id, "action": s.action, "params": s.params, "command": s.plan.display,
                    "ok_exit": list(s.ok_exit), "when": {"step": s.when_step, "exit": list(s.when_exit)} if s.when_step else None,
                    "revert": s.revert.kind, "revert_command": s.revert_plan.display if s.revert_plan else None,
                    "target": s.target}
        return {"flow": self.flow, "params": self.params, "steps": [step(s) for s in self.steps],
                "on_failure": "revert" if self.revert_on_failure else [step(s) for s in self.on_failure],
                "timeout_seconds": self.timeout_seconds, "targets": list(self.targets),
                "irreversible_ok": self.irreversible_ok or None, "fingerprint": self.fingerprint}


def _render(template: str, values: dict[str, str]) -> str:
    return PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], template)


def _plan_step(cfg: Config, s: FlowStepSpec, values: dict[str, str]) -> StepPlan:
    spec: ActionSpec = cfg.actions[s.action]
    params = {k: _render(v, values) for k, v in s.params.items()}
    try:
        plan = plan_action(cfg, s.action, params)
    except RequestError as e:
        raise RequestError(f"step {s.id}: {e}") from None
    revert = spec.revert.resolve(params)
    revert_plan = None
    if revert.kind == "inverse":
        try:
            revert_plan = plan_action(cfg, revert.action, {k: _render(v, params) for k, v in revert.params.items()})
        except RequestError as e:
            raise RequestError(f"step {s.id}: its revert: {e}") from None
    return StepPlan(s.id, s.action, params, plan, s.ok_exit, s.when_step, s.when_exit, revert, revert_plan,
                    _render(spec.target, params), spec.unchanged_exit)


def plan_flow(cfg: Config, name: str, params: dict) -> FlowPlan:
    flow = cfg.flows.get(name)
    if flow is None:
        raise RequestError(f"unknown flow {name!r}")
    if not isinstance(params, dict) or not all(isinstance(k, str) for k in params):
        raise RequestError("params must be an object of strings")
    extra, missing = set(params) - set(flow.params), set(flow.params) - set(params)
    if extra or missing:
        raise RequestError(f"flow {name}: missing params {sorted(missing)}, unexpected params {sorted(extra)}")
    values: dict[str, str] = {}
    for pname, pspec in flow.params.items():
        value = params[pname]
        if not isinstance(value, str) or len(value) > MAX_PARAM_CHARS or "\x00" in value:
            raise RequestError(f"param {pname} must be a string of at most {MAX_PARAM_CHARS} characters")
        if not pspec.pattern.fullmatch(value):
            raise RequestError(f"param {pname}={value!r} does not match {pspec.pattern.pattern}")
        values[pname] = value
    steps = tuple(_plan_step(cfg, s, values) for s in flow.steps)
    failure = tuple(_plan_step(cfg, s, values) for s in flow.on_failure)
    if not flow.irreversible_ok:
        # Now every revert is known, including per-value ones the config check couldn't see.
        problems = restore_point_problems([(s.id, cfg.actions[s.action], s.target, s.revert) for s in steps])
        if problems:
            raise RequestError(f"flow {name}: {problems[0]}")
    return FlowPlan(name, flow.description, values, steps, failure, flow.revert_on_failure, flow.timeout_seconds,
                    flow.irreversible_ok)
