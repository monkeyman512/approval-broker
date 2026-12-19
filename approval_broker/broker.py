"""Request lifecycle: submit -> pending -> approved/denied/expired -> run -> result.

Everything runs on one asyncio event loop, and each decision makes no awaits
between checking state and changing it, so two decisions cannot race.
"""

from __future__ import annotations

import asyncio
import collections
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Awaitable, Callable, Protocol

from . import executor, selfupdate
from .audit import AuditLog
from .commands import CommandPlan, RequestError, plan_action, plan_raw
from .config import PLACEHOLDER_RE, Config
from .flows import FlowPlan, StepPlan, plan_flow
from .spool import Spool, key_for
from .totp import TotpGuard

log = logging.getLogger(__name__)


class Status(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"
    EXPIRED = "expired"
    ERROR = "error"
    ABORTED = "aborted"  # flows only: stopped by the approver; its failure path ran


TERMINAL = {Status.SUCCEEDED, Status.FAILED, Status.DENIED, Status.EXPIRED, Status.ERROR, Status.ABORTED}


class RateLimited(Exception):
    pass


class Unavailable(Exception):
    pass


class Forbidden(Exception):
    """The caller may not use this action or flow; refused before anyone is asked."""


class DecisionError(Exception):
    """An approve/deny attempt was refused; the message is safe to show the approver."""


@dataclass
class Request:
    id: str
    plan: CommandPlan
    reason: str
    client: str
    created_at: float
    expires_at: float
    status: Status = Status.PENDING
    decided_by: int | None = None
    decided_at: float | None = None
    preapproved_by: str = ""  # name of the [[preapproved]] rule that let it run without a decision
    caller: str = ""  # the [callers] name it came from ("" without a caller model)
    result: executor.ExecResult | None = None
    note: str = ""
    done: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    notify_ref: object = field(default=None, repr=False)

    def view(self) -> dict:
        out = {
            "id": self.id,
            "status": self.status.value,
            "kind": self.plan.kind,
            "action": self.plan.action,
            "params": self.plan.params,
            "argv": list(self.plan.argv),
            "command": self.plan.display,
            "run_as": self.plan.run_as,
            "cwd": self.plan.cwd,
            "timeout_seconds": self.plan.timeout_seconds,
            "fingerprint": self.plan.fingerprint,
            "preapproved": self.preapproved_by or None,
            "caller": self.caller or None,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "note": self.note,
        }
        if self.result:
            out["result"] = self.result.__dict__.copy()
        return out


STEP_WAITING, STEP_RUNNING, STEP_OK, STEP_UNCHANGED, STEP_FAILED, STEP_SKIPPED, STEP_PAUSED = (
    "waiting", "running", "succeeded", "unchanged", "failed", "skipped", "paused")
GATE_POLL_SECONDS = 0.2  # how often a paused flow checks its deadlines (answers wake it at once)


SHOW_LIMIT = 1800  # characters of a step's output a gate carries (Discord shows less; the API all of this)


def shown_output(result: executor.ExecResult | None) -> str:
    """What a gate shows of an earlier step: its standard output as the broker captured it (not the agent's words)."""
    if result is None:
        return "(that step didn't run)"
    text = (result.stdout or "").strip() or "(no output)"
    if len(text) > SHOW_LIMIT:
        text = text[:SHOW_LIMIT].rstrip() + "\n…"
    return text


def _result_view(result: executor.ExecResult | None) -> dict | None:
    return result.__dict__.copy() if result else None


@dataclass
class FlowRun:
    id: str
    plan: FlowPlan
    reason: str
    client: str
    caller: str
    created_at: float
    expires_at: float
    status: Status = Status.PENDING
    decided_by: int | None = None
    decided_at: float | None = None
    preapproved_by: str = ""
    steps: dict[str, dict] = field(default_factory=dict)  # step id -> {"status", "result"}
    failure_steps: list[dict] = field(default_factory=list)  # failure-path steps that ran, in order
    current: str = ""
    failed_step: str = ""
    abort_requested_by: int | None = None
    note: str = ""
    gate: dict | None = None  # the open pause point (see Broker._gate)
    started_at: float | None = None  # when its first step started (after approval)
    finished_at: float | None = None
    version: int = 0  # bumped on every change a long poll should report
    done: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    wake: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    notify_ref: object = field(default=None, repr=False)

    def __post_init__(self) -> None:
        for s in self.plan.steps:
            self.steps.setdefault(s.id, {"status": STEP_WAITING, "result": None})

    def gate_view(self) -> dict | None:
        g = self.gate
        if g is None:
            return None
        return {"id": g["id"], "prompt": g["prompt"], "choices": g["choices"], "on_timeout": g["on_timeout"],
                "deadline": g["deadline"], "phase": g["phase"], "answer": g.get("answer"),
                "review_mode": g.get("review_mode"), "review_deadline": g.get("review_deadline"), "show": g.get("show")}

    def view(self) -> dict:
        return {
            "id": self.id,
            "kind": "flow",
            "status": self.status.value,
            **self.plan.view(),
            "step_status": [{"id": s.id, "status": self.steps[s.id]["status"], "result": _result_view(self.steps[s.id]["result"]),
                             "choice": self.steps[s.id].get("choice"), "chosen_by": self.steps[s.id].get("chosen_by"),
                             "started_at": self.steps[s.id].get("started_at"), "ended_at": self.steps[s.id].get("ended_at")}
                            for s in self.plan.steps],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "gate": self.gate_view(),
            "failure_status": [{"id": f["id"], "summary": f["summary"], "status": f["status"],
                                "result": _result_view(f["result"])} for f in self.failure_steps],
            "current": self.current or None,
            "failed_step": self.failed_step or None,
            "preapproved": self.preapproved_by or None,
            "caller": self.caller or None,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "abort_requested": self.abort_requested_by is not None,
            "note": self.note,
        }


class Notifier(Protocol):
    async def post(self, req: Request) -> None: ...
    async def update(self, req: Request) -> None: ...
    # Optional: async def announce(self, req: Request) -> None  (a pre-approved run, without a notification)
    # Flows: async def post_flow(run), update_flow(run), announce_flow(run); async def notice(text)


Runner = Callable[..., Awaitable[executor.ExecResult]]  # (plan, output_limit, spool=None, spool_limit=0)


class Broker:
    def __init__(
        self,
        cfg: Config,
        guard: TotpGuard,
        notifier: Notifier,
        audit: AuditLog,
        clock: Callable[[], float] = time.time,
        runner: Runner = executor.run,
        update_paths: selfupdate.Paths | None = None,
    ) -> None:
        self.cfg = cfg
        self.guard = guard
        self.notifier = notifier
        self.audit = audit
        self.clock = clock
        self.runner = runner
        self.update_paths = update_paths  # None: don't look for a self-update (tests, a broker without the updater)
        self.requests: dict[str, Request] = {}
        self.flows: dict[str, FlowRun] = {}
        pol = cfg.policy
        self.spool = Spool(cfg.state_dir / "output", pol.output_spool_bytes, pol.output_spool_days,
                           pol.output_spool_total_bytes, clock)
        self._recent: collections.deque[float] = collections.deque()
        self._recent_pre: collections.deque[float] = collections.deque()
        self._tasks: set[asyncio.Task] = set()

    # ----- submission -------------------------------------------------

    def _plan(self, body: dict) -> CommandPlan:
        if not isinstance(body, dict):
            raise RequestError("body must be a JSON object")
        if ("action" in body) == ("argv" in body):
            raise RequestError("give exactly one of 'action' or 'argv'")
        if "action" in body:
            if not isinstance(body["action"], str):
                raise RequestError("action must be a string")
            return plan_action(self.cfg, body["action"], body.get("params") or {})
        return plan_raw(self.cfg, body["argv"])

    def _reason(self, body) -> str:
        reason = body.get("reason") if isinstance(body, dict) else None
        if not isinstance(reason, str) or not reason.strip():
            raise RequestError("a non-empty 'reason' is required")
        if len(reason) > self.cfg.policy.max_reason_chars:
            raise RequestError(f"reason is longer than {self.cfg.policy.max_reason_chars} characters")
        return reason.strip()

    def _check_caller(self, plan: CommandPlan, caller: str) -> None:
        if plan.kind == "raw":
            allowed = self.cfg.raw.callers
        else:
            spec = self.cfg.actions[plan.action]
            if spec.flow_only:
                raise Forbidden(f"{plan.action} only runs as a step of a flow")
            allowed = spec.callers
        if not self.cfg.may_use(caller, allowed):
            raise Forbidden(f"caller {caller or '(none)'} may not use {plan.action or 'free-form commands'}")

    def active_flow(self) -> FlowRun | None:
        """The flow that is waiting, approved or running (one at a time)."""
        return next((f for f in self.flows.values() if f.status not in TERMINAL), None)

    def updating(self) -> str:
        """Why nothing may start now because the broker is about to restart for a self-update ("" if it may)."""
        if self.update_paths is None:
            return ""
        view = selfupdate.in_progress(self.update_paths)
        if not view:
            return ""
        return (f"the broker is updating itself (self-update {view.get('id', '?')}, {view.get('phase') or view.get('status')}),"
                " which restarts it and would end this; approve it again once the update has finished")

    def _lock_conflict(self, plan: CommandPlan) -> str:
        """Why this request can't run now because a flow holds its target, or (for a self-update) because something
        is running that the restart would end ("" if it can)."""
        if plan.kind != "action":
            return ""
        spec = self.cfg.actions[plan.action]
        flow = self.active_flow()
        if spec.is_updater:
            busy = next((r for r in self.requests.values()
                         if r.status in (Status.APPROVED, Status.RUNNING) and not r.preapproved_by), None)
            if busy:
                return (f"request {busy.id} ({busy.plan.action or 'command'}) is {busy.status.value}; "
                        "let it finish before updating the broker")
            if flow is not None and flow.status is not Status.PENDING:
                return f"flow {flow.id} ({flow.plan.flow}) is {flow.status.value}; finish or abort it before updating the broker"
            return ""
        if flow is None or flow.status is Status.PENDING:
            return ""
        target = PLACEHOLDER_RE.sub(lambda m: plan.params[m.group(1)], spec.target)
        if target and target in flow.plan.targets and spec.revert.resolve(plan.params).kind != "none":
            return f"{target} is locked by flow {flow.id} ({flow.plan.flow}) until it finishes"
        return ""

    def _count(self, now: float) -> None:
        while self._recent and self._recent[0] < now - 3600:
            self._recent.popleft()
        if len(self._recent) >= self.cfg.policy.max_requests_per_hour:
            raise RateLimited("too many requests in the last hour")
        pending = sum(1 for r in [*self.requests.values(), *self.flows.values()] if r.status is Status.PENDING)
        if pending >= self.cfg.policy.max_pending:
            raise RateLimited(f"{pending} requests are already waiting for a decision")
        self._recent.append(now)

    def _count_preapproved(self, now: float) -> None:
        while self._recent_pre and self._recent_pre[0] < now - 3600:
            self._recent_pre.popleft()
        if len(self._recent_pre) >= self.cfg.policy.max_preapproved_per_hour:
            raise RateLimited("too many pre-approved requests in the last hour")
        self._recent_pre.append(now)

    async def submit(self, body: dict, client: str, caller: str = "") -> Request:
        reason = self._reason(body)
        plan = self._plan(body)
        try:
            self._check_caller(plan, caller)
        except Forbidden as e:
            self.audit.write("refused_caller", client=client, caller=caller, action=plan.action or "raw", error=str(e))
            raise
        conflict = self._lock_conflict(plan)
        if conflict:
            raise RequestError(conflict)

        now = self.clock()
        self.expire_due()
        rule = next((r for r in self.cfg.preapproved
                     if plan.kind == "action" and r.matches(plan.action, plan.params, "action", caller)), None)
        if rule is not None:
            return self._run_preapproved(plan, reason, client, now, rule, caller)
        self._count(now)

        req = Request(
            id=secrets.token_hex(6),
            plan=plan,
            reason=reason,
            client=client,
            created_at=now,
            expires_at=now + self.cfg.policy.request_ttl_seconds,
            caller=caller,
        )
        self.requests[req.id] = req
        self.audit.write("submitted", request=req.view(), reason=req.reason, client=client, caller=caller)
        try:
            await self.notifier.post(req)
        except Exception as e:  # noqa: BLE001 - any notifier failure means nobody can approve
            log.exception("failed to post request %s", req.id)
            self._finish(req, Status.ERROR, note=f"could not notify approver: {e}")
            raise Unavailable("could not deliver the request to the approver") from e
        return req

    def _run_preapproved(self, plan: CommandPlan, reason: str, client: str, now: float, rule, caller: str = "") -> Request:
        """Exactly this action with exactly these values was approved in advance, in the reviewed config."""
        self._count_preapproved(now)
        req = Request(id=secrets.token_hex(6), plan=plan, reason=reason, client=client, created_at=now,
                      expires_at=now, status=Status.APPROVED, decided_at=now, preapproved_by=rule.name, caller=caller)
        self.requests[req.id] = req
        self.audit.write("submitted", request=req.view(), reason=req.reason, client=client, caller=caller)
        self.audit.write("preapproved", request_id=req.id, rule=rule.name, fingerprint=plan.fingerprint)
        self._spawn(self._execute(req))
        return req

    # ----- lookup -----------------------------------------------------

    def get(self, request_id: str) -> Request | None:
        self.expire_due()
        return self.requests.get(request_id)

    async def wait(self, request_id: str, timeout: float) -> Request | None:
        req = self.get(request_id)
        if req is None or req.status in TERMINAL or timeout <= 0:
            return req
        deadline = min(timeout, max(0.0, req.expires_at - self.clock()) + 1) if req.status is Status.PENDING else timeout
        try:
            await asyncio.wait_for(req.done.wait(), deadline)
        except asyncio.TimeoutError:
            pass
        return self.get(request_id)

    # ----- decisions --------------------------------------------------

    def _decidable(self, request_id: str, user_id: int) -> Request:
        if user_id not in self.cfg.approver_user_ids:
            self.audit.write("unauthorized_decision", request_id=request_id, user_id=user_id)
            raise DecisionError("you are not an approver for this broker")
        self.expire_due()
        req = self.requests.get(request_id)
        if req is None:
            raise DecisionError("unknown request (the broker may have restarted)")
        if req.status is not Status.PENDING:
            raise DecisionError(f"request is already {req.status.value}")
        return req

    def approve(self, request_id: str, user_id: int, code: str) -> str:
        req = self._decidable(request_id, user_id)
        conflict = self.updating() or self._lock_conflict(req.plan)  # a flow may have started since it was asked for
        if conflict:
            raise DecisionError(f"can't run now: {conflict}")
        result = self.guard.verify(code)
        if not result.ok:
            self.audit.write("totp_rejected", request_id=req.id, user_id=user_id, reason=result.reason)
            raise DecisionError(f"not approved: {result.reason}")
        req.status = Status.APPROVED
        req.decided_by = user_id
        req.decided_at = self.clock()
        self.audit.write("approved", request_id=req.id, user_id=user_id, fingerprint=req.plan.fingerprint)
        self._spawn(self._execute(req))
        return f"Approved `{req.id}`; running now."

    def deny(self, request_id: str, user_id: int) -> str:
        req = self._decidable(request_id, user_id)
        req.decided_by = user_id
        req.decided_at = self.clock()
        self._finish(req, Status.DENIED, note="denied by approver")
        return f"Denied `{req.id}`."

    # ----- execution and expiry ---------------------------------------

    def output_limit(self, plan) -> int:
        """Bytes of output (per stream) kept for the requester: the action's own limit, else the policy's."""
        spec = self.cfg.actions.get(plan.action) if plan.kind == "action" else None
        return (spec.output_limit_bytes if spec and spec.output_limit_bytes else None) or self.cfg.policy.output_limit_bytes

    async def _spooled_run(self, plan, key: str, caller: str) -> executor.ExecResult:
        """Run a plan; its full output stays in the spool under `key` when there is more than the inline part."""
        folder = self.spool.open(key, caller)
        extra = {"spool": folder, "spool_limit": self.spool.limit} if folder is not None else {}
        result: executor.ExecResult | None = None
        try:
            result = await self.runner(plan, self.output_limit(plan), **extra)
            return result
        finally:
            if folder is not None:
                self.spool.settle(key, kept=result is not None and result.spooled)

    def _audit_result(self, result: executor.ExecResult) -> dict:
        """What the audit log keeps of a result: at most the policy's inline limit per stream (an action may
        return far more, an export); the full size is recorded, and the full text is in the spool for a while."""
        out = result.__dict__.copy()
        limit = self.cfg.policy.output_limit_bytes
        for name in ("stdout", "stderr"):
            if len(out.get(name) or "") > limit:
                out[name] = out[name][:limit]
                out["audit_trimmed"] = True
        return out

    async def _execute(self, req: Request) -> None:
        req.status = Status.RUNNING
        await self._safe_update(req)
        try:
            result = await self._spooled_run(req.plan, key_for(req.id), req.caller)
        except Exception as e:  # noqa: BLE001
            log.exception("execution of %s crashed", req.id)
            result = executor.ExecResult(None, "", "", False, 0.0, f"broker error: {e}")
        req.result = result
        ok = self.cfg.actions[req.plan.action].ok_exit if req.plan.kind == "action" else (0,)
        status = Status.SUCCEEDED if result.exit_code in ok and not result.error else Status.FAILED
        self._finish(req, status, note=result.error)

    def _finish(self, req: Request, status: Status, note: str = "") -> None:
        req.status = status
        if note:
            req.note = note
        req.done.set()
        audit = {"request_id": req.id, "status": status.value, "note": req.note}
        if req.result:
            audit["result"] = self._audit_result(req.result)
        self.audit.write("finished", **audit)
        if req.preapproved_by:
            rule = next((r for r in self.cfg.preapproved if r.name == req.preapproved_by), None)
            if rule is not None and rule.announce == "silent" and getattr(self.notifier, "announce", None):
                self._spawn(self._safe_announce(req))
        else:
            self._spawn(self._safe_update(req))

    def expire_due(self) -> None:
        now = self.clock()
        for req in self.requests.values():
            if req.status is Status.PENDING and now >= req.expires_at:
                self._finish(req, Status.EXPIRED, note="no decision before the request expired")
        for run in self.flows.values():
            if run.status is Status.PENDING and now >= run.expires_at:
                self._finish_flow(run, Status.EXPIRED, note="no decision before the request expired")
        # Forget finished requests after a day so memory stays bounded.
        for rid in [r.id for r in self.requests.values() if r.status in TERMINAL and now - r.created_at > 86400]:
            del self.requests[rid]
        for fid in [f.id for f in self.flows.values() if f.status in TERMINAL and now - f.created_at > 86400]:
            del self.flows[fid]

    async def expire_loop(self, interval: float = 5.0) -> None:
        while True:
            self.expire_due()
            try:
                self.spool.prune()
            except Exception:  # noqa: BLE001
                log.exception("output spool: pruning failed")
            await asyncio.sleep(interval)

    async def _safe_announce(self, req: Request) -> None:
        try:
            await self.notifier.announce(req)
        except Exception:  # noqa: BLE001 - a lost announcement must never affect the request
            log.exception("failed to announce pre-approved request %s", req.id)

    async def _safe_update(self, req: Request) -> None:
        try:
            await self.notifier.update(req)
        except Exception:  # noqa: BLE001
            log.exception("failed to update notification for %s", req.id)

    # ----- flows ------------------------------------------------------

    async def submit_flow(self, body: dict, client: str, caller: str = "") -> FlowRun:
        reason = self._reason(body)
        name = body.get("flow")
        if not isinstance(name, str):
            raise RequestError("flow must be a string")
        flow = self.cfg.flows.get(name)
        if flow is None:
            raise RequestError(f"unknown flow {name!r}")
        if not self.cfg.may_use(caller, flow.callers):
            self.audit.write("refused_caller", client=client, caller=caller, flow=name)
            raise Forbidden(f"caller {caller or '(none)'} may not use flow {name}")
        plan = plan_flow(self.cfg, name, body.get("params") or {})
        now = self.clock()
        self.expire_due()
        active = self.active_flow()
        if active is not None:
            raise RateLimited(f"one flow at a time: {active.id} ({active.plan.flow}) is {active.status.value}")
        rule = next((r for r in self.cfg.preapproved if r.matches(name, plan.params, "flow", caller)), None)
        if rule is not None:
            self._count_preapproved(now)
            run = FlowRun(secrets.token_hex(6), plan, reason, client, caller, now, now, status=Status.APPROVED,
                          decided_at=now, preapproved_by=rule.name)
            self.flows[run.id] = run
            self.audit.write("flow_submitted", flow=run.view(), reason=reason, client=client, caller=caller)
            self.audit.write("preapproved", flow_id=run.id, rule=rule.name, fingerprint=plan.fingerprint)
            self._spawn(self._execute_flow(run))
            return run
        self._count(now)
        run = FlowRun(secrets.token_hex(6), plan, reason, client, caller, now, now + self.cfg.policy.request_ttl_seconds)
        self.flows[run.id] = run
        self.audit.write("flow_submitted", flow=run.view(), reason=reason, client=client, caller=caller)
        try:
            await self.notifier.post_flow(run)
        except Exception as e:  # noqa: BLE001 - nobody can approve it
            log.exception("failed to post flow %s", run.id)
            self._finish_flow(run, Status.ERROR, note=f"could not notify approver: {e}")
            raise Unavailable("could not deliver the request to the approver") from e
        return run

    def get_flow(self, flow_id: str) -> FlowRun | None:
        self.expire_due()
        return self.flows.get(flow_id)

    async def wait_flow(self, flow_id: str, timeout: float) -> FlowRun | None:
        """Returns when the flow finishes, changes step, or the timeout passes (long poll)."""
        run = self.get_flow(flow_id)
        if run is None or run.status in TERMINAL or timeout <= 0:
            return run
        before = (run.status, run.current, len(run.failure_steps), run.version)
        deadline = self.clock() + timeout
        while self.clock() < deadline and (run.status, run.current, len(run.failure_steps), run.version) == before \
                and run.status not in TERMINAL:
            try:
                await asyncio.wait_for(run.done.wait(), min(1.0, max(0.0, deadline - self.clock())))
            except asyncio.TimeoutError:
                pass
            self.expire_due()
        return run

    def _flow_decidable(self, flow_id: str, user_id: int) -> FlowRun:
        if user_id not in self.cfg.approver_user_ids:
            self.audit.write("unauthorized_decision", flow_id=flow_id, user_id=user_id)
            raise DecisionError("you are not an approver for this broker")
        self.expire_due()
        run = self.flows.get(flow_id)
        if run is None:
            raise DecisionError("unknown flow (the broker may have restarted)")
        if run.status is not Status.PENDING:
            raise DecisionError(f"flow is already {run.status.value}")
        return run

    def approve_flow(self, flow_id: str, user_id: int, code: str) -> str:
        run = self._flow_decidable(flow_id, user_id)
        if busy := self.updating():
            raise DecisionError(f"can't run now: {busy}")
        result = self.guard.verify(code)
        if not result.ok:
            self.audit.write("totp_rejected", flow_id=run.id, user_id=user_id, reason=result.reason)
            raise DecisionError(f"not approved: {result.reason}")
        run.status = Status.APPROVED
        run.decided_by = user_id
        run.decided_at = self.clock()
        self.audit.write("flow_approved", flow_id=run.id, user_id=user_id, fingerprint=run.plan.fingerprint)
        self._journal(run)
        self._spawn(self._execute_flow(run))
        return f"Approved flow `{run.id}`. Its progress and result are on the flow's message, not in this reply."

    def deny_flow(self, flow_id: str, user_id: int) -> str:
        run = self._flow_decidable(flow_id, user_id)
        run.decided_by = user_id
        run.decided_at = self.clock()
        self._finish_flow(run, Status.DENIED, note="denied by approver")
        return f"Denied flow `{run.id}`."

    def abort_flow(self, flow_id: str, user_id: int) -> str:
        """Stop after the running step (killing a step midway, an apt run say, is worse), then take the
        failure path. Needs no code: stopping should always be easier than starting."""
        if user_id not in self.cfg.approver_user_ids:
            self.audit.write("unauthorized_decision", flow_id=flow_id, user_id=user_id)
            raise DecisionError("you are not an approver for this broker")
        run = self.flows.get(flow_id)
        if run is None:
            raise DecisionError("unknown flow (the broker may have restarted)")
        if run.status not in (Status.APPROVED, Status.RUNNING):
            raise DecisionError(f"flow is {run.status.value}; nothing to abort")
        if run.abort_requested_by is not None:
            return f"Abort of `{run.id}` is already under way."
        run.abort_requested_by = user_id
        self.audit.write("flow_abort_requested", flow_id=run.id, user_id=user_id, step=run.current)
        self._bump(run)
        self._spawn(self._safe_flow_update(run))
        if run.gate is not None:
            return f"Aborting `{run.id}`: it stops waiting at {run.gate['id']}, then the failure path runs."
        return f"Aborting `{run.id}`: the running step finishes first, then the failure path runs."

    # ----- pause points (gates) ----------------------------------------

    def _bump(self, run: FlowRun) -> None:
        run.version += 1
        run.wake.set()

    def _open_gate(self, run: FlowRun, gate_id: str) -> tuple[dict, StepPlan]:
        if run.status is not Status.RUNNING or run.gate is None:
            raise RequestError(f"flow {run.id} isn't waiting for an answer")
        if run.gate["id"] != gate_id:
            raise RequestError(f"flow {run.id} is waiting at {run.gate['id']}, not {gate_id}")
        step = next(s for s in run.plan.steps if s.id == gate_id)
        return run.gate, step

    def answer_gate(self, flow_id: str, gate_id: str, choice: str, reason: str, caller: str = "") -> FlowRun:
        """Claude's answer. Its choice's review mode decides whether it waits for the approver."""
        run = self.flows.get(flow_id)
        if run is None or (self.cfg.callers and run.caller != caller):
            raise RequestError("unknown flow")
        g, step = self._open_gate(run, gate_id)
        if g["phase"] != "waiting":
            raise RequestError(f"{gate_id} already has an answer ({g['phase']})")
        if choice not in step.gate.choices:
            raise RequestError(f"choice must be one of {list(step.gate.choices)}")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > self.cfg.policy.max_reason_chars:
            raise RequestError("a non-empty 'reason' (what you found) is required")
        now = self.clock()
        mode = step.gate.review[choice]
        g["answer"] = {"choice": choice, "reason": reason.strip(), "by": caller or "agent", "at": now}
        self.audit.write("gate_answered", flow_id=run.id, gate=gate_id, choice=choice, reason=reason.strip(),
                         caller=caller, review=mode)
        if mode == "none":
            g.update(phase="answered", chosen=choice, chosen_by="agent")
        else:
            g.update(phase="review", review_mode=mode, review_deadline=now + step.gate.review_seconds)
        self._bump(run)
        self._spawn(self._safe_flow_update(run))
        return run

    def choose_gate(self, flow_id: str, gate_id: str, choice: str, user_id: int) -> str:
        """The approver answers (or overrides an answer under review): every choice was in the approved plan."""
        if user_id not in self.cfg.approver_user_ids:
            self.audit.write("unauthorized_decision", flow_id=flow_id, user_id=user_id)
            raise DecisionError("you are not an approver for this broker")
        run = self.flows.get(flow_id)
        if run is None:
            raise DecisionError("unknown flow (the broker may have restarted)")
        try:
            g, step = self._open_gate(run, gate_id)
        except RequestError as e:
            raise DecisionError(str(e)) from None
        if g["phase"] == "answered" or choice not in step.gate.choices:
            raise DecisionError("that gate is already settled" if g["phase"] == "answered" else "not one of its choices")
        g.update(phase="answered", chosen=choice, chosen_by="approver")
        self.audit.write("gate_chosen", flow_id=run.id, gate=gate_id, choice=choice, user_id=user_id)
        self._bump(run)
        return f"`{run.id}`: {gate_id} → {choice}."

    def review_gate(self, flow_id: str, gate_id: str, allow: bool, user_id: int) -> str:
        """Allow or deny Claude's answer under review. A denied answer takes the gate's on_timeout choice."""
        if user_id not in self.cfg.approver_user_ids:
            self.audit.write("unauthorized_decision", flow_id=flow_id, user_id=user_id)
            raise DecisionError("you are not an approver for this broker")
        run = self.flows.get(flow_id)
        if run is None:
            raise DecisionError("unknown flow (the broker may have restarted)")
        try:
            g, step = self._open_gate(run, gate_id)
        except RequestError as e:
            raise DecisionError(str(e)) from None
        if g["phase"] != "review":
            raise DecisionError("there is no answer waiting for review")
        ans = g["answer"]["choice"]
        if allow:
            g.update(phase="answered", chosen=ans, chosen_by="agent, allowed by the approver")
        else:
            g.update(phase="answered", chosen=step.gate.on_timeout, chosen_by=f"approver denied the agent's {ans}")
        self.audit.write("gate_reviewed", flow_id=run.id, gate=gate_id, answer=ans, allowed=allow, user_id=user_id)
        self._bump(run)
        return f"`{run.id}`: {gate_id}: {'allowed' if allow else 'denied'} {ans}" + (
            "" if allow else f"; taking {step.gate.on_timeout}")

    async def _gate(self, run: FlowRun, step: StepPlan) -> str | None:
        """Wait at a pause point. Returns the choice taken, or None if the flow was aborted meanwhile."""
        g_spec = step.gate
        now = self.clock()
        run.gate = {"id": step.id, "prompt": g_spec.prompt, "choices": list(g_spec.choices),
                    "on_timeout": g_spec.on_timeout, "deadline": now + g_spec.timeout_seconds, "phase": "waiting",
                    "answer": None}
        if g_spec.show:
            run.gate["show"] = {"step": g_spec.show, "text": shown_output(run.steps.get(g_spec.show, {}).get("result"))}
        run.current = step.id
        run.steps[step.id]["status"] = STEP_PAUSED
        run.steps[step.id]["started_at"] = now
        self.audit.write("gate_waiting", flow_id=run.id, gate=step.id, choices=list(g_spec.choices),
                         on_timeout=g_spec.on_timeout, deadline=run.gate["deadline"])
        self._journal(run)
        self._bump(run)
        await self._safe_flow_update(run)
        while True:
            g = run.gate
            if run.abort_requested_by is not None:
                return None
            now = self.clock()
            if g["phase"] == "answered":
                choice, by = g["chosen"], g["chosen_by"]
                break
            if g["phase"] == "waiting" and now >= g["deadline"]:
                choice, by = g_spec.on_timeout, "timeout (no answer)"
                break
            if g["phase"] == "review" and now >= g["review_deadline"]:
                ans = g["answer"]["choice"]
                if g["review_mode"] == "block-allow":
                    choice, by = ans, "agent (no objection in time)"
                else:
                    choice, by = g_spec.on_timeout, f"the agent's {ans} wasn't allowed in time"
                break
            run.wake.clear()
            try:
                await asyncio.wait_for(run.wake.wait(), GATE_POLL_SECONDS)
            except asyncio.TimeoutError:
                pass
        state = run.steps[step.id]
        state.update(status=STEP_OK, choice=choice, chosen_by=by, ended_at=self.clock())
        if g.get("answer"):
            state["answer"] = g["answer"]
        self.audit.write("gate_closed", flow_id=run.id, gate=step.id, choice=choice, by=by)
        run.gate = None
        run.current = ""
        self._bump(run)
        return choice

    def _step_ok(self, step: StepPlan, result: executor.ExecResult) -> bool:
        return not result.error and result.exit_code is not None and (
            result.exit_code in step.ok_exit or result.exit_code == step.unchanged_exit)

    async def _run_step(self, run: FlowRun, step_id: str, plan: CommandPlan, failure: bool = False) -> executor.ExecResult:
        try:
            return await self._spooled_run(plan, key_for(run.id, step_id, failure), run.caller)
        except Exception as e:  # noqa: BLE001
            log.exception("step %s of flow %s crashed", step_id, run.id)
            return executor.ExecResult(None, "", "", False, 0.0, f"broker error: {e}")

    async def _execute_flow(self, run: FlowRun) -> None:
        run.status = Status.RUNNING
        run.started_at = self.clock()
        deadline = run.started_at + run.plan.timeout_seconds  # time spent waiting at gates is added back
        changed: list[StepPlan] = []  # steps that succeeded and changed something, in order
        stop = ""
        for step in run.plan.steps:
            if run.abort_requested_by is not None:
                stop = "aborted by the approver"
                break
            if self.clock() >= deadline:
                stop = f"the flow's time limit ({run.plan.timeout_seconds // 60} min) passed"
                break
            state = run.steps[step.id]
            skip = False
            if step.when_step:
                prior = run.steps[step.when_step]
                code = prior["result"].exit_code if prior["result"] else None
                skip = prior["status"] not in (STEP_OK, STEP_UNCHANGED) or code not in step.when_exit
            elif step.when_gate:
                skip = run.steps[step.when_gate].get("choice") not in step.when_choice
            if skip:
                state["status"] = STEP_SKIPPED
                self.audit.write("flow_step", flow_id=run.id, step=step.id, status=STEP_SKIPPED)
                continue
            if step.gate is not None:
                paused = self.clock()
                choice = await self._gate(run, step)
                deadline += self.clock() - paused
                if choice is None:
                    stop = "aborted by the approver"
                    break
                await self._safe_flow_update(run)
                continue
            run.current = step.id
            state["status"] = STEP_RUNNING
            state["started_at"] = self.clock()
            self._journal(run)
            await self._safe_flow_update(run)
            result = await self._run_step(run, step.id, step.plan)
            state["result"] = result
            state["ended_at"] = self.clock()
            if self._step_ok(step, result):
                state["status"] = STEP_UNCHANGED if result.exit_code == step.unchanged_exit else STEP_OK
                if state["status"] == STEP_OK:
                    changed.append(step)
            else:
                state["status"] = STEP_FAILED
                run.failed_step = step.id
                stop = f"step {step.id} failed" + (f": {result.error}" if result.error else f" (exit {result.exit_code})")
            self.audit.write("flow_step", flow_id=run.id, step=step.id, status=state["status"],
                             fingerprint=step.plan.fingerprint, result=self._audit_result(result))
            run.current = ""
            if stop:
                break
        if not stop:
            self._finish_flow(run, Status.SUCCEEDED)
            return
        aborted = run.abort_requested_by is not None and stop.startswith("aborted")
        await self._failure_path(run, changed)
        self._finish_flow(run, Status.ABORTED if aborted else Status.FAILED, note=stop)

    async def _failure_path(self, run: FlowRun, changed: list[StepPlan]) -> None:
        """Explicit on_failure steps in order, or the reverts of the steps that changed something, newest
        first. Best effort: a failing failure step doesn't stop the others, except that reverting stops at a
        step that can't be reverted."""
        todo: list[tuple[str, str, CommandPlan | None, str]] = []  # (id, summary, plan, why not run)
        failed = next((s for s in run.plan.steps if s.id == run.failed_step), None)
        if failed is not None and failed.on_failure:
            # The failed step's own handlers first (e.g. roll back only the machine whose step failed).
            todo += [(h.id, f"{h.summary()}  (because {failed.id} failed)", h.plan, "") for h in failed.on_failure]
        if run.plan.revert_on_failure and failed is not None and failed.revert.kind in ("irreversible", "own"):
            # It may have changed things before it failed (a half-done upgrade). Undoing earlier steps could
            # remove the very restore point taken for it, so nothing is reverted.
            todo.append((f"revert-{failed.id}", f"revert {failed.id}", None,
                         f"{failed.action} failed and can't be reverted ({failed.revert.kind}); it may have changed "
                         "things before failing, so nothing earlier is undone and any restore point is kept"))
        elif run.plan.revert_on_failure:
            for step in reversed(changed):
                kind = step.revert.kind
                if kind in ("none", "transient"):
                    continue
                if kind == "inverse":
                    todo.append((f"revert-{step.id}", f"revert {step.id}: {step.revert_plan.display}", step.revert_plan, ""))
                    continue
                todo.append((f"revert-{step.id}", f"revert {step.id}", None,
                             f"{step.action} can't be reverted ({kind}); stopped reverting here"
                             + ("; a restore point was taken earlier in this flow" if kind == "irreversible" else "")))
                break
        else:
            todo += [(s.id, s.summary(), s.plan, "") for s in run.plan.on_failure]
        for sid, summary, plan, why_not in todo:
            entry = {"id": sid, "summary": summary, "status": STEP_RUNNING, "result": None}
            run.failure_steps.append(entry)
            if plan is None:
                entry["status"] = STEP_SKIPPED
                entry["note"] = why_not
                self.audit.write("flow_failure_step", flow_id=run.id, step=sid, status=STEP_SKIPPED, note=why_not)
                break
            run.current = sid
            entry["started_at"] = self.clock()
            self._journal(run)
            await self._safe_flow_update(run)
            result = await self._run_step(run, sid, plan, failure=True)
            entry["result"] = result
            entry["ended_at"] = self.clock()
            entry["status"] = STEP_OK if not result.error and result.exit_code == 0 else STEP_FAILED
            self.audit.write("flow_failure_step", flow_id=run.id, step=sid, status=entry["status"],
                             fingerprint=plan.fingerprint, result=self._audit_result(result))
            run.current = ""

    def _finish_flow(self, run: FlowRun, status: Status, note: str = "") -> None:
        run.status = status
        if run.started_at is not None:
            run.finished_at = self.clock()
        if note:
            run.note = note
        run.current = ""
        run.done.set()
        self.audit.write("flow_finished", flow_id=run.id, status=status.value, note=run.note,
                         failed_step=run.failed_step or None)
        self._unjournal(run)
        if run.preapproved_by:
            rule = next((r for r in self.cfg.preapproved if r.name == run.preapproved_by), None)
            if rule is not None and rule.announce == "silent" and getattr(self.notifier, "announce_flow", None):
                self._spawn(self._safe_call(self.notifier.announce_flow, run))
        else:
            self._spawn(self._safe_flow_update(run))

    # A small journal so a crash or restart mid-flow is reported, never silently forgotten. Nothing is
    # resumed: running the rest, or the failure path, is a new decision.

    def _journal_path(self, run_id: str):
        return self.cfg.state_dir / "flows" / f"{run_id}.json"

    def _journal(self, run: FlowRun) -> None:
        if run.preapproved_by:
            return  # read-only steps only: nothing to report after a crash
        try:
            path = self._journal_path(run.id)
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            data = {"id": run.id, "flow": run.plan.flow, "params": run.plan.params, "status": run.status.value,
                    "current": run.current, "steps": {k: v["status"] for k, v in run.steps.items()},
                    "gate": {"id": run.gate["id"], "phase": run.gate["phase"]} if run.gate else None,
                    "failure_steps": [{"id": f["id"], "status": f["status"]} for f in run.failure_steps],
                    "revert_on_failure": run.plan.revert_on_failure,
                    "on_failure": [s.summary() for s in run.plan.on_failure]}
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            os.replace(tmp, path)
        except OSError:
            log.exception("could not journal flow %s", run.id)

    def _unjournal(self, run: FlowRun) -> None:
        try:
            self._journal_path(run.id).unlink(missing_ok=True)
        except OSError:
            log.exception("could not remove the journal of flow %s", run.id)

    def recover_interrupted(self) -> list[str]:
        """At startup: flows that were running when the broker stopped. Returns a report line for each."""
        reports = []
        for path in sorted((self.cfg.state_dir / "flows").glob("*.json")):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                data = {"id": path.stem}
            done = [k for k, v in (data.get("steps") or {}).items() if v in (STEP_OK, STEP_UNCHANGED)]
            pending = [k for k, v in (data.get("steps") or {}).items() if v in (STEP_WAITING, STEP_RUNNING, STEP_PAUSED)]
            failure = "revert the completed steps" if data.get("revert_on_failure") else (
                "; ".join(data.get("on_failure") or []) or "none")
            where = (f"while waiting for an answer at {data['gate']['id']}" if data.get("gate")
                     else f"during step {data.get('current') or '?'}")
            report = (f"Flow {data.get('id')} ({data.get('flow', '?')} {data.get('params', {})}) was interrupted when "
                      f"the broker stopped, {where}. Finished: {', '.join(done) or 'none'}. "
                      f"Not finished: {', '.join(pending) or 'none'}. Its failure path ({failure}) did not run; "
                      "nothing is resumed automatically.")
            self.audit.write("flow_interrupted", flow_id=data.get("id"), journal=data)
            reports.append(report)
            try:
                path.unlink()
            except OSError:
                log.exception("could not remove %s", path)
        return reports

    async def _safe_flow_update(self, run: FlowRun) -> None:
        if getattr(self.notifier, "update_flow", None) and not run.preapproved_by:
            await self._safe_call(self.notifier.update_flow, run)

    async def _safe_call(self, fn, *args) -> None:
        try:
            await fn(*args)
        except Exception:  # noqa: BLE001 - notifications never affect what runs
            log.exception("notification failed")

    def _spawn(self, coro) -> None:
        try:
            task = asyncio.get_running_loop().create_task(coro)
        except RuntimeError:
            coro.close()
            return
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def drain(self) -> None:
        """Wait for background tasks (used by tests and shutdown)."""
        while pending := [t for t in self._tasks if not t.done()]:
            await asyncio.gather(*pending, return_exceptions=True)
