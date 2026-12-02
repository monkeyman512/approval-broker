"""Request lifecycle: submit -> pending -> approved/denied/expired -> run -> result.

Everything runs on one asyncio event loop, and each decision makes no awaits
between checking state and changing it, so two decisions cannot race.
"""

from __future__ import annotations

import asyncio
import collections
import logging
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Awaitable, Callable, Protocol

from . import executor
from .audit import AuditLog
from .commands import CommandPlan, RequestError, plan_action, plan_raw
from .config import Config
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


TERMINAL = {Status.SUCCEEDED, Status.FAILED, Status.DENIED, Status.EXPIRED, Status.ERROR}


class RateLimited(Exception):
    pass


class Unavailable(Exception):
    pass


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
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "note": self.note,
        }
        if self.result:
            out["result"] = self.result.__dict__.copy()
        return out


class Notifier(Protocol):
    async def post(self, req: Request) -> None: ...
    async def update(self, req: Request) -> None: ...
    # Optional: async def announce(self, req: Request) -> None  (a pre-approved run, without a notification)


Runner = Callable[[CommandPlan, int], Awaitable[executor.ExecResult]]


class Broker:
    def __init__(
        self,
        cfg: Config,
        guard: TotpGuard,
        notifier: Notifier,
        audit: AuditLog,
        clock: Callable[[], float] = time.time,
        runner: Runner = executor.run,
    ) -> None:
        self.cfg = cfg
        self.guard = guard
        self.notifier = notifier
        self.audit = audit
        self.clock = clock
        self.runner = runner
        self.requests: dict[str, Request] = {}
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

    async def submit(self, body: dict, client: str) -> Request:
        reason = body.get("reason") if isinstance(body, dict) else None
        if not isinstance(reason, str) or not reason.strip():
            raise RequestError("a non-empty 'reason' is required")
        if len(reason) > self.cfg.policy.max_reason_chars:
            raise RequestError(f"reason is longer than {self.cfg.policy.max_reason_chars} characters")
        plan = self._plan(body)

        now = self.clock()
        self.expire_due()
        rule = next((r for r in self.cfg.preapproved if plan.kind == "action" and r.matches(plan.action, plan.params)), None)
        if rule is not None:
            return self._run_preapproved(plan, reason.strip(), client, now, rule)
        while self._recent and self._recent[0] < now - 3600:
            self._recent.popleft()
        if len(self._recent) >= self.cfg.policy.max_requests_per_hour:
            raise RateLimited("too many requests in the last hour")
        pending = sum(1 for r in self.requests.values() if r.status is Status.PENDING)
        if pending >= self.cfg.policy.max_pending:
            raise RateLimited(f"{pending} requests are already waiting for a decision")
        self._recent.append(now)

        req = Request(
            id=secrets.token_hex(6),
            plan=plan,
            reason=reason.strip(),
            client=client,
            created_at=now,
            expires_at=now + self.cfg.policy.request_ttl_seconds,
        )
        self.requests[req.id] = req
        self.audit.write("submitted", request=req.view(), reason=req.reason, client=client)
        try:
            await self.notifier.post(req)
        except Exception as e:  # noqa: BLE001 - any notifier failure means nobody can approve
            log.exception("failed to post request %s", req.id)
            self._finish(req, Status.ERROR, note=f"could not notify approver: {e}")
            raise Unavailable("could not deliver the request to the approver") from e
        return req

    def _run_preapproved(self, plan: CommandPlan, reason: str, client: str, now: float, rule) -> Request:
        """Exactly this action with exactly these values was approved in advance, in the reviewed config."""
        while self._recent_pre and self._recent_pre[0] < now - 3600:
            self._recent_pre.popleft()
        if len(self._recent_pre) >= self.cfg.policy.max_preapproved_per_hour:
            raise RateLimited("too many pre-approved requests in the last hour")
        self._recent_pre.append(now)
        req = Request(id=secrets.token_hex(6), plan=plan, reason=reason, client=client, created_at=now,
                      expires_at=now, status=Status.APPROVED, decided_at=now, preapproved_by=rule.name)
        self.requests[req.id] = req
        self.audit.write("submitted", request=req.view(), reason=req.reason, client=client)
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

    async def _execute(self, req: Request) -> None:
        req.status = Status.RUNNING
        await self._safe_update(req)
        try:
            result = await self.runner(req.plan, self.cfg.policy.output_limit_bytes)
        except Exception as e:  # noqa: BLE001
            log.exception("execution of %s crashed", req.id)
            result = executor.ExecResult(None, "", "", False, 0.0, f"broker error: {e}")
        req.result = result
        status = Status.SUCCEEDED if result.exit_code == 0 and not result.error else Status.FAILED
        self._finish(req, status, note=result.error)

    def _finish(self, req: Request, status: Status, note: str = "") -> None:
        req.status = status
        if note:
            req.note = note
        req.done.set()
        audit = {"request_id": req.id, "status": status.value, "note": req.note}
        if req.result:
            audit["result"] = req.result.__dict__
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
        # Forget finished requests after a day so memory stays bounded.
        for rid in [r.id for r in self.requests.values() if r.status in TERMINAL and now - r.created_at > 86400]:
            del self.requests[rid]

    async def expire_loop(self, interval: float = 5.0) -> None:
        while True:
            self.expire_due()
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
