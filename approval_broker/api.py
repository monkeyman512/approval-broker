"""HTTP API used by the request-elevated client.

Nothing here can approve anything: approvals only come from Discord with a
TOTP code. Who may *ask* is decided here:

- Without [callers] (as before v0.4): any client that reaches the port, with the
  optional shared bearer token.
- With [callers]: a request must come from a caller's address and, if it requires
  one, carry that caller's own token. Each caller sees and may use only what the
  config grants it. Loopback (the broker host itself) may only read the full
  action list, which is what the self-updater's health check does.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json

from aiohttp import web

from . import selfupdate
from .broker import Broker, Forbidden, RateLimited, Unavailable
from .commands import RequestError

LOCAL = "@local"  # loopback: the full action list, nothing else

MAX_WAIT_SECONDS = 55
# On stop, wait this long for in-flight requests. Long-polls last up to MAX_WAIT_SECONDS, and
# aiohttp's default (60s) outlasts systemd's TimeoutStopSec, so every restart with a waiting
# client ended in SIGKILL. Clients retry or report the broker as unavailable.
SHUTDOWN_GRACE_SECONDS = 3


def _error(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


def make_runner(app: web.Application) -> web.AppRunner:
    return web.AppRunner(app, shutdown_timeout=SHUTDOWN_GRACE_SECONDS)


def _norm(address: str | None) -> str:
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return address or ""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def create_app(broker: Broker, api_token: str = "", update_paths: selfupdate.Paths | None = None,
               caller_tokens: dict[str, str] | None = None) -> web.Application:
    paths = update_paths or selfupdate.DEFAULT_PATHS
    tokens = caller_tokens or {}
    callers = broker.cfg.callers if broker is not None else {}
    by_address = {a: c for c in callers.values() for a in c.addresses}

    @web.middleware
    async def auth(request: web.Request, handler):
        header = request.headers.get("Authorization", "")
        if not callers:
            if api_token and not hmac.compare_digest(header.encode(), f"Bearer {api_token}".encode()):
                return _error(401, "missing or wrong API token")
            request["caller"] = ""
            return await handler(request)
        remote = _norm(request.remote)
        caller = by_address.get(remote)
        if caller is None:
            if _is_loopback(remote) and request.method == "GET" and request.path == "/v1/actions":
                request["caller"] = LOCAL
                return await handler(request)
            broker.audit.write("refused_caller", client=remote, path=request.path, error="unknown address")
            return _error(403, f"{remote} isn't a known caller")
        presented = header[len("Bearer "):] if header.startswith("Bearer ") else ""
        expected = tokens.get(caller.name, "")
        if presented or caller.require_token:
            digest = hashlib.sha256(presented.encode()).hexdigest()
            if not (presented and expected and hmac.compare_digest(digest, expected)):
                broker.audit.write("refused_caller", client=remote, caller=caller.name, path=request.path,
                                   error="missing or wrong token")
                return _error(401, f"missing or wrong token for caller {caller.name}")
        request["caller"] = caller.name
        return await handler(request)

    def visible(caller: str, allowed) -> bool:
        return caller == LOCAL or broker.cfg.may_use(caller, allowed)

    async def list_actions(request: web.Request) -> web.Response:
        cfg = broker.cfg
        caller = request["caller"]
        actions = [
            {
                "name": a.name,
                "description": a.description,
                "argv": list(a.argv),
                "params": {p.name: {"pattern": p.pattern.pattern, "description": p.description} for p in a.params.values()},
                "run_as": a.run_as,
                "timeout_seconds": a.timeout_seconds,
                "revert": a.revert.describe(),
                "target": a.target or None,
                "flow_only": a.flow_only,
            }
            # Without [callers] (caller "") and on loopback, list everything, flow_only actions included
            # (marked): the self-updater's health check compares this list with every action in the config.
            # Asking for a flow_only action on its own is refused either way.
            for a in cfg.actions.values()
            if caller in ("", LOCAL) or (not a.flow_only and visible(caller, a.callers))
        ]
        flows = [
            {
                "name": f.name,
                "description": f.description,
                "params": {p.name: {"pattern": p.pattern.pattern, "description": p.description} for p in f.params.values()},
                "steps": [{"id": s.id, "action": s.action, "params": s.params,
                           "when": ({"step": s.when_step, "exit": list(s.when_exit)} if s.when_step else
                                    {"gate": s.when_gate, "choice": list(s.when_choice)} if s.when_gate else None),
                           "on_failure": [{"id": h.id, "action": h.action, "params": h.params} for h in s.on_failure],
                           "gate": ({"prompt": s.gate.prompt, "choices": list(s.gate.choices), "on_timeout": s.gate.on_timeout,
                                     "timeout_seconds": s.gate.timeout_seconds, "review": s.gate.review}
                                    if s.gate is not None else None)}
                          for s in f.steps],
                "on_failure": "revert" if f.revert_on_failure else [{"id": s.id, "action": s.action, "params": s.params}
                                                                    for s in f.on_failure],
                "timeout_seconds": f.timeout_seconds,
            }
            for f in cfg.flows.values() if visible(caller, f.callers)
        ]
        return web.json_response(
            {
                "caller": None if caller in ("", LOCAL) else caller,
                "actions": actions,
                "flows": flows,
                "raw": {"enabled": cfg.raw.enabled and visible(caller, cfg.raw.callers), "run_as": cfg.raw.run_as,
                        "allowed_executables": list(cfg.raw.allowed_executables)},
                "preapproved": [
                    {"name": r.name, "kind": r.kind, "action": r.action,
                     "params": {k: sorted(v) for k, v in sorted(r.params.items())}}
                    for r in cfg.preapproved if visible(caller, r.callers)
                ],
                "request_ttl_seconds": cfg.policy.request_ttl_seconds,
            }
        )

    def _submitter(request: web.Request) -> str:
        return request["caller"]

    async def submit(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(400, "body must be JSON")
        try:
            req = await broker.submit(body, client=request.remote or "unknown", caller=_submitter(request))
        except RequestError as e:
            broker.audit.write("rejected", client=request.remote, error=str(e))
            return _error(400, str(e))
        except Forbidden as e:
            return _error(403, str(e))
        except RateLimited as e:
            return _error(429, str(e))
        except Unavailable as e:
            return _error(503, str(e))
        return web.json_response(req.view(), status=201)

    def _wait_arg(request: web.Request) -> float:
        wait = float(request.query.get("wait", "0"))
        return max(0.0, min(wait, MAX_WAIT_SECONDS))

    def _mine(request: web.Request, item) -> bool:
        """With callers, each caller sees only its own requests and flows."""
        return not broker.cfg.callers or item.caller == request["caller"]

    async def status(request: web.Request) -> web.Response:
        try:
            wait = _wait_arg(request)
        except ValueError:
            return _error(400, "wait must be a number")
        req = broker.get(request.match_info["id"])
        if req is not None and _mine(request, req):
            req = await broker.wait(req.id, wait)
        if req is None or not _mine(request, req):
            return _error(404, "unknown request")
        return web.json_response(req.view())

    async def submit_flow(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(400, "body must be JSON")
        if not isinstance(body, dict):
            return _error(400, "body must be a JSON object")
        try:
            run = await broker.submit_flow(body, client=request.remote or "unknown", caller=_submitter(request))
        except RequestError as e:
            broker.audit.write("rejected", client=request.remote, flow=body.get("flow"), error=str(e))
            return _error(400, str(e))
        except Forbidden as e:
            return _error(403, str(e))
        except RateLimited as e:
            return _error(429, str(e))
        except Unavailable as e:
            return _error(503, str(e))
        return web.json_response(run.view(), status=201)

    async def flow_status(request: web.Request) -> web.Response:
        try:
            wait = _wait_arg(request)
        except ValueError:
            return _error(400, "wait must be a number")
        run = broker.get_flow(request.match_info["id"])
        if run is not None and _mine(request, run):
            run = await broker.wait_flow(run.id, wait)
        if run is None or not _mine(request, run):
            return _error(404, "unknown flow")
        return web.json_response(run.view())

    async def update_status(request: web.Request) -> web.Response:
        """Results written by the root updater; read-only, and nothing here can start an update."""
        update_id = request.match_info["id"]
        if update_id != "latest" and not selfupdate.ID_RE.fullmatch(update_id):
            return _error(400, "update ID must look like u-YYYYMMDDTHHMMSS-xxxxxx, or be 'latest'")
        try:
            wait = max(0.0, min(float(request.query.get("wait", "0")), MAX_WAIT_SECONDS))
        except ValueError:
            return _error(400, "wait must be a number")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait
        view = selfupdate.read_result(paths, update_id)
        first = (view or {}).get("status"), len((view or {}).get("log") or [])
        while loop.time() < deadline and (view is None or view.get("status") not in selfupdate.TERMINAL):
            await asyncio.sleep(1)
            view = selfupdate.read_result(paths, update_id)
            if view is not None and ((view.get("status"), len(view.get("log") or [])) != first):
                break
        if view is None:
            return _error(404, "no such update" if update_id != "latest" else "no updates yet")
        return web.json_response(view)

    async def flow_answer(request: web.Request) -> web.Response:
        """Claude's answer at a pause point: {"gate": "...", "choice": "...", "reason": "..."}."""
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(400, "body must be JSON")
        if not isinstance(body, dict):
            return _error(400, "body must be a JSON object")
        run = broker.get_flow(request.match_info["id"])
        if run is None or not _mine(request, run):
            return _error(404, "unknown flow")
        try:
            run = broker.answer_gate(run.id, str(body.get("gate", "")), str(body.get("choice", "")),
                                     body.get("reason", ""), caller=request["caller"])
        except RequestError as e:
            return _error(409 if "isn't waiting" in str(e) or "already has" in str(e) else 400, str(e))
        return web.json_response(run.view())

    app = web.Application(middlewares=[auth], client_max_size=64 * 1024)
    app.router.add_get("/v1/actions", list_actions)
    app.router.add_post("/v1/requests", submit)
    app.router.add_get("/v1/requests/{id}", status)
    app.router.add_post("/v1/flows", submit_flow)
    app.router.add_get("/v1/flows/{id}", flow_status)
    app.router.add_post("/v1/flows/{id}/answer", flow_answer)
    app.router.add_get("/v1/updates/{id}", update_status)
    return app
