"""HTTP API used by the request-elevated client.

Nothing here can approve anything: approvals only come from Discord with a
TOTP code. The optional bearer token only limits who can submit requests.
"""

from __future__ import annotations

import asyncio
import hmac
import json

from aiohttp import web

from . import selfupdate
from .broker import Broker, RateLimited, Unavailable
from .commands import RequestError

MAX_WAIT_SECONDS = 55
# On stop, wait this long for in-flight requests. Long-polls last up to MAX_WAIT_SECONDS, and
# aiohttp's default (60s) outlasts systemd's TimeoutStopSec, so every restart with a waiting
# client ended in SIGKILL. Clients retry or report the broker as unavailable.
SHUTDOWN_GRACE_SECONDS = 3


def _error(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


def make_runner(app: web.Application) -> web.AppRunner:
    return web.AppRunner(app, shutdown_timeout=SHUTDOWN_GRACE_SECONDS)


def create_app(broker: Broker, api_token: str = "", update_paths: selfupdate.Paths | None = None) -> web.Application:
    paths = update_paths or selfupdate.DEFAULT_PATHS

    @web.middleware
    async def auth(request: web.Request, handler):
        if api_token:
            header = request.headers.get("Authorization", "")
            if not hmac.compare_digest(header.encode(), f"Bearer {api_token}".encode()):
                return _error(401, "missing or wrong API token")
        return await handler(request)

    async def list_actions(request: web.Request) -> web.Response:
        cfg = broker.cfg
        actions = [
            {
                "name": a.name,
                "description": a.description,
                "argv": list(a.argv),
                "params": {p.name: {"pattern": p.pattern.pattern, "description": p.description} for p in a.params.values()},
                "run_as": a.run_as,
                "timeout_seconds": a.timeout_seconds,
            }
            for a in cfg.actions.values()
        ]
        return web.json_response(
            {
                "actions": actions,
                "raw": {"enabled": cfg.raw.enabled, "run_as": cfg.raw.run_as, "allowed_executables": list(cfg.raw.allowed_executables)},
                "preapproved": [
                    {"name": r.name, "action": r.action, "params": {k: sorted(v) for k, v in sorted(r.params.items())}}
                    for r in cfg.preapproved
                ],
                "request_ttl_seconds": cfg.policy.request_ttl_seconds,
            }
        )

    async def submit(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(400, "body must be JSON")
        try:
            req = await broker.submit(body, client=request.remote or "unknown")
        except RequestError as e:
            broker.audit.write("rejected", client=request.remote, error=str(e))
            return _error(400, str(e))
        except RateLimited as e:
            return _error(429, str(e))
        except Unavailable as e:
            return _error(503, str(e))
        return web.json_response(req.view(), status=201)

    async def status(request: web.Request) -> web.Response:
        try:
            wait = float(request.query.get("wait", "0"))
        except ValueError:
            return _error(400, "wait must be a number")
        wait = max(0.0, min(wait, MAX_WAIT_SECONDS))
        req = await broker.wait(request.match_info["id"], wait)
        if req is None:
            return _error(404, "unknown request")
        return web.json_response(req.view())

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

    app = web.Application(middlewares=[auth], client_max_size=64 * 1024)
    app.router.add_get("/v1/actions", list_actions)
    app.router.add_post("/v1/requests", submit)
    app.router.add_get("/v1/requests/{id}", status)
    app.router.add_get("/v1/updates/{id}", update_status)
    return app
