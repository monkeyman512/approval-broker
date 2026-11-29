"""HTTP API used by the request-elevated client.

Nothing here can approve anything: approvals only come from Discord with a
TOTP code. The optional bearer token only limits who can submit requests.
"""

from __future__ import annotations

import hmac
import json

from aiohttp import web

from .broker import Broker, RateLimited, Unavailable
from .commands import RequestError

MAX_WAIT_SECONDS = 55


def _error(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


def create_app(broker: Broker, api_token: str = "") -> web.Application:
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

    app = web.Application(middlewares=[auth], client_max_size=64 * 1024)
    app.router.add_get("/v1/actions", list_actions)
    app.router.add_post("/v1/requests", submit)
    app.router.add_get("/v1/requests/{id}", status)
    return app
