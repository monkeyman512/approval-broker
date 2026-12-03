"""Pre-approval: exact action + exact params, opted in twice (action and rule), visible, rate-limited separately."""

import asyncio
import json
import os
import sys
import textwrap
import unittest

from aiohttp import web

from approval_broker.api import create_app, make_runner
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, RateLimited, Status
from approval_broker.config import ConfigError
from approval_broker.totp import TotpGuard

from .helpers import SECRET, make_config
from .test_api_client import CLIENT
from .test_broker import FakeNotifier

STATUS_ACTION = """
[actions.status]
description = "Is a service running?"
argv = ["echo", "status", "{guest}", "{unit}"]
timeout_seconds = 5
preapprovable = true
revert = "none"
[actions.status.params.guest]
pattern = "^[a-z0-9-]+$"
[actions.status.params.unit]
pattern = "^[a-z0-9.-]+$"
"""

RULES = """
[[preapproved]]
name = "model-status"
action = "status"
params = {guest = "gpu-01", unit = ["model-server.service", "runtime.service"]}

[[preapproved]]
name = "quiet-status"
action = "status"
params = {guest = "tools-01", unit = "caddy.service"}
announce = "none"
"""


class AnnouncingNotifier(FakeNotifier):
    def __init__(self):
        super().__init__()
        self.announced = []

    async def announce(self, req):
        self.announced.append((req.id, req.status, req.preapproved_by))


class ConfigTests(unittest.TestCase):
    def test_valid_rules(self):
        cfg, _ = make_config(extra=STATUS_ACTION + RULES)
        self.assertEqual([r.name for r in cfg.preapproved], ["model-status", "quiet-status"])
        self.assertTrue(cfg.preapproved[0].matches("status", {"guest": "gpu-01", "unit": "runtime.service"}))
        self.assertFalse(cfg.preapproved[0].matches("status", {"guest": "gpu-01", "unit": "sshd.service"}))
        self.assertFalse(cfg.preapproved[0].matches("status", {"guest": "gw-01", "unit": "runtime.service"}))
        self.assertFalse(cfg.preapproved[0].matches("echo", {"guest": "gpu-01", "unit": "runtime.service"}))

    def test_bad_rules_are_refused(self):
        echo_rule = '[[preapproved]]\nname = "r"\naction = "echo"\nparams = {word = "hi"}\n'
        cases = [
            (echo_rule, "isn't marked preapprovable"),
            ('[[preapproved]]\nname = "r"\naction = "nope"\n', "no action 'nope'"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = "a"}\n', "give exact values for every param"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = "a", unit = "x", extra = "y"}\n', "and only those"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = "A B", unit = "x"}\n', "doesn't match the action's pattern"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = [], unit = "x"}\n', "string or a list of strings"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = "a", unit = "x"}\nannounce = "loud"\n', "announce must be"),
            ('[[preapproved]]\nname = "r"\naction = "status"\nparams = {guest = "a", unit = "x"}\npattern = ".*"\n', "unknown keys"),
            (RULES.replace('"quiet-status"', '"model-status"'), "used twice"),
        ]
        for extra, why in cases:
            with self.subTest(why):
                with self.assertRaisesRegex(ConfigError, why):
                    make_config(extra=STATUS_ACTION + extra)

    def test_the_broker_can_never_preapprove_its_own_update(self):
        extra = textwrap.dedent("""
            [actions.self-update]
            argv = ["/opt/approval-broker/current/venv/bin/approval-broker-update", "request", "{tag}"]
            preapprovable = true
            revert = "none"
            [actions.self-update.params.tag]
            pattern = "^v[0-9.]+$"
        """)
        with self.assertRaisesRegex(ConfigError, "can never be pre-approved"):
            make_config(extra=extra)


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self, extra=STATUS_ACTION + RULES):
        self.cfg, self.tmp = make_config(extra=extra)
        self.notifier = AnnouncingNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(self.audit_path))

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    async def submit(self, **body):
        body.setdefault("reason", "check it")
        return await self.broker.submit(body, "test")

    def audit_events(self):
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]

    async def test_exact_match_runs_without_a_decision(self):
        req = await self.submit(action="status", params={"guest": "gpu-01", "unit": "runtime.service"})
        self.assertEqual(req.status, Status.APPROVED)
        self.assertEqual(req.view()["preapproved"], "model-status")
        await self.broker.drain()
        self.assertEqual(req.status, Status.SUCCEEDED)
        self.assertEqual(req.result.stdout, "status gpu-01 runtime.service\n")
        self.assertEqual(self.notifier.posted, [])  # no approval message, no buttons
        self.assertEqual(self.notifier.announced, [(req.id, Status.SUCCEEDED, "model-status")])
        events = [e["event"] for e in self.audit_events()]
        self.assertEqual(events, ["submitted", "preapproved", "finished"])
        pre = self.audit_events()[1]
        self.assertEqual((pre["rule"], pre["fingerprint"]), ("model-status", req.plan.fingerprint))

    async def test_anything_else_still_waits_for_a_decision(self):
        for params in ({"guest": "gpu-01", "unit": "sshd.service"}, {"guest": "gw-01", "unit": "runtime.service"}):
            with self.subTest(params):
                req = await self.submit(action="status", params=params)
                self.assertEqual(req.status, Status.PENDING)
                self.assertIsNone(req.view()["preapproved"])
                self.broker.deny(req.id, 1001)
        req = await self.submit(action="echo", params={"word": "hi"})
        self.assertEqual(req.status, Status.PENDING)
        self.broker.deny(req.id, 1001)
        # The same argv as a pre-approved request, but free-form: never pre-approved.
        req = await self.submit(argv=["echo", "status", "gpu-01", "runtime.service"])
        self.assertEqual(req.status, Status.PENDING)
        self.broker.deny(req.id, 1001)
        self.assertEqual(len(self.notifier.posted), 4)

    async def test_announce_none_is_audit_only(self):
        req = await self.submit(action="status", params={"guest": "tools-01", "unit": "caddy.service"})
        await self.broker.drain()
        self.assertEqual(req.status, Status.SUCCEEDED)
        self.assertEqual(self.notifier.announced, [])
        self.assertIn("preapproved", [e["event"] for e in self.audit_events()])

    async def test_separate_rate_limit(self):
        cfg, _ = make_config(extra=STATUS_ACTION + RULES + "\n")
        import dataclasses
        cfg = dataclasses.replace(cfg, policy=dataclasses.replace(cfg.policy, max_preapproved_per_hour=2))
        broker = Broker(cfg, TotpGuard(SECRET, None), AnnouncingNotifier(), AuditLog(None))
        for _ in range(2):
            await broker.submit({"action": "status", "params": {"guest": "gpu-01", "unit": "runtime.service"},
                                 "reason": "r"}, "t")
        with self.assertRaisesRegex(RateLimited, "pre-approved"):
            await broker.submit({"action": "status", "params": {"guest": "gpu-01", "unit": "runtime.service"},
                                 "reason": "r"}, "t")
        normal = await broker.submit({"action": "echo", "params": {"word": "hi"}, "reason": "r"}, "t")
        self.assertEqual(normal.status, Status.PENDING)  # the normal path isn't affected
        broker.deny(normal.id, 1001)
        await broker.drain()

    async def test_preapproved_runs_dont_count_as_pending(self):
        for _ in range(3):  # max_pending is 2 in the test config
            await self.submit(action="status", params={"guest": "gpu-01", "unit": "model-server.service"})
        await self.broker.drain()


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cfg, self.tmp = make_config(extra=STATUS_ACTION + RULES)
        self.broker = Broker(cfg, TotpGuard(SECRET, None), AnnouncingNotifier(), AuditLog(None))
        self.runner = make_runner(create_app(self.broker, ""))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self.env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        self.env.update(APPROVAL_BROKER_URL=f"http://127.0.0.1:{port}", NO_PROXY="*")

    async def asyncTearDown(self):
        await self.broker.drain()
        await self.runner.cleanup()

    async def client(self, *args):
        p = await asyncio.create_subprocess_exec(sys.executable, CLIENT, *args, env=self.env,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await p.communicate()
        return p.returncode, out.decode(), err.decode()

    async def test_list_shows_the_rules(self):
        rc, out, _ = await self.client("list")
        self.assertEqual(rc, 0)
        self.assertIn("pre-approved (these run without a decision; exactly these values only):", out)
        self.assertIn("status  guest=gpu-01  unit=model-server.service|runtime.service   [rule model-status]", out)

    async def test_run_returns_at_once(self):
        rc, out, err = await self.client("run", "--action", "status", "-p", "guest=gpu-01", "-p", "unit=runtime.service",
                                         "--reason", "is it up?")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "status gpu-01 runtime.service\n")
        self.assertIn("pre-approved by rule model-status; running without a decision", err)
        self.assertNotIn("waiting for approval", err)


if __name__ == "__main__":
    unittest.main()
