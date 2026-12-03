"""Who may ask: [callers] (address plus token), per-action and per-flow caller lists, flow_only actions."""

import asyncio
import contextlib
import hashlib
import io
import json
import os
import sys
import unittest

from aiohttp import web

from approval_broker import cli
from approval_broker.api import create_app, make_runner
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, Forbidden, Status
from approval_broker.config import ConfigError
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_api_client import CLIENT
from .test_broker import APPROVER
from .test_flows import ACTIONS, FlowNotifier
from .test_totp import KEY

CALLERS = """
[callers.agent-a]
addresses = ["127.0.0.1"]
require_token = false
[callers.agent-b]
addresses = ["192.0.2.20"]

[actions.window-open]
description = "Open a download window (only inside a flow that closes it again)"
argv = ["echo", "open"]
flow_only = true
revert = {action = "window-close", params = {}}

[actions.window-close]
description = "Close the download window"
argv = ["echo", "close"]
revert = "none"
preapprovable = true
callers = ["agent-a", "agent-b"]

[actions.b-only]
description = "Something only agent-b may ask for"
argv = ["echo", "b"]
revert = "none"
callers = ["agent-b"]
lease_callers = ["agent-b"]

[flows.download]
description = "Open the window, fetch, close it"
irreversible_ok = "test"
[[flows.download.steps]]
id = "open"
action = "window-open"
[[flows.download.steps]]
id = "close"
action = "window-close"

[flows.look]
description = "Read-only look"
[flows.look.params.host]
pattern = "^[a-z0-9-]+$"
[[flows.look.steps]]
id = "peek"
action = "peek"
params = {host = "{host}"}

[[preapproved]]
name = "peek-gpu"
action = "peek"
params = {host = "gpu-01"}

[[preapproved]]
name = "look-gpu"
flow = "look"
params = {host = "gpu-01"}

[[preapproved]]
name = "close-for-b"
action = "window-close"
callers = ["agent-b"]
"""
POLICY = 'default_callers = ["agent-a"]'


def load(extra: str = "", policy: str = POLICY):
    return make_config(extra=ACTIONS + CALLERS + extra, policy=policy)


class CallerConfigTests(unittest.TestCase):
    def test_resolution(self):
        cfg, _ = load()
        self.assertEqual(sorted(cfg.callers), ["agent-a", "agent-b"])
        self.assertEqual(cfg.callers["agent-b"].addresses, ("192.0.2.20",))
        self.assertEqual(cfg.actions["echo"].callers, ("agent-a",))  # the policy default
        self.assertEqual(cfg.actions["b-only"].callers, ("agent-b",))
        self.assertEqual(cfg.actions["window-open"].callers, ())  # flow_only: nobody directly
        self.assertEqual(cfg.flows["download"].callers, ("agent-a",))
        self.assertEqual({r.name: r.callers for r in cfg.preapproved},
                         {"peek-gpu": ("agent-a",), "look-gpu": ("agent-a",), "close-for-b": ("agent-b",)})

    def test_without_callers_everything_is_open_as_before(self):
        cfg, _ = make_config(extra=ACTIONS)
        self.assertIsNone(cfg.actions["echo"].callers)
        self.assertTrue(cfg.may_use("", None))

    def test_bad_caller_config(self):
        cases = [
            (make_config, {"extra": '[actions.x]\nargv = ["true"]\nrevert = "none"\ncallers = ["a"]\n'}, "needs \\[callers"),
            (make_config, {"extra": ACTIONS, "policy": 'default_callers = ["a"]'}, "needs \\[callers"),
            (load, {"extra": '[actions.x]\nargv = ["true"]\nrevert = "none"\ncallers = ["nobody"]\n'}, "unknown callers"),
            (load, {"extra": '[actions.x]\nargv = ["true"]\nrevert = "none"\nlease_callers = ["agent-b"]\n'}, "subset of callers"),
            (load, {"extra": '[actions.x]\nargv = ["true"]\nrevert = "none"\nflow_only = true\ncallers = ["agent-a"]\n'},
             "flow_only action can't have callers"),
            (load, {"extra": '[actions.x]\nargv = ["true"]\nrevert = "none"\nflow_only = true\npreapprovable = true\n'},
             "flow_only action can't be preapprovable"),
            (load, {"extra": '[callers.agent-c]\naddresses = ["127.0.0.1"]\n'}, "belongs to both"),
            (load, {"extra": '[callers.agent-c]\naddresses = ["not-an-ip"]\n'}, "caller agent-c"),
            (load, {"extra": '[[preapproved]]\nname = "x"\naction = "peek"\nparams = {host = "a"}\ncallers = ["agent-b"]\n',
                    "policy": POLICY + "\n"}, None),  # agent-b may use peek? no: peek's callers are the default (agent-a)
        ]
        for fn, kwargs, why in cases:
            with self.subTest(why or "rule for a caller that may not use the action"):
                with self.assertRaisesRegex(ConfigError, why or "may not use peek at all"):
                    fn(**kwargs)


class CallerBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg, self.tmp = load()
        self.notifier = FlowNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(self.audit_path))

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    async def test_refused_before_anyone_is_asked(self):
        with self.assertRaisesRegex(Forbidden, "caller agent-b may not use echo"):
            await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c", caller="agent-b")
        with self.assertRaisesRegex(Forbidden, "only runs as a step of a flow"):
            await self.broker.submit({"action": "window-open", "params": {}, "reason": "r"}, "c", caller="agent-a")
        with self.assertRaisesRegex(Forbidden, "may not use flow download"):
            await self.broker.submit_flow({"flow": "download", "params": {}, "reason": "r"}, "c", caller="agent-b")
        self.assertEqual(self.notifier.posted + self.notifier.flow_posts, [])
        events = [json.loads(line)["event"] for line in self.audit_path.read_text().splitlines()]
        self.assertEqual(events, ["refused_caller"] * 3)

    async def test_a_flow_may_use_a_flow_only_action(self):
        run = await self.broker.submit_flow({"flow": "download", "params": {}, "reason": "r"}, "c", caller="agent-a")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, __import__("time").time()))
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["open"]["result"].stdout, "open\n")

    async def test_preapproval_rules_apply_to_their_callers_only(self):
        a = await self.broker.submit({"action": "peek", "params": {"host": "gpu-01"}, "reason": "r"}, "c", caller="agent-a")
        self.assertEqual(a.preapproved_by, "peek-gpu")
        b = await self.broker.submit({"action": "window-close", "params": {}, "reason": "r"}, "c", caller="agent-b")
        self.assertEqual(b.preapproved_by, "close-for-b")
        a2 = await self.broker.submit({"action": "window-close", "params": {}, "reason": "r"}, "c", caller="agent-a")
        self.assertEqual(a2.status, Status.PENDING)  # the same request from agent-a still needs a decision
        self.broker.deny(a2.id, APPROVER)
        with self.assertRaises(Forbidden):  # and agent-b may not use peek at all
            await self.broker.submit({"action": "peek", "params": {"host": "gpu-01"}, "reason": "r"}, "c", caller="agent-b")


class CallerApiTests(unittest.IsolatedAsyncioTestCase):
    async def start(self, cfg, tokens=None):
        self.notifier = FlowNotifier()
        self.broker = Broker(cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(None))
        self.runner = make_runner(create_app(self.broker, "", caller_tokens=tokens))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        self.addAsyncCleanup(self.runner.cleanup)
        self.addAsyncCleanup(self.broker.drain)

    async def client(self, *args, token=""):
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update(APPROVAL_BROKER_URL=self.url, APPROVAL_BROKER_TOKEN=token, NO_PROXY="*")
        proc = await asyncio.create_subprocess_exec(sys.executable, CLIENT, *args, env=env,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await proc.communicate()
        return proc.returncode, out.decode(), err.decode()

    async def test_each_caller_sees_only_what_it_may_use(self):
        cfg, _ = load()
        await self.start(cfg)
        rc, out, err = await self.client("list")
        self.assertEqual(rc, 0, err)
        self.assertIn("echo:", out)
        self.assertNotIn("b-only", out)
        self.assertNotIn("window-open:", out)  # flow_only
        self.assertIn("download:", out)
        self.assertIn("[rule peek-gpu]", out)
        self.assertNotIn("close-for-b", out)

    async def test_flow_end_to_end_with_the_client(self):
        cfg, _ = load()
        await self.start(cfg)
        rc, out, err = await self.client("flow", "run", "look", "-p", "host=gpu-01", "--reason", "sweep")
        self.assertEqual(rc, 0, err)
        self.assertIn("pre-approved by rule look-gpu", err)
        self.assertIn("=== peek (succeeded, exit 0)\npeek gpu-01", out)
        rc, out, err = await self.client("flow", "run", "download", "--reason", "fetch", "--detach")
        self.assertEqual(rc, 0, err)
        flow_id = out.strip()
        self.broker.approve_flow(flow_id, APPROVER, totp(KEY, __import__("time").time()))
        rc, out, err = await self.client("flow", "status", flow_id, "--wait")
        self.assertEqual(rc, 0, err)
        self.assertIn("=== close (succeeded, exit 0)", out)

    async def test_unknown_addresses_are_refused_but_loopback_may_read_the_full_list(self):
        cfg, _ = load(policy='default_callers = ["agent-b"]', extra="")
        cfg = type(cfg)(**{**cfg.__dict__, "callers": {"agent-b": cfg.callers["agent-b"]}})
        await self.start(cfg)
        rc, out, err = await self.client("list")  # loopback: the self-updater's health check
        self.assertEqual(rc, 0, err)
        self.assertIn("window-open:", out)  # everything, flow_only included
        self.assertIn("b-only:", out)
        rc, _, err = await self.client("run", "--action", "echo", "-p", "word=x", "--reason", "r")
        self.assertEqual(rc, 66, err)
        self.assertIn("127.0.0.1 isn't a known caller", err)

    async def test_without_callers_the_list_has_every_action(self):
        """v0.4.0 hid flow_only actions here, so the self-updater's health check (which compares the list with
        the config) failed and rolled the update back (2026-12-03)."""
        cfg, _ = make_config(extra=ACTIONS + '[actions.only-in-flows]\nargv = ["echo", "x"]\nrevert = "none"\nflow_only = true\n')
        await self.start(cfg)
        rc, out, err = await self.client("list")
        self.assertEqual(rc, 0, err)
        self.assertIn("only-in-flows:", out)
        self.assertIn("(only inside flows)", out)
        import urllib.request

        def fetch():  # the way the self-updater's health check reads it (blocking, so off the event loop)
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(self.url + "/v1/actions") as resp:
                return json.load(resp)

        names = sorted(a["name"] for a in (await asyncio.to_thread(fetch))["actions"])
        self.assertEqual(names, sorted(cfg.actions))  # exactly what the health check expects
        rc, _, err = await self.client("run", "--action", "only-in-flows", "--reason", "r")
        self.assertEqual(rc, 66, err)  # still refused on its own

    async def test_tokens(self):
        cfg, _ = load()
        a = cfg.callers["agent-a"]
        cfg = type(cfg)(**{**cfg.__dict__, "callers": {**cfg.callers, "agent-a": type(a)(a.name, a.addresses, True)}})
        await self.start(cfg, tokens={"agent-a": hashlib.sha256(b"right").hexdigest()})
        for token, code in (("", 69), ("wrong", 69), ("right", 0)):
            with self.subTest(token=token):
                rc, _, err = await self.client("list", token=token)
                self.assertEqual(rc, code, err)

    async def test_callers_see_only_their_own_requests(self):
        cfg, _ = load()
        await self.start(cfg)
        mine = await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c", caller="agent-a")
        theirs = await self.broker.submit({"action": "window-close", "params": {}, "reason": "r"}, "c", caller="agent-b")
        rc, _, err = await self.client("status", mine.id)
        self.assertEqual(rc, 0, err)
        rc, _, err = await self.client("status", theirs.id)
        self.assertEqual(rc, 65, err)
        self.assertIn("unknown request", err)
        self.broker.deny(mine.id, APPROVER)  # theirs was pre-approved (close-for-b) and has run


class CliTests(unittest.TestCase):
    def test_gen_caller_token_prints_a_matching_hash(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["gen-caller-token", "agent-a"]), 0)
        lines = [line.strip() for line in buf.getvalue().splitlines() if line.strip()]
        token = lines[1]
        self.assertEqual(lines[-1], f'agent-a = "sha256:{hashlib.sha256(token.encode()).hexdigest()}"')

    def test_check_config_shows_flows_reverts_and_callers(self):
        cfg, tmp = load()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main(["check-config", "--config", str(tmp / "config.toml")])
        out = buf.getvalue()
        self.assertIn("revert: by op (", out)
        self.assertIn("flow only", out)
        self.assertIn("flow download:", out)
        self.assertIn("caller agent-b: 192.0.2.20", out)
        self.assertIn("pre-approved look-gpu: flow look", out)


if __name__ == "__main__":
    unittest.main()
