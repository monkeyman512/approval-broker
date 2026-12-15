"""End to end: HTTP API plus the real request-elevated client."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from aiohttp import web

from approval_broker.api import SHUTDOWN_GRACE_SECONDS, create_app, make_runner
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, Status
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_broker import APPROVER, FakeNotifier
from .test_totp import KEY

CLIENT = str(Path(__file__).resolve().parent.parent / "client" / "request-elevated")
TOKEN = "test-token"
SPOOL_BIG = "head -c 50000 /dev/zero | tr '\\0' a; echo; echo the end; echo warn >&2"


class ApiClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cfg, tmp = make_config()
        self.notifier = FakeNotifier()
        self.broker = Broker(cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(tmp / "audit.jsonl"))
        self.runner = make_runner(create_app(self.broker, TOKEN))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        self.env.update(APPROVAL_BROKER_URL=self.url, APPROVAL_BROKER_TOKEN=TOKEN, NO_PROXY="*")

    async def asyncTearDown(self):
        await self.broker.drain()
        await self.runner.cleanup()

    async def client(self, *args, token=None):
        env = dict(self.env)
        if token is not None:
            env["APPROVAL_BROKER_TOKEN"] = token
        return await asyncio.create_subprocess_exec(
            sys.executable, CLIENT, *args, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )

    async def wait_for_posted(self, n=1):
        for _ in range(200):
            if len(self.notifier.posted) >= n:
                return self.notifier.posted[n - 1]
            await asyncio.sleep(0.05)
        self.fail("request never arrived")

    async def test_stop_does_not_wait_for_long_polls(self):
        """A client waiting on a long-poll must not hold up a stop past systemd's TimeoutStopSec."""
        import time
        sub = await self.client("run", "--detach", "--action", "echo", "-p", "word=hi", "--reason", "r")
        out, _ = await sub.communicate()
        req_id = out.decode().strip()
        waiter = await self.client("status", req_id, "--wait")
        await asyncio.sleep(1)  # the client is now inside a ?wait=50 long-poll
        start = time.monotonic()
        await self.runner.cleanup()
        self.assertLess(time.monotonic() - start, SHUTDOWN_GRACE_SECONDS + 5)
        _, err = await waiter.communicate()
        self.assertEqual(waiter.returncode, 69, err)  # broker unavailable, reported, not a hang

    async def test_list(self):
        proc = await self.client("list")
        out, err = await proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn(b"echo: Echo a word", out)

    async def test_bad_token(self):
        proc = await self.client("list", token="wrong")
        _, err = await proc.communicate()
        self.assertEqual(proc.returncode, 69)
        self.assertIn(b"401", err)

    async def test_approved_action_returns_output_and_exit_code(self):
        proc = await self.client("run", "--action", "echo", "-p", "word=world", "--reason", "test")
        rid = await self.wait_for_posted()
        self.broker.approve(rid, APPROVER, totp(KEY, __import__("time").time()))
        out, err = await asyncio.wait_for(proc.communicate(), 20)
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out, b"hello world\n")

    async def test_raw_nonzero_exit_propagates(self):
        proc = await self.client("run", "--raw", "--reason", "test", "--", "sh", "-c", "echo oops >&2; exit 3")
        rid = await self.wait_for_posted()
        self.broker.approve(rid, APPROVER, totp(KEY, __import__("time").time()))
        out, err = await asyncio.wait_for(proc.communicate(), 20)
        self.assertEqual(proc.returncode, 3)
        self.assertIn(b"oops", err)

    async def test_client_says_how_to_get_the_rest_and_fetches_it(self):
        proc = await self.client("run", "--raw", "--reason", "test", "--", "sh", "-c", SPOOL_BIG)
        rid = await self.wait_for_posted()
        self.broker.approve(rid, APPROVER, totp(KEY, __import__("time").time()))
        out, err = await asyncio.wait_for(proc.communicate(), 20)
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(len(out), 1024)
        self.assertIn(f"all of it: request-elevated output {rid}".encode(), err)
        self.assertIn(b"stdout 50,009 bytes", err)

        workdir = Path(tempfile.mkdtemp(prefix="ab-out-"))
        fetch = await asyncio.create_subprocess_exec(
            sys.executable, CLIENT, "output", rid, env=self.env, cwd=workdir,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        _, ferr = await asyncio.wait_for(fetch.communicate(), 20)
        self.assertEqual(fetch.returncode, 0, ferr)
        full = (workdir / f"request-elevated-{rid}.stdout").read_bytes()
        self.assertEqual(len(full), 50009)
        self.assertTrue(full.endswith(b"the end\n"))
        self.assertEqual((workdir / f"request-elevated-{rid}.stderr").read_bytes(), b"warn\n")

        # Another caller's token can't read it (without [callers] there is one shared token, so check the 404 path).
        missing = await self.client("output", "ffffffffffff", "--out", "-")
        _, merr = await missing.communicate()
        self.assertEqual(missing.returncode, 65)
        self.assertIn(b"404", merr)

    async def test_denied(self):
        proc = await self.client("run", "--action", "echo", "-p", "word=x", "--reason", "test")
        rid = await self.wait_for_posted()
        self.broker.deny(rid, APPROVER)
        _, err = await asyncio.wait_for(proc.communicate(), 20)
        self.assertEqual(proc.returncode, 77)
        self.assertIn(b"denied", err)

    async def test_rejected(self):
        proc = await self.client("run", "--action", "echo", "-p", "word=BAD", "--reason", "test")
        _, err = await proc.communicate()
        self.assertEqual(proc.returncode, 65)
        self.assertIn(b"does not match", err)
        self.assertEqual(self.notifier.posted, [])

    async def test_detach_then_status(self):
        proc = await self.client("run", "--detach", "--action", "echo", "-p", "word=x", "--reason", "test")
        out, err = await proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        rid = out.decode().strip()
        self.assertEqual(self.broker.requests[rid].status, Status.PENDING)
        proc = await self.client("status", rid, "--json")
        out, _ = await proc.communicate()
        self.assertEqual(json.loads(out)["status"], "pending")
        self.broker.deny(rid, APPROVER)
        proc = await self.client("status", rid, "--wait")
        await proc.communicate()
        self.assertEqual(proc.returncode, 77)


if __name__ == "__main__":
    unittest.main()
