import asyncio
import json
import unittest

from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, DecisionError, RateLimited, Status, Unavailable
from approval_broker.commands import RequestError
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_totp import KEY

APPROVER = 1001


class FakeNotifier:
    def __init__(self, fail=False):
        self.posted, self.updates, self.fail = [], [], fail

    async def post(self, req):
        if self.fail:
            raise RuntimeError("discord down")
        self.posted.append(req.id)

    async def update(self, req):
        self.updates.append((req.id, req.status))


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg, self.tmp = make_config()
        self.now = [1_000_000.0]
        clock = lambda: self.now[0]
        self.guard = TotpGuard(SECRET, self.tmp / "totp.json", max_failures=3, lockout_seconds=900, clock=clock)
        self.notifier = FakeNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, self.guard, self.notifier, AuditLog(self.audit_path), clock=clock)

    async def asyncTearDown(self):
        # Let commands a test started finish. Tearing down the loop would cancel them mid-start,
        # and on Python 3.13 cancelling a subprocess that is still starting can wait forever.
        await asyncio.wait_for(self.broker.drain(), 30)

    def code(self, offset=0):
        return totp(KEY, self.now[0] + offset)

    async def submit(self, **body):
        body.setdefault("reason", "testing")
        return await self.broker.submit(body, client="127.0.0.1")

    async def test_happy_path_runs_exact_command(self):
        req = await self.submit(action="echo", params={"word": "world"})
        self.assertEqual(req.status, Status.PENDING)
        self.assertEqual(self.notifier.posted, [req.id])
        self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()
        self.assertEqual(req.status, Status.SUCCEEDED)
        self.assertEqual(req.result.stdout, "hello world\n")
        self.assertEqual(req.result.exit_code, 0)
        events = [json.loads(l)["event"] for l in self.audit_path.read_text().splitlines()]
        self.assertEqual(events, ["submitted", "approved", "finished"])
        self.assertIn((req.id, Status.SUCCEEDED), self.notifier.updates)

    async def test_an_action_may_keep_more_output_than_the_policy(self):
        extra = """
[actions.count]
description = "Count"
argv = ["seq", "1", "1000"]
timeout_seconds = 5
revert = "none"
output_limit_bytes = 8192
[actions.count-default]
description = "Count, the policy's limit"
argv = ["seq", "1", "1000"]
timeout_seconds = 5
revert = "none"
"""
        self.cfg, self.tmp = make_config(extra=extra)
        self.broker = Broker(self.cfg, self.guard, self.notifier, AuditLog(self.audit_path), clock=lambda: self.now[0])
        big = await self.submit(action="count")
        self.broker.approve(big.id, APPROVER, self.code())
        self.now[0] += 30
        small = await self.submit(action="count-default")
        self.broker.approve(small.id, APPROVER, self.code())
        await self.broker.drain()
        self.assertEqual(big.result.stdout.split(), [str(i) for i in range(1, 1001)])   # 3,893 bytes, all kept
        self.assertFalse(big.result.truncated)
        self.assertEqual(len(small.result.stdout), 1024)                               # the policy's limit
        self.assertTrue(small.result.truncated)

    async def test_wrong_code_keeps_request_pending(self):
        req = await self.submit(action="echo", params={"word": "x"})
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, "000000")
        self.assertEqual(req.status, Status.PENDING)

    async def test_non_approver_cannot_decide(self):
        req = await self.submit(action="echo", params={"word": "x"})
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, 999, self.code())
        with self.assertRaises(DecisionError):
            self.broker.deny(req.id, 999)
        self.assertEqual(req.status, Status.PENDING)
        # The code was not consumed by the unauthorized attempt.
        self.broker.approve(req.id, APPROVER, self.code())

    async def test_code_cannot_approve_two_requests(self):
        a = await self.submit(action="echo", params={"word": "a"})
        b = await self.submit(action="echo", params={"word": "b"})
        code = self.code()
        self.broker.approve(a.id, APPROVER, code)
        with self.assertRaises(DecisionError):
            self.broker.approve(b.id, APPROVER, code)
        await self.broker.drain()
        self.assertEqual(b.status, Status.PENDING)

    async def test_approve_twice_refused(self):
        req = await self.submit(action="echo", params={"word": "a"})
        self.broker.approve(req.id, APPROVER, self.code())
        self.now[0] += 30
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()

    async def test_deny(self):
        req = await self.submit(action="echo", params={"word": "a"})
        self.broker.deny(req.id, APPROVER)
        self.assertEqual(req.status, Status.DENIED)
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, self.code())
        self.assertIsNone(req.result)
        await self.broker.drain()

    async def test_expiry(self):
        req = await self.submit(action="echo", params={"word": "a"})
        self.now[0] += 601
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, self.code())
        self.assertEqual(req.status, Status.EXPIRED)
        await self.broker.drain()

    async def test_lockout_blocks_valid_code(self):
        req = await self.submit(action="echo", params={"word": "a"})
        for _ in range(3):
            with self.assertRaises(DecisionError):
                self.broker.approve(req.id, APPROVER, "111111")
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, self.code())
        self.assertEqual(req.status, Status.PENDING)

    async def test_limits(self):
        await self.submit(action="echo", params={"word": "a"})
        await self.submit(action="echo", params={"word": "b"})
        with self.assertRaises(RateLimited):  # max_pending = 2
            await self.submit(action="echo", params={"word": "c"})
        for rid in list(self.broker.requests):
            self.broker.deny(rid, APPROVER)
        for w in "cde":
            r = await self.submit(action="echo", params={"word": w})
            self.broker.deny(r.id, APPROVER)
        with self.assertRaises(RateLimited):  # max_requests_per_hour = 5
            await self.submit(action="echo", params={"word": "f"})
        self.now[0] += 3601
        await self.submit(action="echo", params={"word": "g"})
        await self.broker.drain()

    async def test_validation(self):
        with self.assertRaises(RequestError):
            await self.broker.submit({"action": "echo", "params": {"word": "a"}}, "x")  # no reason
        with self.assertRaises(RequestError):
            await self.submit(action="echo", params={"word": "a"}, argv=["ls"])
        with self.assertRaises(RequestError):
            await self.submit(reason="x" * 1001, action="echo", params={"word": "a"})
        self.assertEqual(self.notifier.posted, [])

    async def test_notifier_failure(self):
        self.broker.notifier = FakeNotifier(fail=True)
        with self.assertRaises(Unavailable):
            await self.submit(action="echo", params={"word": "a"})
        (req,) = self.broker.requests.values()
        self.assertEqual(req.status, Status.ERROR)
        with self.assertRaises(DecisionError):
            self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()

    async def test_timeout_and_nonzero_exit(self):
        req = await self.submit(action="sleep", params={"seconds": "30"})
        self.broker.approve(req.id, APPROVER, self.code())
        await asyncio.wait_for(self.broker.drain(), 10)
        self.assertEqual(req.status, Status.FAILED)
        self.assertIn("timed out", req.result.error)
        self.now[0] += 30
        req = await self.submit(argv=["false"])
        self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()
        self.assertEqual(req.status, Status.FAILED)
        self.assertEqual(req.result.exit_code, 1)

    async def test_clean_env_and_output_cap(self):
        req = await self.submit(argv=["env"])
        self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()
        names = {line.split("=", 1)[0] for line in req.result.stdout.splitlines()}
        self.assertEqual(names, {"PATH", "LANG", "HOME", "USER"})
        self.now[0] += 30
        req = await self.submit(argv=["head", "-c", "100000", "/dev/zero"])
        self.broker.approve(req.id, APPROVER, self.code())
        await self.broker.drain()
        self.assertTrue(req.result.truncated)
        self.assertEqual(len(req.result.stdout), 1024)

    async def test_wait_returns_on_decision(self):
        req = await self.submit(action="echo", params={"word": "a"})
        waiter = asyncio.create_task(self.broker.wait(req.id, 10))
        await asyncio.sleep(0.05)
        self.broker.deny(req.id, APPROVER)
        got = await asyncio.wait_for(waiter, 2)
        self.assertEqual(got.status, Status.DENIED)
        await self.broker.drain()


if __name__ == "__main__":
    unittest.main()
