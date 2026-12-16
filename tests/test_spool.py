"""Output spool: the full output of a command, kept for a while and fetchable by the caller that asked."""

import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from approval_broker.audit import AuditLog
from approval_broker.broker import Broker
from approval_broker.config import ConfigError
from approval_broker.spool import NotFound, Spool, key_for
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_broker import APPROVER, FakeNotifier
from .test_totp import KEY

BIG = "head -c 50000 /dev/zero | tr '\\0' a; echo; echo the end; echo warn >&2"


class SpoolUnitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ab-spool-")) / "output"
        self.now = 1_000_000.0
        self.spool = Spool(self.root, limit=1000, days=7, total=10_000, clock=lambda: self.now)

    def put(self, key, caller="me", data=b"x" * 100):
        folder = self.spool.open(key, caller)
        (folder / "stdout").write_bytes(data)
        return folder

    def test_only_the_caller_that_asked_reads_it(self):
        self.put("0123456789ab")
        self.assertEqual(self.spool.read("0123456789ab", "stdout", "me", 0, 10), (b"x" * 10, 100))
        self.assertEqual(self.spool.read("0123456789ab", "stdout", "me", 95, 10), (b"x" * 5, 100))
        with self.assertRaises(NotFound):
            self.spool.read("0123456789ab", "stdout", "someone-else", 0, 10)

    def test_keys_are_checked_before_any_path_is_built(self):
        for bad in ("../etc", "0123456789ab/../x", "0123456789AB", "0123456789ab.s.", "x"):
            with self.subTest(bad=bad), self.assertRaises(NotFound):
                self.spool.read(bad, "stdout", "me", 0, 10)
        with self.assertRaises(NotFound):
            self.spool.read("0123456789ab", "../meta.json", "me", 0, 10)
        self.assertIsNone(self.spool.open("../escape", "me"))

    def test_step_keys(self):
        self.assertEqual(key_for("0123456789ab"), "0123456789ab")
        self.assertEqual(key_for("0123456789ab", "apply-vm1"), "0123456789ab.s.apply-vm1")
        self.assertEqual(key_for("0123456789ab", "revert-apply", failure=True), "0123456789ab.f.revert-apply")
        self.put(key_for("0123456789ab", "apply-vm1"))
        self.assertEqual(self.spool.read("0123456789ab.s.apply-vm1", "stdout", "me", 0, 3)[0], b"xxx")

    def test_settle_keeps_only_what_was_cut_short(self):
        self.put("aaaaaaaaaaaa")
        self.put("bbbbbbbbbbbb")
        self.spool.settle("aaaaaaaaaaaa", kept=False)
        self.spool.settle("bbbbbbbbbbbb", kept=True)
        self.assertFalse((self.root / "aaaaaaaaaaaa").exists())
        self.assertTrue((self.root / "bbbbbbbbbbbb").exists())

    def test_symlinked_stream_is_not_followed(self):
        folder = self.put("cccccccccccc")
        (folder / "stderr").symlink_to("/etc/passwd")
        with self.assertRaises(NotFound):
            self.spool.read("cccccccccccc", "stderr", "me", 0, 100)

    def test_prune_by_age_then_by_total_size(self):
        for i, key in enumerate(["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc", "dddddddddddd"]):
            folder = self.put(key, data=b"y" * 3000)
            t = self.now - (10 - i) * 86400 if i == 0 else self.now - (4 - i) * 60
            os.utime(folder, (t, t))
        removed = self.spool.prune(force=True)
        # aaaa is 10 days old; of the rest (3 x ~3 KB) the oldest goes until under 10,000 bytes... all three fit.
        self.assertEqual(removed, 1)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["bbbbbbbbbbbb", "cccccccccccc", "dddddddddddd"])
        self.spool.total = 7000
        self.assertEqual(self.spool.prune(force=True), 1)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["cccccccccccc", "dddddddddddd"])
        self.assertEqual(self.spool.prune(), 0)  # at most once an hour unless forced

    def test_disabled(self):
        self.spool.limit = 0
        self.assertIsNone(self.spool.open("0123456789ab", "me"))


class SpoolConfigTests(unittest.TestCase):
    def test_defaults(self):
        cfg, _ = make_config()
        self.assertEqual((cfg.policy.output_spool_bytes, cfg.policy.output_spool_days,
                          cfg.policy.output_spool_total_bytes), (8 << 20, 7, 512 << 20))

    def test_limits(self):
        with self.assertRaises(ConfigError):
            make_config(policy="output_spool_bytes = 1073741824")
        with self.assertRaises(ConfigError):
            make_config(policy="output_spool_bytes = 1000000\noutput_spool_total_bytes = 1000000")
        cfg, _ = make_config(policy="output_spool_bytes = 0")
        self.assertEqual(cfg.policy.output_spool_bytes, 0)


class SpoolBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def run_raw(self, broker, command):
        req = await broker.submit({"argv": ["sh", "-c", command], "reason": "test"}, client="test")
        broker.approve(req.id, APPROVER, totp(KEY, time.time()))
        await broker.wait(req.id, 20)
        for _ in range(100):
            if req.done.is_set():
                break
            await asyncio.sleep(0.05)
        return req

    async def test_long_output_is_kept_in_full_and_short_output_is_not(self):
        cfg, tmp = make_config()
        broker = Broker(cfg, TotpGuard(SECRET, None), FakeNotifier(), AuditLog(tmp / "audit.jsonl"))
        req = await self.run_raw(broker, BIG)
        r = req.result
        self.assertTrue(r.truncated and r.spooled, r)
        self.assertEqual(len(r.stdout), 1024)
        self.assertEqual((r.stdout_bytes, r.stderr_bytes), (50009, 5))
        data, size = broker.spool.read(req.id, "stdout", "", 0, 1 << 20)
        self.assertEqual(size, 50009)
        self.assertTrue(data.endswith(b"a\nthe end\n"))
        self.assertEqual(broker.spool.read(req.id, "stderr", "", 0, 100), (b"warn\n", 5))

        broker.guard = TotpGuard(SECRET, None)  # a code works once: a fresh guard for the second approval
        short = await self.run_raw(broker, "echo hi")
        self.assertFalse(short.result.spooled)
        self.assertFalse((cfg.state_dir / "output" / short.id).exists())
        await broker.drain()

    async def test_spool_off_and_unwritable_spool_change_nothing_else(self):
        cfg, tmp = make_config(policy="output_spool_bytes = 0")
        broker = Broker(cfg, TotpGuard(SECRET, None), FakeNotifier(), AuditLog(tmp / "audit.jsonl"))
        req = await self.run_raw(broker, BIG)
        self.assertEqual(req.status.value, "succeeded")
        self.assertTrue(req.result.truncated)
        self.assertFalse(req.result.spooled)
        cfg2, tmp2 = make_config()
        (cfg2.state_dir).mkdir(parents=True)
        (cfg2.state_dir / "output").write_text("not a folder")
        broker2 = Broker(cfg2, TotpGuard(SECRET, None), FakeNotifier(), AuditLog(tmp2 / "audit.jsonl"))
        req2 = await self.run_raw(broker2, BIG)
        self.assertEqual(req2.status.value, "succeeded")
        self.assertFalse(req2.result.spooled)
        await broker.drain()
        await broker2.drain()

    async def test_audit_keeps_at_most_the_inline_limit(self):
        cfg, tmp = make_config(extra="""
[actions.export]
description = "Big export"
argv = ["sh", "-c", "head -c 5000 /dev/zero | tr '\\\\0' b"]
timeout_seconds = 5
revert = "none"
output_limit_bytes = 4096
""")
        broker = Broker(cfg, TotpGuard(SECRET, None), FakeNotifier(), AuditLog(tmp / "audit.jsonl"))
        req = await broker.submit({"action": "export", "reason": "test"}, client="test")
        broker.approve(req.id, APPROVER, totp(KEY, time.time()))
        for _ in range(100):
            if req.done.is_set():
                break
            await asyncio.sleep(0.05)
        self.assertEqual(len(req.result.stdout), 4096)  # the requester gets the action's own limit
        finished = [json.loads(line) for line in (tmp / "audit.jsonl").read_text().splitlines()
                    if json.loads(line)["event"] == "finished"]
        self.assertEqual(len(finished[-1]["result"]["stdout"]), 1024)  # the audit log, the policy's
        self.assertTrue(finished[-1]["result"]["audit_trimmed"])
        self.assertEqual(finished[-1]["result"]["stdout_bytes"], 5000)
        await broker.drain()


class SpoolFlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_flow_steps_full_output_is_kept_under_its_step(self):
        cfg, tmp = make_config(extra="""
[actions.loud]
description = "Prints a lot, then fails"
argv = ["sh", "-c", "head -c 3000 /dev/zero | tr '\\\\0' c; echo; echo the cause; exit 2"]
timeout_seconds = 5
revert = "none"
[actions.quiet]
description = "Cleans up"
argv = ["echo", "cleaned"]
timeout_seconds = 5
revert = "none"
[flows.noisy]
description = "A step that fails with a lot of output"
[[flows.noisy.steps]]
id = "work"
action = "loud"
[[flows.noisy.steps.on_failure]]
id = "cleanup"
action = "quiet"
""")
        from .test_flows import FlowNotifier
        broker = Broker(cfg, TotpGuard(SECRET, None), FlowNotifier(), AuditLog(tmp / "audit.jsonl"))
        run = await broker.submit_flow({"flow": "noisy", "params": {}, "reason": "test"}, client="test")
        broker.approve_flow(run.id, APPROVER, totp(KEY, time.time()))
        for _ in range(200):
            if run.done.is_set():
                break
            await asyncio.sleep(0.05)
        self.assertEqual(run.status.value, "failed")
        result = run.steps["work"]["result"]
        self.assertTrue(result.spooled)
        data, size = broker.spool.read(key_for(run.id, "work"), "stdout", "", 0, 1 << 20)
        self.assertEqual(size, 3011)
        self.assertTrue(data.endswith(b"the cause\n"))
        # The failure-path step printed little: nothing kept for it.
        with self.assertRaises(NotFound):
            broker.spool.read(key_for(run.id, "cleanup", failure=True), "stdout", "", 0, 10)
        await broker.drain()


if __name__ == "__main__":
    unittest.main()
