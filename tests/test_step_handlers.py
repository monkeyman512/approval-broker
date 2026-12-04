"""Failure handlers on individual steps: roll back only the machine whose step failed."""

import asyncio
import unittest

from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, Status
from approval_broker.config import ConfigError
from approval_broker.discord_bot import render_flow_embed
from approval_broker.flows import plan_flow
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_broker import APPROVER
from .test_flows import FlowNotifier
from .test_totp import KEY

MACHINES = """
[actions.checkpoint]
description = "Replace the host's checkpoint (create the new one, then delete the old)"
argv = ["echo", "checkpoint", "{host}"]
target = "{host}"
restore_point = true
revert = "irreversible"
[actions.checkpoint.params.host]
pattern = "^[a-z0-9-]+$"

[actions.rollback]
description = "Roll the host back to its checkpoint"
argv = ["echo", "rollback", "{host}"]
target = "{host}"
revert = "irreversible"
flow_only = true
[actions.rollback.params.host]
pattern = "^[a-z0-9-]+$"

[actions.upgrade]
description = "Upgrade a host (exit code chosen by the test)"
argv = ["sh", "-c", "echo upgrade {host}; exit {code}"]
target = "{host}"
revert = "irreversible"
[actions.upgrade.params.host]
pattern = "^[a-z0-9-]+$"
[actions.upgrade.params.code]
pattern = "^[0-9]$"

[flows.fleet]
description = "Upgrade two hosts, each behind its own checkpoint"
[flows.fleet.params.code_b]
pattern = "^[0-9]$"
[[flows.fleet.steps]]
id = "checkpoint-a"
action = "checkpoint"
params = {host = "host-a"}
[[flows.fleet.steps]]
id = "upgrade-a"
action = "upgrade"
params = {host = "host-a", code = "0"}
[[flows.fleet.steps.on_failure]]
id = "rollback-a"
action = "rollback"
params = {host = "host-a"}
[[flows.fleet.steps]]
id = "checkpoint-b"
action = "checkpoint"
params = {host = "host-b"}
[[flows.fleet.steps]]
id = "upgrade-b"
action = "upgrade"
params = {host = "host-b", code = "{code_b}"}
[[flows.fleet.steps.on_failure]]
id = "rollback-b"
action = "rollback"
params = {host = "host-b"}
[[flows.fleet.on_failure]]
id = "report"
action = "echo"
params = {word = "report"}
"""


class StepHandlerConfigTests(unittest.TestCase):
    def test_parsed_and_planned(self):
        cfg, _ = make_config(extra=MACHINES)  # no irreversible_ok: each checkpoint covers its own target
        steps = {s.id: s for s in cfg.flows["fleet"].steps}
        self.assertEqual([h.id for h in steps["upgrade-b"].on_failure], ["rollback-b"])
        plan = plan_flow(cfg, "fleet", {"code_b": "0"})
        self.assertEqual(plan.targets, ("host-a", "host-b"))
        other = plan_flow(cfg, "fleet", {"code_b": "1"})
        self.assertNotEqual(plan.fingerprint, other.fingerprint)

    def test_bad_handlers(self):
        bad_id = MACHINES.replace('id = "rollback-b"', 'id = "checkpoint-a"')
        with self.assertRaisesRegex(ConfigError, "step ids must be unique"):
            make_config(extra=bad_id)
        nested = MACHINES.replace('''[[flows.fleet.steps.on_failure]]
id = "rollback-b"
action = "rollback"
params = {host = "host-b"}''', '''[[flows.fleet.steps.on_failure]]
id = "rollback-b"
action = "rollback"
params = {host = "host-b"}
when = {step = "checkpoint-b", exit = [0]}''')
        with self.assertRaisesRegex(ConfigError, "unknown keys"):
            make_config(extra=nested)
        gate = ('[flows.g]\n[[flows.g.steps]]\nid = "ask"\ngate = {choices = ["a"], on_timeout = "a"}\n'
                '[[flows.g.steps.on_failure]]\nid = "x"\naction = "echo"\nparams = {word = "x"}\n')
        with self.assertRaisesRegex(ConfigError, "a gate step has no"):
            make_config(extra=gate)


class StepHandlerBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg, self.tmp = make_config(extra=MACHINES)
        self.now = [1_000_000.0]
        clock = lambda: self.now[0]  # noqa: E731
        self.broker = Broker(self.cfg, TotpGuard(SECRET, self.tmp / "totp.json", clock=clock), FlowNotifier(),
                             AuditLog(self.tmp / "audit.jsonl"), clock=clock)

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    async def run_fleet(self, code_b):
        run = await self.broker.submit_flow({"flow": "fleet", "params": {"code_b": code_b}, "reason": "r"}, "c")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        await self.broker.drain()
        return run

    async def test_only_the_failed_machine_is_rolled_back(self):
        run = await self.run_fleet("1")
        self.assertEqual(run.status, Status.FAILED)
        self.assertEqual(run.failed_step, "upgrade-b")
        self.assertEqual(run.steps["upgrade-a"]["status"], "succeeded")  # host-a keeps its upgrade
        ran = [(f["id"], f["status"], f["result"].stdout.strip()) for f in run.failure_steps]
        self.assertEqual(ran, [("rollback-b", "succeeded", "rollback host-b"), ("report", "succeeded", "hello report")])
        self.assertIn("because upgrade-b failed", run.failure_steps[0]["summary"])
        self.assertIn("↳ if it fails: rollback host=host-b", render_flow_embed(run).description)

    async def test_success_runs_no_handlers(self):
        run = await self.run_fleet("0")
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual(run.failure_steps, [])


if __name__ == "__main__":
    unittest.main()
