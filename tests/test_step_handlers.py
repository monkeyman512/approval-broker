"""Failure handlers on individual steps: roll back only the machine whose step failed."""

import asyncio
import unittest

from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, Status
from approval_broker.config import ConfigError
from approval_broker.messages import flow_card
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
        self.assertIn("↳ ✓ because it failed: rollback", flow_card(run).text())

    async def test_success_runs_no_handlers(self):
        run = await self.run_fleet("0")
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual(run.failure_steps, [])


if __name__ == "__main__":
    unittest.main()


class GroupedMessageTests(unittest.TestCase):
    """Flows over several machines: one line per machine with its time, then the current machine's steps."""

    def setUp(self):
        from approval_broker.broker import FlowRun
        from approval_broker.executor import ExecResult
        self.cfg, _ = make_config(extra=MACHINES)
        self.plan = plan_flow(self.cfg, "fleet", {"code_b": "1"})
        self.run = FlowRun("f1", self.plan, "r", "c", "agent", 1e9, 1e9 + 600)
        self.ok = lambda code=0: ExecResult(code, "", "", False, 1.0)

    def text(self):
        return flow_card(self.run).text()

    def step(self, sid, status, start, end, code=0):
        self.run.steps[sid].update(status=status, result=self.ok(code), started_at=start, ended_at=end)

    def test_approval_shows_the_steps_once_for_each_machine(self):
        from approval_broker.broker import FlowRun
        same = FlowRun("f0", plan_flow(self.cfg, "fleet", {"code_b": "0"}), "r", "c", "agent", 1e9, 1e9 + 600)
        self.assertIn("For each machine, in order: host-a, host-b", flow_card(same).text())
        text = self.text()  # code_b = 1: the machines' steps differ, so each is listed
        self.assertIn("    host-a:\n      1 ⚠ checkpoint\n      2 ⚠ upgrade code=0", text)
        self.assertIn("    host-b:\n      1 ⚠ checkpoint\n      2 ⚠ upgrade code=1", text)
        self.assertIn("2 ⚠ upgrade code=", text)
        self.assertIn("If step 2 fails: rollback", text)
        self.assertNotIn("Machines", text)

    def test_running_shows_machines_their_times_and_the_current_steps(self):
        from approval_broker.broker import Status
        self.run.status, self.run.started_at = Status.RUNNING, 1000.0
        self.step("checkpoint-a", "succeeded", 1000.0, 1005.0)
        self.step("upgrade-a", "succeeded", 1005.0, 1065.0)
        self.step("checkpoint-b", "succeeded", 1065.0, 1070.0)
        self.run.steps["upgrade-b"].update(status="running", started_at=1070.0)
        text = self.text()
        self.assertIn("✓ host-a  done in 1m 05s", text)
        self.assertIn("⏳ host-b  processing: step 2 of 2", text)
        self.assertIn("Now: host-b", text)
        self.assertIn("If step 2 fails: rollback", text)
        self.assertIn("Started at: 1970-01-01 00:16:40 UTC", text)
        self.assertEqual(flow_card(self.run).attention, "")  # running needs nobody
        self.run.current = "upgrade-b"
        self.assertEqual(flow_card(self.run).state, "running: host-b (2 of 2)")
        self.assertNotIn("on failure: stop", text)

    def test_failure_names_the_machine_its_time_and_what_ran(self):
        from approval_broker.broker import Status
        self.run.status, self.run.started_at, self.run.finished_at = Status.FAILED, 1000.0, 1110.0
        self.step("checkpoint-a", "succeeded", 1000.0, 1005.0)
        self.step("upgrade-a", "succeeded", 1005.0, 1065.0)
        self.step("checkpoint-b", "succeeded", 1065.0, 1070.0)
        self.step("upgrade-b", "failed", 1070.0, 1100.0, code=100)
        self.run.failure_steps.append({"id": "rollback-b", "summary": "", "status": "succeeded", "result": self.ok(),
                                       "started_at": 1100.0, "ended_at": 1110.0})
        text = self.text()
        self.assertIn("✗ host-b  failed at step 2 (upgrade) after 35s; then ran rollback ✓", text)
        self.assertIn("Where it stopped: host-b", text)
        self.assertIn("✗ 2 ⚠ upgrade code=1   (exit 100)", text)
        self.assertIn("↳ ✓ because it failed: rollback", text)
        self.assertIn("Took: 1m 50s", text)
        self.assertEqual(flow_card(self.run).attention, "problem")

    def test_one_machine_flows_keep_the_step_list(self):
        from .test_flows import ACTIONS, FLOWS
        cfg, _ = make_config(extra=ACTIONS + FLOWS)
        from approval_broker.broker import FlowRun
        run = FlowRun("f2", plan_flow(cfg, "patch", {"host": "gpu-01", "code": "0"}), "r", "c", "agent", 1e9, 1e9 + 600)
        text = flow_card(run).text()
        self.assertNotIn("Machines", text)
        self.assertIn("snap host=gpu-01", text)


class TimingTests(StepHandlerBrokerTests):
    async def test_flow_and_steps_record_their_times(self):
        run = await self.run_fleet("0")
        self.assertIsNotNone(run.started_at)
        self.assertIsNotNone(run.finished_at)
        for sid in ("checkpoint-a", "upgrade-a", "checkpoint-b", "upgrade-b"):
            self.assertIsNotNone(run.steps[sid].get("started_at"), sid)
            self.assertIsNotNone(run.steps[sid].get("ended_at"), sid)
