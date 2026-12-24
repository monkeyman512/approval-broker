"""Flows (one approval for a reviewed sequence of actions) and reverts (what undoes each action)."""

import asyncio
import json
import os
import tempfile
import textwrap
import unittest
from pathlib import Path

from approval_broker import selfupdate as su
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, DecisionError, RateLimited, Status
from approval_broker.commands import RequestError
from approval_broker.config import ConfigError
from approval_broker.messages import ASKS, PROBLEM, flow_card
from approval_broker.flows import plan_flow
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_broker import APPROVER, FakeNotifier
from .test_totp import KEY

UPDATER_DIR = Path(tempfile.mkdtemp(prefix="ab-updater-"))
UPDATER = UPDATER_DIR / "approval-broker-update"
UPDATER.write_text("#!/bin/sh\necho updating\n")
UPDATER.chmod(0o755)

ACTIONS = f"""
[actions.exit]
description = "Exit with a code"
argv = ["sh", "-c", "echo exit {{code}}; exit {{code}}"]
timeout_seconds = 5
revert = "none"
[actions.exit.params.code]
pattern = "^[0-9]{{1,3}}$"

[actions.needs-reboot]
description = "Exit 10 when a reboot is required (a success, not a failure)"
argv = ["sh", "-c", "echo reboot check; exit {{code}}"]
timeout_seconds = 5
revert = "none"
ok_exit = [0, 10]
[actions.needs-reboot.params.code]
pattern = "^[0-9]{{1,2}}$"

[actions.svc]
description = "A service operation"
argv = ["echo", "svc", "{{op}}", "{{host}}", "{{unit}}"]
timeout_seconds = 5
target = "{{host}}"
[actions.svc.revert]
by = "op"
stop = {{action = "svc", params = {{op = "start", host = "{{host}}", unit = "{{unit}}"}}}}
start = {{action = "svc", params = {{op = "stop", host = "{{host}}", unit = "{{unit}}"}}}}
restart = "transient"
[actions.svc.params.op]
pattern = "^(start|stop|restart|reload)$"
[actions.svc.params.host]
pattern = "^[a-z0-9-]+$"
[actions.svc.params.unit]
pattern = "^[a-z0-9.-]+$"

[actions.snap]
description = "Make a restore point"
argv = ["echo", "snapshot", "{{host}}"]
timeout_seconds = 5
target = "{{host}}"
restore_point = true
revert = {{action = "unsnap", params = {{host = "{{host}}"}}}}
[actions.snap.params.host]
pattern = "^[a-z0-9-]+$"

[actions.unsnap]
description = "Delete the newest restore point"
argv = ["echo", "unsnap", "{{host}}"]
timeout_seconds = 5
target = "{{host}}"
revert = "irreversible"
[actions.unsnap.params.host]
pattern = "^[a-z0-9-]+$"

[actions.install]
description = "Install updates"
argv = ["sh", "-c", "echo install {{host}}; exit {{code}}"]
timeout_seconds = 5
target = "{{host}}"
revert = "irreversible"
[actions.install.params.host]
pattern = "^[a-z0-9-]+$"
[actions.install.params.code]
pattern = "^[0-9]$"

[actions.maybe]
description = "Changes something, or reports exit 3 if there was nothing to change"
argv = ["sh", "-c", "echo maybe {{host}}; exit {{rc}}"]
timeout_seconds = 5
target = "{{host}}"
unchanged_exit = 3
revert = {{action = "echo", params = {{word = "undo"}}}}
[actions.maybe.params.host]
pattern = "^[a-z0-9-]+$"
[actions.maybe.params.rc]
pattern = "^[0-9]$"

[actions.hold]
description = "Hold a host for a while"
argv = ["sh", "-c", "sleep {{seconds}}; echo held {{host}}"]
timeout_seconds = 5
target = "{{host}}"
revert = "transient"
[actions.hold.params.host]
pattern = "^[a-z0-9-]+$"
[actions.hold.params.seconds]
pattern = "^[0-9]$"

[actions.peek]
description = "Read-only look at a host"
argv = ["echo", "peek", "{{host}}"]
timeout_seconds = 5
target = "{{host}}"
revert = "none"
preapprovable = true
[actions.peek.params.host]
pattern = "^[a-z0-9-]+$"

[actions.self-update]
description = "Update the broker"
argv = ["{UPDATER}", "{{tag}}"]
timeout_seconds = 5
revert = "own"
[actions.self-update.params.tag]
pattern = "^v[0-9.]+$"
"""

FLOWS = """
[flows.patch]
description = "Restore point, install, restart if needed"
[flows.patch.params.host]
pattern = "^[a-z0-9-]+$"
[flows.patch.params.code]
pattern = "^[0-9]$"
[[flows.patch.steps]]
id = "snapshot"
action = "snap"
params = {host = "{host}"}
[[flows.patch.steps]]
id = "install"
action = "install"
params = {host = "{host}", code = "{code}"}
[[flows.patch.steps]]
id = "need-restart"
action = "exit"
params = {code = "10"}
ok_exit = [0, 10]
[[flows.patch.steps]]
id = "restart"
action = "svc"
params = {op = "restart", host = "{host}", unit = "machine"}
when = {step = "need-restart", exit = [10]}
[[flows.patch.steps]]
id = "no-restart"
action = "echo"
params = {word = "skipped"}
when = {step = "need-restart", exit = [0]}
[[flows.patch.on_failure]]
id = "report"
action = "echo"
params = {word = "report"}

[flows.swap]
description = "Swap two services; undo on failure"
on_failure = "revert"
[flows.swap.params.host]
pattern = "^[a-z0-9-]+$"
[flows.swap.params.code]
pattern = "^[0-9]$"
[[flows.swap.steps]]
id = "snapshot"
action = "snap"
params = {host = "{host}"}
[[flows.swap.steps]]
id = "install"
action = "install"
params = {host = "{host}", code = "0"}
[[flows.swap.steps]]
id = "stop-a"
action = "svc"
params = {op = "stop", host = "{host}", unit = "a.service"}
[[flows.swap.steps]]
id = "nothing-to-do"
action = "maybe"
params = {host = "{host}", rc = "3"}
[[flows.swap.steps]]
id = "start-b"
action = "svc"
params = {op = "start", host = "{host}", unit = "b.service"}
[[flows.swap.steps]]
id = "check"
action = "exit"
params = {code = "{code}"}

[flows.slow]
description = "Hold a host, then more"
[flows.slow.params.host]
pattern = "^[a-z0-9-]+$"
[[flows.slow.steps]]
id = "hold"
action = "hold"
params = {host = "{host}", seconds = "1"}
[[flows.slow.steps]]
id = "after"
action = "echo"
params = {word = "after"}
[[flows.slow.on_failure]]
id = "cleanup"
action = "echo"
params = {word = "cleanup"}

[flows.upgrade]
description = "Restore point, then an upgrade that may fail partway"
on_failure = "revert"
[flows.upgrade.params.host]
pattern = "^[a-z0-9-]+$"
[flows.upgrade.params.code]
pattern = "^[0-9]$"
[[flows.upgrade.steps]]
id = "snapshot"
action = "snap"
params = {host = "{host}"}
[[flows.upgrade.steps]]
id = "install"
action = "install"
params = {host = "{host}", code = "{code}"}
[[flows.upgrade.steps]]
id = "reboot-check"
action = "needs-reboot"
params = {code = "10"}

[flows.look]
description = "Read-only sweep"
[flows.look.params.host]
pattern = "^[a-z0-9-]+$"
[[flows.look.steps]]
id = "peek"
action = "peek"
params = {host = "{host}"}
[[flows.look.steps]]
id = "peek-again"
action = "peek"
params = {host = "{host}"}

[[preapproved]]
name = "look-at-gpu"
flow = "look"
params = {host = "gpu-01"}
"""


class FlowNotifier(FakeNotifier):
    def __init__(self):
        super().__init__()
        self.flow_posts, self.flow_updates, self.announced, self.notices = [], [], [], []

    async def post_flow(self, run):
        self.flow_posts.append(run.id)

    async def update_flow(self, run):
        self.flow_updates.append((run.id, run.status, run.current))

    async def announce_flow(self, run):
        self.announced.append(run.id)

    async def notice(self, text):
        self.notices.append(text)


def load(extra: str):
    return make_config(extra=ACTIONS + extra)


class RevertConfigTests(unittest.TestCase):
    def test_revert_is_required(self):
        with self.assertRaisesRegex(ConfigError, "action nope: revert is required"):
            make_config(extra='[actions.nope]\nargv = ["true"]\n')

    def test_reverts_parse_and_resolve(self):
        cfg, _ = load("")
        svc = cfg.actions["svc"].revert
        self.assertEqual(svc.resolve({"op": "stop", "host": "h", "unit": "u"}).describe(), "svc host={host} op=start unit={unit}")
        self.assertEqual(svc.resolve({"op": "restart"}).kind, "transient")
        self.assertEqual(svc.resolve({"op": "reload"}).kind, "irreversible")  # unlisted value: the cautious assumption
        self.assertEqual(cfg.actions["self-update"].revert.simple.kind, "own")

    def test_bad_reverts_are_refused(self):
        base = '[actions.x]\nargv = ["echo", "{a}"]\n[actions.x.params.a]\npattern = "^[a-z]+$"\n'
        cases = [
            ('revert = "maybe"\n', "revert must be one of"),
            ('revert = {action = "nope", params = {}}\n', "unknown action 'nope'"),
            ('revert = {action = "echo", params = {}}\n', "exactly its params"),
            ('revert = {action = "echo", params = {word = "{other}"}}\n', "can't depend on the action's output"),
            ('revert = {action = "echo", params = {word = "UPPER"}}\n', "doesn't match echo's pattern"),
            ('revert = {by = "nope", x = "none"}\n', "revert.by must name"),
            ('revert = {by = "a", BAD = "none"}\n', "doesn't match the pattern of a"),
            ('revert = "transient"\npreapprovable = true\n', "only read-only actions"),
            ('revert = "none"\nrevrt = "none"\n', "unknown keys"),
            ('revert = "none"\nrestore_point = true\n', "restore_point needs a target"),
            ('revert = "none"\ntarget = "{b}"\n', "target may only use its parameters"),
            ('revert = "none"\nok_exit = []\n', "ok_exit must be a non-empty list"),
            ('revert = "none"\nok_exit = [256]\n', "ok_exit must be a non-empty list"),
        ]
        for extra, why in cases:
            with self.subTest(why):
                lines = base.split("\n")
                text = "\n".join(lines[:2]) + "\n" + extra + "\n".join(lines[2:])
                with self.assertRaisesRegex(ConfigError, why):
                    make_config(extra=text)

    def test_a_revert_can_never_update_the_broker(self):
        extra = ('[actions.x]\nargv = ["echo", "x"]\nrevert = {action = "self-update", params = {tag = "v1"}}\n')
        with self.assertRaisesRegex(ConfigError, "a revert can't update the broker"):
            load(extra)


class FlowConfigTests(unittest.TestCase):
    def test_valid_flows(self):
        cfg, _ = load(FLOWS)
        self.assertEqual(sorted(cfg.flows), ["look", "patch", "slow", "swap", "upgrade"])
        self.assertTrue(cfg.flows["swap"].revert_on_failure)
        self.assertEqual([s.id for s in cfg.flows["patch"].on_failure], ["report"])
        self.assertEqual(cfg.preapproved[0].kind, "flow")

    def flow(self, steps: str, head: str = "", params: str = '[flows.f.params.host]\npattern = "^[a-z]+$"\n'):
        return f"[flows.f]\n{head}{params}{steps}"

    def test_bad_flows_are_refused(self):
        step = '[[flows.f.steps]]\nid = "{id}"\naction = "{action}"\nparams = {params}\n'
        ok = step.format(id="one", action="peek", params='{host = "{host}"}')
        cases = [
            (self.flow(step.format(id="one", action="nope", params="{}")), "no action 'nope'"),
            (self.flow(step.format(id="one", action="self-update", params='{tag = "v1"}'), params=""), "can't be a flow step"),
            (self.flow(step.format(id="one", action="peek", params="{}")), "exactly its params"),
            (self.flow(step.format(id="one", action="peek", params='{host = "{other}"}')), "may only use the flow's params"),
            (self.flow(step.format(id="one", action="peek", params='{host = "UPPER"}'), params=""), "doesn't match peek's pattern"),
            (self.flow(ok + ok), "step ids must be unique"),
            (self.flow(ok + step.format(id="two", action="peek", params='{host = "{host}"}') + 'when = {step = "three", exit = [0]}\n'),
             "when.step must name an earlier"),
            (self.flow(ok, params='[flows.f.params.host]\npattern = "^[a-z]+$"\n[flows.f.params.unused]\npattern = ".*"\n'),
             r"params \['unused'\] aren't used"),
            (self.flow(step.format(id="one", action="install", params='{host = "{host}", code = "0"}')),
             "step one \\(install\\) is irreversible on {host} and no earlier step makes a restore point"),
            (self.flow(ok, head='on_failure = "undo"\n'), "on_failure must be"),
            (self.flow(ok, head='surprise = 1\n'), "unknown keys"),
            ("[flows.f]\n", "steps must be a non-empty array"),
        ]
        for extra, why in cases:
            with self.subTest(why):
                with self.assertRaisesRegex(ConfigError, why):
                    load(extra)

    def test_restore_point_or_a_stated_reason(self):
        steps = ('[[flows.f.steps]]\nid = "snap"\naction = "snap"\nparams = {host = "{host}"}\n'
                 '[[flows.f.steps]]\nid = "install"\naction = "install"\nparams = {host = "{host}", code = "0"}\n')
        load(self.flow(steps))  # restore point first: fine
        only = '[[flows.f.steps]]\nid = "install"\naction = "install"\nparams = {host = "{host}", code = "0"}\n'
        load(self.flow(only, head='irreversible_ok = "throwaway test VM"\n'))
        other = ('[[flows.f.steps]]\nid = "snap"\naction = "snap"\nparams = {host = "other"}\n' + only)
        with self.assertRaisesRegex(ConfigError, "no earlier step makes a restore point"):
            load(self.flow(other))  # a restore point for a different target doesn't count

    def test_preapproved_flows_must_be_read_only(self):
        with self.assertRaisesRegex(ConfigError, "only flows of read-only steps"):
            load(FLOWS + '[[preapproved]]\nname = "nope"\nflow = "slow"\nparams = {host = "a"}\n')


class FlowPlanTests(unittest.TestCase):
    def setUp(self):
        self.cfg, _ = load(FLOWS)

    def test_plan_renders_every_step_and_revert(self):
        plan = plan_flow(self.cfg, "swap", {"host": "gpu-01", "code": "0"})
        stop = next(s for s in plan.steps if s.id == "stop-a")
        self.assertEqual(stop.plan.argv[1:], ("svc", "stop", "gpu-01", "a.service"))
        self.assertEqual(stop.revert_plan.argv[1:], ("svc", "start", "gpu-01", "a.service"))
        self.assertEqual(plan.targets, ("gpu-01",))
        self.assertEqual(plan_flow(self.cfg, "look", {"host": "gpu-01"}).targets, ())  # read-only: locks nothing
        self.assertNotEqual(plan.fingerprint, plan_flow(self.cfg, "swap", {"host": "gpu-02", "code": "0"}).fingerprint)

    def test_bad_params_and_per_value_irreversible(self):
        with self.assertRaisesRegex(RequestError, "does not match"):
            plan_flow(self.cfg, "swap", {"host": "BAD", "code": "0"})
        with self.assertRaisesRegex(RequestError, "missing params"):
            plan_flow(self.cfg, "swap", {"host": "x"})
        extra = ('[flows.r]\n[flows.r.params.op]\npattern = "^[a-z]+$"\n'
                 '[[flows.r.steps]]\nid = "svc"\naction = "svc"\nparams = {op = "{op}", host = "h", unit = "u"}\n')
        cfg, _ = load(extra)
        plan_flow(cfg, "r", {"op": "restart"})  # transient: fine
        with self.assertRaisesRegex(RequestError, "step svc \\(svc\\) is irreversible on h"):
            plan_flow(cfg, "r", {"op": "reload"})  # no revert listed for reload: needs a restore point


class FlowBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self, extra=FLOWS):
        self.cfg, self.tmp = load(extra)
        self.now = [1_000_000.0]
        clock = lambda: self.now[0]  # noqa: E731
        self.guard = TotpGuard(SECRET, self.tmp / "totp.json", clock=clock)
        self.notifier = FlowNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, self.guard, self.notifier, AuditLog(self.audit_path), clock=clock)

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    def events(self):
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]

    async def flow(self, name, **params):
        return await self.broker.submit_flow({"flow": name, "params": params, "reason": "testing"}, client="127.0.0.1")

    async def run_flow(self, name, **params):
        run = await self.flow(name, **params)
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        await self.broker.drain()
        return run

    def outputs(self, run):
        return {sid: st["result"].stdout.strip() if st["result"] else None for sid, st in run.steps.items()}

    async def test_one_approval_runs_every_step(self):
        run = await self.flow("patch", host="gpu-01", code="0")
        self.assertEqual(run.status, Status.PENDING)
        self.assertEqual(self.notifier.flow_posts, [run.id])
        self.assertEqual(self.notifier.posted, [])  # one message for the whole flow
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual({k: v["status"] for k, v in run.steps.items()},
                         {"snapshot": "succeeded", "install": "succeeded", "need-restart": "succeeded",
                          "restart": "succeeded", "no-restart": "skipped"})
        self.assertEqual(self.outputs(run)["restart"], "svc restart gpu-01 machine")
        names = [e["event"] for e in self.events()]
        self.assertEqual(names[:2], ["flow_submitted", "flow_approved"])
        self.assertEqual(names.count("flow_step"), 5)
        self.assertEqual(names[-1], "flow_finished")
        self.assertFalse((self.cfg.state_dir / "flows" / f"{run.id}.json").exists())  # journal cleared

    async def test_failure_stops_and_runs_the_failure_steps(self):
        run = await self.run_flow("patch", host="gpu-01", code="1")
        self.assertEqual(run.status, Status.FAILED)
        self.assertEqual(run.failed_step, "install")
        self.assertIn("step install failed (exit 1)", run.note)
        self.assertEqual(run.steps["need-restart"]["status"], "waiting")
        self.assertEqual([(f["id"], f["status"]) for f in run.failure_steps], [("report", "succeeded")])

    async def test_revert_on_failure_undoes_newest_first_and_stops_at_irreversible(self):
        run = await self.run_flow("swap", host="gpu-01", code="1")
        self.assertEqual(run.status, Status.FAILED)
        self.assertEqual(run.steps["nothing-to-do"]["status"], "unchanged")
        undone = [(f["id"], f["status"], (f["result"].stdout.strip() if f["result"] else f.get("note"))) for f in run.failure_steps]
        self.assertEqual(undone[0], ("revert-start-b", "succeeded", "svc stop gpu-01 b.service"))
        self.assertEqual(undone[1], ("revert-stop-a", "succeeded", "svc start gpu-01 a.service"))
        # nothing-to-do changed nothing, so it isn't reverted; install can't be, so reverting stops there and
        # the restore point (snapshot) is kept.
        self.assertEqual(undone[2][:2], ("revert-install", "skipped"))
        self.assertIn("can't be reverted (irreversible)", undone[2][2])
        self.assertEqual(len(undone), 3)

    async def test_a_failed_irreversible_step_keeps_the_restore_point(self):
        """The upgrade may have changed things before failing: undoing the snapshot would remove the way back."""
        run = await self.run_flow("upgrade", host="gpu-01", code="1")
        self.assertEqual(run.status, Status.FAILED)
        self.assertEqual(len(run.failure_steps), 1)
        f = run.failure_steps[0]
        self.assertEqual((f["id"], f["status"]), ("revert-install", "skipped"))
        self.assertIn("nothing earlier is undone and any restore point is kept", f["note"])

    async def test_action_ok_exit(self):
        """A step inherits its action's ok_exit: exit 10 ("reboot required") is a success."""
        run = await self.run_flow("upgrade", host="gpu-01", code="0")
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["reboot-check"]["result"].exit_code, 10)
        for code, status in (("10", Status.SUCCEEDED), ("0", Status.SUCCEEDED), ("1", Status.FAILED)):
            with self.subTest(code=code):
                req = await self.broker.submit({"action": "needs-reboot", "params": {"code": code}, "reason": "r"}, "c")
                self.now[0] += 31  # a fresh TOTP window for each approval
                self.broker.approve(req.id, APPROVER, totp(KEY, self.now[0]))
                await self.broker.drain()
                self.assertEqual(req.status, status)

    async def test_succeeding_flow_reverts_nothing(self):
        run = await self.run_flow("swap", host="gpu-01", code="0")
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual(run.failure_steps, [])

    async def test_abort_lets_the_running_step_finish_then_takes_the_failure_path(self):
        run = await self.flow("slow", host="gpu-01")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        for _ in range(100):
            if run.current == "hold":
                break
            await asyncio.sleep(0.02)
        self.assertIn("running step finishes first", self.broker.abort_flow(run.id, APPROVER))
        with self.assertRaisesRegex(DecisionError, "not an approver"):
            self.broker.abort_flow(run.id, 666)
        await self.broker.drain()
        self.assertEqual(run.status, Status.ABORTED)
        self.assertEqual(run.steps["hold"]["status"], "succeeded")
        self.assertEqual(run.steps["after"]["status"], "waiting")
        self.assertEqual([f["id"] for f in run.failure_steps], ["cleanup"])
        self.assertIn("flow_abort_requested", [e["event"] for e in self.events()])

    async def test_locks_while_running(self):
        run = await self.flow("slow", host="gpu-01")
        # Pending flows lock nothing.
        await self.broker.submit({"action": "svc", "params": {"op": "stop", "host": "gpu-01", "unit": "x"}, "reason": "r"}, "c")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        for _ in range(100):
            if run.current == "hold":
                break
            await asyncio.sleep(0.02)
        with self.assertRaisesRegex(RequestError, "gpu-01 is locked by flow"):
            await self.broker.submit({"action": "svc", "params": {"op": "stop", "host": "gpu-01", "unit": "x"}, "reason": "r"}, "c")
        with self.assertRaisesRegex(RequestError, "before updating the broker"):
            await self.broker.submit({"action": "self-update", "params": {"tag": "v1"}, "reason": "r"}, "c")
        # Read-only on the same target, and anything on another target, still work.
        peek = await self.broker.submit({"action": "peek", "params": {"host": "gpu-01"}, "reason": "r"}, "c")
        self.assertEqual(peek.status, Status.PENDING)
        with self.assertRaisesRegex(RateLimited, "one flow at a time"):
            await self.flow("look", host="other")
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)

    async def test_nothing_starts_while_the_broker_is_updating_itself(self):
        """A self-update restarts the broker, and a restart ends what it runs: a flow paused at a gate was lost."""
        paths = su.Paths.under(self.tmp / "root")
        self.broker.update_paths = paths
        paths.results.mkdir(parents=True)
        res = paths.results / "u-20300101T120000-abc123.json"
        res.write_text(json.dumps({"id": "u-20300101T120000-abc123", "status": "running", "phase": "building"}))
        req = await self.broker.submit({"action": "svc", "params": {"op": "stop", "host": "gpu-02", "unit": "x"}, "reason": "r"}, "c")
        run = await self.flow("slow", host="gpu-01")
        with self.assertRaisesRegex(DecisionError, r"updating itself \(self-update u-20300101T120000-abc123, building\)"):
            self.broker.approve(req.id, APPROVER, totp(KEY, self.now[0]))
        with self.assertRaisesRegex(DecisionError, "updating itself"):
            self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        self.assertEqual((req.status, run.status), (Status.PENDING, Status.PENDING))  # still there to approve later
        res.write_text(json.dumps({"id": "u-20300101T120000-abc123", "status": "succeeded", "phase": "done"}))
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        self.broker.approve(req.id, APPROVER, totp(KEY, self.now[0] + 30))
        await self.broker.drain()
        self.assertEqual((req.status, run.status), (Status.SUCCEEDED, Status.SUCCEEDED))

    async def test_self_update_waits_for_a_running_request(self):
        req = await self.broker.submit({"action": "hold", "params": {"host": "gpu-02", "seconds": "1"}, "reason": "r"}, "c")
        self.broker.approve(req.id, APPROVER, totp(KEY, self.now[0]))
        with self.assertRaisesRegex(RequestError, f"request {req.id} \\(hold\\) is (approved|running); let it finish"):
            await self.broker.submit({"action": "self-update", "params": {"tag": "v1"}, "reason": "r"}, "c")
        await self.broker.drain()
        upd = await self.broker.submit({"action": "self-update", "params": {"tag": "v1"}, "reason": "r"}, "c")
        self.assertEqual(upd.status, Status.PENDING)

    async def test_a_request_asked_for_before_the_flow_cant_be_approved_into_its_lock(self):
        req = await self.broker.submit({"action": "svc", "params": {"op": "stop", "host": "gpu-01", "unit": "x"}, "reason": "r"}, "c")
        run = await self.flow("slow", host="gpu-01")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        with self.assertRaisesRegex(DecisionError, "locked by flow"):
            self.broker.approve(req.id, APPROVER, totp(KEY, self.now[0] + 30))
        await self.broker.drain()

    async def test_deny_and_expiry(self):
        run = await self.flow("slow", host="gpu-01")
        self.broker.deny_flow(run.id, APPROVER)
        self.assertEqual(run.status, Status.DENIED)
        run2 = await self.flow("slow", host="gpu-01")
        self.now[0] += 601
        self.assertEqual(self.broker.get_flow(run2.id).status, Status.EXPIRED)
        with self.assertRaisesRegex(DecisionError, "already expired"):
            self.broker.approve_flow(run2.id, APPROVER, totp(KEY, self.now[0]))

    async def test_wrong_code_doesnt_start_it(self):
        run = await self.flow("slow", host="gpu-01")
        with self.assertRaisesRegex(DecisionError, "not approved"):
            self.broker.approve_flow(run.id, APPROVER, "000000")
        self.assertEqual(run.status, Status.PENDING)
        self.broker.deny_flow(run.id, APPROVER)

    async def test_preapproved_read_only_flow_runs_without_a_decision(self):
        run = await self.flow("look", host="gpu-01")
        self.assertEqual(run.preapproved_by, "look-at-gpu")
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual(self.notifier.flow_posts, [])
        self.assertEqual(self.notifier.announced, [run.id])
        other = await self.flow("look", host="gpu-02")  # other values: a normal decision
        self.assertEqual(other.status, Status.PENDING)
        self.broker.deny_flow(other.id, APPROVER)

    async def test_interrupted_flows_are_reported_not_resumed(self):
        run = await self.flow("slow", host="gpu-01")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        for _ in range(100):
            if run.current == "hold":
                break
            await asyncio.sleep(0.02)
        journal = self.cfg.state_dir / "flows" / f"{run.id}.json"
        self.assertTrue(journal.exists())
        saved = journal.read_text()
        await self.broker.drain()
        journal.write_text(saved)  # as if the broker had died mid-step
        fresh = Broker(self.cfg, self.guard, FlowNotifier(), AuditLog(self.audit_path))
        reports = fresh.recover_interrupted()
        self.assertEqual(len(reports), 1)
        self.assertIn(f"Flow {run.id} (slow", reports[0])
        self.assertIn("during step hold", reports[0])
        self.assertIn("Not finished: hold, after", reports[0])
        self.assertIn("echo word=cleanup", reports[0])
        self.assertFalse(journal.exists())
        self.assertIn("flow_interrupted", [e["event"] for e in self.events()])

    async def test_wait_returns_on_progress(self):
        run = await self.flow("slow", host="gpu-01")
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        got = await self.broker.wait_flow(run.id, 0)
        self.assertIs(got, run)
        await self.broker.drain()
        self.assertEqual((await self.broker.wait_flow(run.id, 5)).status, Status.SUCCEEDED)

    async def test_view_and_card(self):
        run = await self.flow("swap", host="gpu-01", code="1")
        view = run.view()
        self.assertEqual(view["kind"], "flow")
        self.assertEqual([s["revert"] for s in view["steps"]], ["inverse", "irreversible", "inverse", "inverse", "inverse", "none"])
        card = flow_card(run)
        self.assertEqual((card.attention, [a.id for a in card.answers]), (ASKS, ["approve", "deny"]))
        self.assertTrue(card.title.startswith("swap: "), card.title)
        self.assertIn("⚠ install host=gpu-01 code=0", card.text())
        self.assertIn("↺ svc op=stop host=gpu-01 unit=a.service", card.text())
        self.assertIn("on failure: undo the completed steps, newest first", card.text())
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        await self.broker.drain()
        done = flow_card(run)
        self.assertEqual((done.attention, done.answers), (PROBLEM, ()))  # nothing left to answer
        self.assertTrue(done.state.startswith("failed at "), done.state)
        self.assertIn("✗", done.text())
        self.assertIn("revert stop-a", done.text())


if __name__ == "__main__":
    unittest.main()
