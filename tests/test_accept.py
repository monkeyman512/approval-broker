"""Accept steps: who must agree before a flow changes anything, and flows that take their code there."""

import asyncio
import json
import os
import sys
import time
import unittest

import discord
from aiohttp import web

from approval_broker import broker as broker_mod
from approval_broker import selfupdate as su
from approval_broker.api import create_app, make_runner
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, DecisionError, RateLimited, Status
from approval_broker.commands import RequestError
from approval_broker.config import ConfigError
from approval_broker.discord_bot import DiscordNotifier
from approval_broker.messages import ASKS, CALM, flow_card
from approval_broker.flows import plan_flow
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_api_client import CLIENT
from .test_broker import APPROVER
from .test_flows import ACTIONS, FlowNotifier
from .test_totp import KEY

broker_mod.GATE_POLL_SECONDS = 0.01

EXTRA = ACTIONS + """
[entities.boss]
kind = "human"

[actions.look]
description = "Read-only preview"
argv = ["sh", "-c", "echo {host}: 2 changes; exit {code}"]
timeout_seconds = 5
target = "{host}"
revert = "none"
flow_only = true
before_accept = true
[actions.look.params.host]
pattern = "^[a-z0-9-]+$"
[actions.look.params.code]
pattern = "^[0-9]{1,2}$"
"""

FLOW = """
[flows.deploy]
description = "Preview, one code, change"
code_at = "accept"
[flows.deploy.params.host]
pattern = "^[a-z0-9-]+$"
[flows.deploy.params.code]
pattern = "^[0-9]{1,2}$"
[[flows.deploy.steps]]
id = "preview"
action = "look"
params = {host = "{host}", code = "{code}"}
ok_exit = [0, 10]
[[flows.deploy.steps]]
id = "go"
accept = {boss = "required(180m)", requester = "required(30m)"}
show = "preview"
when = {step = "preview", exit = [0]}
[[flows.deploy.steps]]
id = "change"
action = "svc"
params = {op = "stop", host = "{host}", unit = "a.service"}
[[flows.deploy.on_failure]]
id = "cleanup"
action = "svc"
params = {op = "start", host = "{host}", unit = "a.service"}
"""

SOFT = """
[flows.soft]
description = "A code at the start, then a chance to object"
[[flows.soft.steps]]
id = "preview"
action = "look"
params = {host = "gpu-01", code = "0"}
[[flows.soft.steps]]
id = "go"
accept = {requester = "optional(10m)", boss = "optional(5m)"}
show = "preview"
[[flows.soft.steps]]
id = "change"
action = "svc"
params = {op = "stop", host = "gpu-01", unit = "a.service"}
"""


class AskingNotifier(FlowNotifier):
    """Records what would reach the approver. `down`: messages fail; `up`: button presses can arrive."""

    def __init__(self):
        super().__init__()
        self.quiet, self.asked, self.down, self.up = [], [], False, True

    async def post_flow_quiet(self, run):
        self.quiet.append(run.id)

    async def ask_flow(self, run):
        if self.down:
            raise RuntimeError("discord down")
        self.asked.append(run.id)

    def reachable(self):
        return self.up


class AcceptConfigTests(unittest.TestCase):
    def test_parsed(self):
        cfg, _ = make_config(extra=EXTRA + FLOW + SOFT)
        f = cfg.flows["deploy"]
        self.assertEqual(f.code_at, "accept")
        g = f.steps[1].gate
        self.assertEqual([e.describe() for e in g.accept], ["requester required(30m)", "boss required(180m)"])  # requester first
        self.assertEqual((g.choices, g.on_timeout, g.takes_code, g.show), (("accept", "deny"), "deny", True, "preview"))
        self.assertFalse(cfg.flows["soft"].steps[1].gate.takes_code)
        self.assertEqual(cfg.entities, {"boss": "human"})
        no = make_config(extra=EXTRA + FLOW.replace("required(30m)", "no"))[0].flows["deploy"].steps[1].gate
        self.assertEqual([e.entity for e in no.accept], ["boss"])

    def refuse(self, why, flow=FLOW, extra=EXTRA):
        with self.subTest(why):
            with self.assertRaisesRegex(ConfigError, why):
                make_config(extra=extra + flow)

    def test_unsafe_flows_do_not_load(self):
        # one human code before the first change
        self.refuse("starts without a code, so its accept step must have a required human", FLOW.replace("required(180m)", "optional(5m)"))
        self.refuse("starts without a code, so its accept step must have a required human", FLOW.replace("required(180m)", "no"))
        self.refuse("starts without a code, so its accept step must have a required human", FLOW.replace('boss = "required(180m)", ', ""))
        self.refuse('code_at = "accept" needs an accept step', FLOW.replace('accept = {boss = "required(180m)", requester = "required(30m)"}\n',
                                                                       'gate = {choices = ["a"], on_timeout = "a", show = "preview"}\n').replace(
                                                                           'show = "preview"\nwhen', "when"))
        # only read-only steps marked for it come before
        self.refuse("isn't marked before_accept = true", extra=EXTRA.replace("before_accept = true\n", ""))
        early = FLOW.replace('[[flows.deploy.steps]]\nid = "go"', '[[flows.deploy.steps]]\nid = "early"\naction = "svc"\n'
                             'params = {op = "stop", host = "{host}", unit = "b.service"}\n[[flows.deploy.steps]]\nid = "go"')
        self.refuse("step early runs before anyone accepts, but svc isn't marked", early)
        self.refuse("only read-only actions .* can be before_accept", extra=EXTRA.replace('revert = "none"\nflow_only', 'revert = "transient"\nflow_only'))
        gate = FLOW.replace('[[flows.deploy.steps]]\nid = "go"', '[[flows.deploy.steps]]\nid = "ask"\n'
                            'gate = {choices = ["a"], on_timeout = "a"}\n[[flows.deploy.steps]]\nid = "go"')
        self.refuse("gate ask comes before the accept step go", gate)
        handler = FLOW.replace('[[flows.deploy.steps]]\nid = "go"', '[[flows.deploy.steps.on_failure]]\nid = "h"\naction = "echo"\n'
                               'params = {word = "h"}\n[[flows.deploy.steps]]\nid = "go"')
        self.refuse("it can't have failure steps", handler)
        self.refuse("only one accept step", FLOW + '[[flows.deploy.steps]]\nid = "again"\naccept = {boss = "required(5m)"}\n')
        # irreversible flows need a required human
        soft = SOFT.replace('description = "A code', 'irreversible_ok = "because"\ndescription = "A code')
        self.refuse("declares irreversible_ok, so its accept step must have a required human", soft)
        make_config(extra=EXTRA + soft.replace('boss = "optional(5m)"', 'boss = "required(5m)"'))

    def test_bad_accept_lists(self):
        for setting in ("yes", "optional", "required(5)", "optional(0m)", "required(5h)", "Required(5m)"):
            self.refuse("use .no., .optional", FLOW.replace("required(30m)", setting))
        self.refuse("unknown entities \\['nobody'\\]", FLOW.replace("requester =", "nobody ="))
        self.refuse("accept asks nobody", SOFT.replace("optional(10m)", "no").replace("optional(5m)", "no"))
        self.refuse("show must name an earlier step", FLOW.replace('show = "preview"', 'show = "change"'))
        self.refuse("an accept step has no \\['gate'\\]", FLOW.replace('show = "preview"', 'gate = {choices = ["a"], on_timeout = "a"}'))
        self.refuse("code_at must be one of", FLOW.replace('code_at = "accept"', 'code_at = "never"'))
        self.refuse("a failure path can't wait", FLOW + '[[flows.deploy.on_failure]]\nid = "x"\naccept = {boss = "required(5m)"}\n')

    def test_bad_entities(self):
        self.refuse("only one human entity", extra=EXTRA + '[entities.other]\nkind = "human"\n')
        self.refuse("give exactly kind", extra=EXTRA.replace('kind = "human"', 'kind = "robot"'))
        self.refuse("not be 'requester'", extra=EXTRA.replace("[entities.boss]", "[entities.requester]"))

    def test_the_fingerprint_covers_the_accept_list(self):
        def fp(flow, name="deploy", extra=EXTRA, **params):
            return plan_flow(make_config(extra=extra + flow)[0], name, params).fingerprint
        args = {"host": "gpu-01", "code": "0"}
        base = fp(FLOW, **args)
        self.assertEqual(base, fp(FLOW, **args))
        for other in (FLOW.replace("180m", "10m"), FLOW.replace("required(30m)", "optional(30m)"), FLOW.replace("required(30m)", "no")):
            self.assertNotEqual(base, fp(other, **args))
        soft = SOFT.replace("optional(5m)", "required(5m)")
        self.assertNotEqual(fp(soft, "soft"), fp(soft.replace('description = "A code', 'code_at = "accept"\ndescription = "A code'), "soft"))

    def test_flows_without_an_accept_step_keep_their_fingerprint(self):
        """The digest gained keys only for accept steps: an old flow's fingerprint must not move with the release."""
        plan = plan_flow(make_config(extra=ACTIONS + '[flows.f]\n[[flows.f.steps]]\nid = "a"\naction = "echo"\nparams = {word = "x"}\n')[0], "f", {})
        self.assertNotIn("accept", json.dumps([s.digest() for s in plan.steps]))
        self.assertIsNone(plan.accept_step)

    def test_cant_be_preapproved(self):
        self.refuse("preapproved rule d: ", FLOW + '[[preapproved]]\nname = "d"\nflow = "deploy"\nparams = {host = "gpu-01", code = "0"}\n')


class AcceptTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg, self.tmp = make_config(extra=EXTRA + FLOW + SOFT)
        self.now = [1_000_000.0]
        clock = lambda: self.now[0]  # noqa: E731
        self.notifier = AskingNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, TotpGuard(SECRET, self.tmp / "totp.json", clock=clock), self.notifier,
                             AuditLog(self.audit_path), clock=clock)

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    async def until(self, cond, seconds=10):
        end = time.monotonic() + seconds
        while not cond():
            if time.monotonic() > end:
                self.fail("condition never became true")
            await asyncio.sleep(0.005)

    def code(self):
        self.now[0] += 31  # a fresh TOTP window: a code is used once
        return totp(KEY, self.now[0])

    def events(self, event):
        return [e for e in map(json.loads, self.audit_path.read_text().splitlines()) if e["event"] == event]

    async def deploy(self, code="0", host="gpu-01"):
        run = await self.broker.submit_flow({"flow": "deploy", "params": {"host": host, "code": code}, "reason": "PR 7"}, "c")
        await self.until(lambda: run.gate is not None or run.status in broker_mod.TERMINAL)
        return run

    async def to_human(self, run):
        self.broker.answer_gate(run.id, "go", "accept", "two changes, as expected")
        await self.until(lambda: self.notifier.asked)

    async def soft(self):
        run = await self.broker.submit_flow({"flow": "soft", "reason": "r"}, "c")
        self.broker.approve_flow(run.id, APPROVER, self.code())
        await self.until(lambda: run.gate is not None)
        return run

    def assert_nothing_changed(self, run, status):
        self.assertEqual(run.status, status, run.note)
        self.assertIn("nothing was changed", run.note)
        self.assertEqual(run.steps["change"]["status"], "waiting")
        self.assertEqual(run.failure_steps, [])  # nobody approved the failure path either
        self.assertFalse(run.may_change)

    # ----- one code, after the preview

    async def test_preview_then_one_code(self):
        run = await self.deploy()
        self.assertEqual((self.notifier.quiet, self.notifier.flow_posts, self.notifier.asked), ([run.id], [], []))  # no notification yet
        self.assertEqual((run.gate["phase"], run.gate["show"]["text"]), ("waiting", "gpu-01: 2 changes"))
        self.assertIsNone(run.decided_by)
        await self.to_human(run)
        self.assertEqual(run.gate["phase"], "review")
        self.assertEqual(run.steps["change"]["status"], "waiting")
        self.assertIn("Accepted flow", self.broker.accept_flow(run.id, "go", APPROVER, self.code()))
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["change"]["result"].stdout.strip(), "svc stop gpu-01 a.service")
        self.assertEqual((run.decided_by, self.notifier.asked), (APPROVER, [run.id]))
        self.assertEqual(run.steps["go"]["chosen_by"], "requester: accept (answered), boss: accept (with the code)")
        answers = self.events("accept_answered")
        self.assertEqual([(a["entity"], a["answer"], a["fingerprint"]) for a in answers],
                         [("requester", "accept", run.plan.fingerprint), ("boss", "accept", run.plan.fingerprint)])
        self.assertEqual(len(answers[1]["shown_sha256"]), 64)

    async def test_the_code_is_checked(self):
        run = await self.deploy()
        with self.assertRaisesRegex(DecisionError, "isn't waiting for you"):  # not its turn yet
            self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        await self.to_human(run)
        for user, code, why in ((666, self.code(), "not an approver"), (APPROVER, "000000", "not accepted"), (APPROVER, "", "not accepted")):
            with self.assertRaisesRegex(DecisionError, why):
                self.broker.accept_flow(run.id, "go", user, code)
        self.assertFalse(run.may_change)
        with self.assertRaisesRegex(DecisionError, "use Accept or Deny"):  # the gate buttons are no way around it
            self.broker.choose_gate(run.id, "go", "accept", APPROVER)
        with self.assertRaisesRegex(DecisionError, "no answer waiting"):
            self.broker.review_gate(run.id, "go", True, APPROVER)
        with self.assertRaisesRegex(DecisionError, "already"):  # nor is the start form
            self.broker.approve_flow(run.id, APPROVER, self.code())
        code = self.code()
        self.broker.accept_flow(run.id, "go", APPROVER, code)
        with self.assertRaisesRegex(DecisionError, "already settled"):
            self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)

    async def test_nothing_to_change_asks_nobody(self):
        run = await self.deploy(code="10")
        await self.broker.drain()
        self.assertEqual((run.status, run.note), (Status.SUCCEEDED, "there was nothing to accept; nothing was changed"))
        self.assertEqual((run.steps["go"]["status"], run.steps["change"]["status"]), ("skipped", "waiting"))
        self.assertEqual(self.notifier.asked, [])

    async def test_a_failed_preview_runs_no_failure_path(self):
        run = await self.deploy(code="3")
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.FAILED)
        self.assertIn("step preview failed (exit 3)", run.note)

    # ----- the outcome table

    async def test_anyone_can_stop_it(self):
        run = await self.deploy()
        self.broker.answer_gate(run.id, "go", "deny", "it would touch another machine")
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.ABORTED)
        self.assertEqual(self.notifier.asked, [])
        run = await self.deploy()
        await self.to_human(run)
        self.assertIn("Nothing was changed", self.broker.deny_accept(run.id, "go", APPROVER))
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.DENIED)

    async def test_required_silence_stops_it(self):
        run = await self.deploy()
        self.now[0] += 30 * 60
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.ABORTED)
        self.assertIn("requester didn't answer in time", run.note)
        run = await self.deploy()
        await self.to_human(run)
        self.now[0] += 180 * 60 - 1
        await asyncio.sleep(0.05)
        self.assertIsNotNone(run.gate)  # the human's time started when it was asked
        self.now[0] += 1
        with self.assertRaisesRegex(DecisionError, "already settled"):
            self.broker.accept_flow(run.id, "go", APPROVER, totp(KEY, self.now[0]))
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.EXPIRED)

    async def test_optional_silence_goes_ahead(self):
        run = await self.soft()
        self.assertEqual(self.notifier.flow_posts, [run.id])  # its code is given at the start, as for other flows
        self.now[0] += 600
        await self.until(lambda: self.notifier.asked)
        self.now[0] += 300
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["go"]["chosen_by"], "requester: accept (no answer in time), boss: accept (no answer in time)")

    async def test_optional_human_can_answer_without_another_code(self):
        run = await self.soft()
        await self.to_human(run)
        self.broker.accept_flow(run.id, "go", APPROVER)
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.now[0] += 60
        run = await self.soft()
        self.broker.answer_gate(run.id, "go", "accept", "fine")
        await self.until(lambda: len(self.notifier.asked) == 2)
        self.broker.deny_accept(run.id, "go", APPROVER)
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.DENIED)

    # ----- Discord down

    async def test_silence_doesnt_count_when_the_human_cant_be_reached(self):
        run = await self.soft()
        self.notifier.up = False
        await self.to_human(run)
        self.now[0] += 300
        await self.until(lambda: run.gate["accept"][1]["required"])
        self.assertFalse(run.may_change)
        self.notifier.up = True
        self.broker.accept_flow(run.id, "go", APPROVER)  # back up: a real answer is needed, and works
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual(len(self.events("accept_now_required")), 1)

    async def test_an_undelivered_question_is_asked_again(self):
        run = await self.soft()
        self.notifier.down = True
        self.broker.answer_gate(run.id, "go", "accept", "fine")
        await self.until(lambda: run.gate["phase"] == "review")
        self.now[0] += 400  # longer than the human's 5 minutes, but nobody got the question
        await asyncio.sleep(0.05)
        self.assertFalse(run.may_change)
        self.notifier.down = False
        self.now[0] += 31
        await self.until(lambda: self.notifier.asked)
        self.assertEqual(run.gate["review_deadline"], self.now[0] + 300)
        self.broker.deny_accept(run.id, "go", APPROVER)
        await self.broker.drain()
        run = await self.soft()
        self.notifier.down = True
        self.broker.answer_gate(run.id, "go", "accept", "fine")
        await self.until(lambda: run.gate["phase"] == "review")
        self.now[0] += 601  # request_ttl_seconds: give up
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.ERROR)
        self.assertIn("couldn't reach boss", run.note)

    # ----- waiting changes nothing and holds nothing up

    async def test_no_locks_until_it_is_accepted(self):
        run = await self.deploy()
        req = await self.broker.submit({"action": "hold", "params": {"host": "gpu-01", "seconds": "1"}, "reason": "r"}, "c")
        self.broker.approve(req.id, APPROVER, self.code())  # the same machine: not locked by a waiting flow
        await self.to_human(run)
        await self.until(lambda: req.status is Status.RUNNING)
        with self.assertRaisesRegex(DecisionError, "still running on gpu-01. Try again"):
            self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        await self.until(lambda: req.status is Status.SUCCEEDED)
        self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        with self.assertRaisesRegex(RequestError, "locked by flow"):  # accepted: locked from this moment
            await self.broker.submit({"action": "hold", "params": {"host": "gpu-01", "seconds": "1"}, "reason": "r"}, "c")
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)

    async def test_a_self_update_may_interrupt_a_waiting_flow(self):
        run = await self.deploy()
        req = await self.broker.submit({"action": "self-update", "params": {"tag": "v1.0"}, "reason": "r"}, "c")
        self.broker.approve(req.id, APPROVER, self.code())
        journal = json.loads(self.broker._journal_path(run.id).read_text())
        self.assertEqual((journal["asking"], journal["may_change"]), (True, False))
        paths = su.Paths(spool=self.tmp / "state" / "update-request.json")
        state = {"state_dir": str(self.cfg.state_dir)}
        self.assertEqual(su.broker_flows(paths, state), [])
        after = Broker(self.cfg, TotpGuard(SECRET, None), AskingNotifier(), AuditLog(None))
        (report,) = after.recover_interrupted()
        self.assertIn("nothing was changed; ask for it again", report)
        self.assertNotIn("failure path", report)
        self.broker.answer_gate(run.id, "go", "deny", "cleanup")

    async def test_no_start_and_no_accept_while_the_broker_updates(self):
        run = await self.deploy()
        await self.to_human(run)
        self.broker.updating = lambda: "the broker is updating itself"
        with self.assertRaisesRegex(DecisionError, "updating itself"):
            self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        self.broker.deny_accept(run.id, "go", APPROVER)
        await self.broker.drain()
        with self.assertRaisesRegex(RateLimited, "updating itself"):
            await self.deploy()

    async def test_the_requester_can_withdraw(self):
        run = await self.deploy()
        await self.to_human(run)
        with self.assertRaisesRegex(RequestError, "already has an answer"):
            self.broker.answer_gate(run.id, "go", "accept", "again")
        self.broker.answer_gate(run.id, "go", "deny", "a newer PR was merged")
        with self.assertRaisesRegex(DecisionError, "isn't waiting for you"):
            self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.ABORTED)
        self.assertIn("withdrawn by the requester", run.note)

    async def test_abort_while_waiting(self):
        run = await self.deploy()
        self.assertIn("Nothing has been changed", self.broker.abort_flow(run.id, APPROVER))
        await self.broker.drain()
        self.assert_nothing_changed(run, Status.ABORTED)

    async def test_starting_without_a_code_counts_against_the_hourly_limit(self):
        for _ in range(5):  # helpers: max_requests_per_hour = 5
            await self.deploy(code="10")
            await self.broker.drain()
        with self.assertRaisesRegex(RateLimited, "too many requests"):
            await self.deploy(code="10")

    async def test_a_changing_step_never_runs_before_the_accept(self):
        """The config can't express this; the executor refuses it anyway."""
        run = await self.broker.submit_flow({"flow": "deploy", "params": {"host": "gpu-01", "code": "0"}, "reason": "r"}, "c")
        steps = run.plan.steps
        object.__setattr__(run.plan, "steps", (steps[2], steps[0], steps[1]))
        await self.broker.drain()
        self.assertEqual(run.status, Status.ERROR)
        self.assertIn("refused: step change would run before anyone accepted", run.note)
        self.assertEqual((run.steps["change"]["result"], run.failure_steps), (None, []))

    async def test_a_failure_after_the_accept_runs_the_failure_path(self):
        flow = FLOW.replace('id = "change"\naction = "svc"\nparams = {op = "stop", host = "{host}", unit = "a.service"}',
                            'id = "change"\naction = "exit"\nparams = {code = "5"}')
        self.cfg, _ = make_config(extra=EXTRA + flow)
        self.broker.cfg = self.cfg
        run = await self.deploy()
        await self.to_human(run)
        self.broker.accept_flow(run.id, "go", APPROVER, self.code())
        await self.broker.drain()
        self.assertEqual((run.status, [f["id"] for f in run.failure_steps]), (Status.FAILED, ["cleanup"]))

    # ----- what the approver sees

    async def test_the_message(self):
        run = await self.deploy()
        waiting = flow_card(run)
        self.assertEqual((waiting.attention, [a.label for a in waiting.answers]), (CALM, ["Abort…"]))
        self.assertIn("Only read-only steps run until this flow is accepted", waiting.text())
        self.assertNotIn("Changes: nothing", waiting.text())
        await self.to_human(run)
        card = flow_card(run)
        self.assertEqual((card.attention, card.state), (ASKS, ""))  # the buttons say it
        self.assertEqual([(a.label, a.takes_code) for a in card.answers], [("Accept with code", True), ("Deny", False)])
        summary, details = card.sections
        self.assertEqual((summary.name, details.name), ("Summary", "Details"))
        blocks = {b.name: b for b in summary.blocks}
        self.assertIn("gpu-01: 2 changes", blocks["Output of step preview:"].text)
        self.assertIn("two changes, as expected", blocks["Requester's note:"].text)
        self.assertEqual(blocks["Expires at"].at, run.gate["review_deadline"])
        text = card.text()
        self.assertIn("requester (required): accept, answered", text)
        self.assertIn("boss (required): no answer yet", text)
        self.assertNotIn("look host=gpu-01", text)  # only what is still to run
        self.assertIn("svc op=stop host=gpu-01 unit=a.service", text)  # everything the code covers
        self.assertIn("svc op=start host=gpu-01 unit=a.service", text)  # the failure path too
        self.assertIn(run.plan.fingerprint, text)
        self.broker.deny_accept(run.id, "go", APPROVER)
        await self.broker.drain()
        self.assertIn("nothing was changed", flow_card(run).state)
        self.assertEqual(flow_card(run).attention, CALM)

    async def test_what_the_preview_marks_is_always_visible(self):
        run = await self.deploy()
        await self.to_human(run)
        run.gate["show"]["text"] = "\n".join(["gpu-01  ⚠sudo packages", "gpu-02  files", "⚠ = sudo or SSH"])
        self.assertEqual(flow_card(run).warnings, ("gpu-01 ⚠sudo packages",))
        run.gate["show"]["text"] = "\n".join(f"vm-{n} ⚠ssh" for n in range(9))
        self.assertEqual(flow_card(run).warnings[-1], "6 more marked lines are in Summary")
        self.broker.deny_accept(run.id, "go", APPROVER)

    async def test_no_code_button_when_the_code_was_given_at_the_start(self):
        run = await self.soft()
        await self.to_human(run)
        card = flow_card(run)
        self.assertEqual([(a.label, a.takes_code) for a in card.answers], [("Accept", False), ("Deny", False)])
        self.assertIn("Goes ahead without an answer at", card.text())
        self.assertNotIn("Expires at", card.text())
        self.broker.deny_accept(run.id, "go", APPROVER)

    async def test_every_machine_is_listed_when_accepting(self):
        flow = FLOW + '[[flows.deploy.steps]]\nid = "second"\naction = "svc"\nparams = {op = "stop", host = "gpu-02", unit = "a.service"}\n'
        self.broker.cfg = make_config(extra=EXTRA + flow)[0]
        run = await self.deploy()
        await self.to_human(run)
        text = flow_card(run).text()
        self.assertIn("For each machine, in order: gpu-01, gpu-02", text)  # the same steps: said once
        self.assertIn("svc op=stop", text)
        self.assertNotIn("pending", text)
        self.broker.deny_accept(run.id, "go", APPROVER)


class FakeMessage:
    fail_edits = deleted = False

    def __init__(self, sent):
        self.sent, self.edits = sent, []

    async def edit(self, **kw):
        if self.fail_edits:
            raise RuntimeError("edit refused")
        self.edits.append(kw)

    async def delete(self):
        self.deleted = True

    @property
    def view(self):
        """What it shows now."""
        return next((e["view"] for e in reversed(self.edits) if e.get("view")), self.sent.get("view"))


class FakeChannel:
    def __init__(self):
        self.messages = []

    async def send(self, **kw):
        self.messages.append(FakeMessage(kw))
        return self.messages[-1]


class DiscordAcceptTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_new_message_asks_and_the_flow_goes_on_there(self):
        cfg, tmp = make_config(extra=EXTRA + FLOW)
        notifier = DiscordNotifier("token", 42)
        notifier.channel, now = FakeChannel(), time.time()
        broker = notifier.broker = Broker(cfg, TotpGuard(SECRET, None), notifier, AuditLog(None))
        self.assertFalse(notifier.reachable())  # not connected yet
        await notifier.client.on_ready()
        self.assertTrue(notifier.reachable())
        await notifier.client.on_disconnect()
        self.assertFalse(notifier.reachable())
        await notifier.client.on_resumed()
        run = await broker.submit_flow({"flow": "deploy", "params": {"host": "gpu-01", "code": "0"}, "reason": "r"}, "c")
        while run.gate is None:
            await asyncio.sleep(0.005)
        self.assertEqual([m.sent.get("silent") for m in notifier.channel.messages], [True])
        broker.answer_gate(run.id, "go", "accept", "fine")
        while len(notifier.channel.messages) < 2 or not notifier.channel.messages[1].edits:
            await asyncio.sleep(0.005)
        first, second = notifier.channel.messages
        self.assertEqual(second.sent, {"content": "deploy: 0 · gpu-01"})  # this one notifies, with a text for the lock screen
        self.assertEqual([b.label for b in second.view.buttons], ["Accept with code", "Deny"])
        while not (first.edits and not first.edits[-1]["view"].buttons):
            await asyncio.sleep(0.005)
        self.assertIn("newer message", first.edits[-1]["view"].card.state)
        broker.accept_flow(run.id, "go", APPROVER, totp(KEY, now))
        await broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)
        last = second.edits[-1]["view"]
        self.assertEqual((last.buttons, last.card.state), ([], "done"))
        await notifier.client.close()

    async def test_asking_while_disconnected_fails(self):
        notifier = DiscordNotifier("token", 42)
        notifier.channel = FakeChannel()
        with self.assertRaises(RuntimeError):
            await notifier.ask_flow(None)
        await notifier.client.close()


class AcceptClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cfg, self.tmp = make_config(extra=EXTRA + FLOW)
        self.notifier = AskingNotifier()
        self.broker = Broker(cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(None))
        self.runner = make_runner(create_app(self.broker, ""))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        self.env.update(APPROVAL_BROKER_URL=f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", NO_PROXY="*")

    async def asyncTearDown(self):
        await self.broker.drain()
        await self.runner.cleanup()

    async def client(self, *args):
        p = await asyncio.create_subprocess_exec(sys.executable, CLIENT, *args, env=self.env,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await p.communicate()
        return p.returncode, out.decode(), err.decode()

    async def test_run_accept_and_follow(self):
        rc, out, err = await self.client("flow", "run", "deploy", "-p", "host=gpu-01", "-p", "code=0", "--reason", "r")
        self.assertEqual(rc, 4, err)
        self.assertIn("started without a code", err)
        self.assertIn("--- output of step preview\ngpu-01: 2 changes\n---", out)
        self.assertIn("choices: accept, deny", out)
        (run,) = self.broker.flows.values()
        rc, _, err = await self.client("flow", "answer", run.id, "--gate", "go", "--choice", "accept", "--reason", "as expected")
        self.assertEqual(rc, 0, err)
        self.assertIn("answer accept recorded", err)
        while not self.notifier.asked:
            await asyncio.sleep(0.01)
        rc, _, err = await self.client("flow", "status", run.id, "--wait", "--max-wait", "0")
        self.assertEqual(rc, 0, err)
        self.assertIn("waiting at go for boss: required, with the code", err)
        self.broker.accept_flow(run.id, "go", APPROVER, totp(KEY, time.time()))
        rc, out, err = await self.client("flow", "status", run.id, "--wait")
        self.assertEqual(rc, 0, err)
        self.assertIn("=== change (succeeded, exit 0)", out)
        rc, out, _ = await self.client("list")
        self.assertIn("ACCEPT go: requester required(30m), then boss required(180m) (the human enters the code here; none to start)", out)

    async def test_denied_exits_77(self):
        rc, out, err = await self.client("flow", "run", "deploy", "-p", "host=gpu-01", "-p", "code=0", "--reason", "r", "--detach")
        run = self.broker.flows[out.strip()]
        while run.gate is None:
            await asyncio.sleep(0.01)
        self.broker.answer_gate(run.id, "go", "accept", "fine")
        while not self.notifier.asked:
            await asyncio.sleep(0.01)
        self.broker.deny_accept(run.id, "go", APPROVER)
        rc, _, err = await self.client("flow", "status", run.id, "--wait")
        self.assertEqual(rc, 77, err)


if __name__ == "__main__":
    unittest.main()
