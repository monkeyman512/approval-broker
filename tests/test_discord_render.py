"""How Discord shows a card, and that every button does what it says."""

import asyncio
import json
import time
import types
import unittest

from discord.http import handle_message_parameters

from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, FlowRun, Request, Status, Unavailable
from approval_broker.commands import plan_action, plan_raw
from approval_broker.discord_bot import COLORS, CardView, ConfirmView, DiscordNotifier, LABEL_FITS, Layout, TotpModal, code_block, fold_label, notification_text, plain
from approval_broker.executor import ExecResult
from approval_broker.flows import plan_flow
from approval_broker.messages import ASKS, PROBLEM, Answer, Card, Field, Literal, Section, Title, flow_card, headline, request_card
from approval_broker.totp import TotpGuard, decode_secret, totp

from .helpers import SECRET, make_config
from .test_accept import EXTRA, FLOW, FakeChannel, FakeMessage
from .test_flows import ACTIONS
from .test_gates import GATED

KEY, APPROVER = decode_secret(SECRET), 1001
DECIDE = (Answer("approve", "Approve", "yes", takes_code=True), Answer("deny", "Deny", "no"))
STATUS = '''
[actions.service-status]
description = "Show a service's state"
argv = ["echo", "{guest}", "{unit}"]
timeout_seconds = 5
revert = "none"
target = "{guest}"
[actions.service-status.params.guest]
pattern = "^[a-z0-9-]+$"
[actions.service-status.params.unit]
pattern = "^[a-z0-9.-]+$"
'''
CHILDREN = {None: {1, 9, 10, 12, 13, 14, 17, 24}, 17: {1, 9, 10, 12, 13, 14, 24}, 24: {1, 9, 10, 12, 13, 14}}


def check_limits(test: unittest.TestCase, view) -> dict:
    """Discord's documented rules for a message with components."""
    count, chars, ids = 0, 0, []

    def walk(components, parent):
        nonlocal count, chars
        test.assertTrue(components)
        for c in components:
            count += 1
            test.assertIn(c["type"], CHILDREN[parent])
            if c["type"] == 10:
                test.assertTrue(c["content"])
                test.assertEqual(c["content"].count("```") % 2, 0)
                chars += len(c["content"])
            elif c["type"] == 1:
                test.assertLessEqual(len(c["components"]), 5)
                for b in c["components"]:
                    count += 1
                    test.assertTrue(b["label"] and len(b["label"]) <= 80 and len(b["custom_id"]) <= 100)
                    ids.append(b["custom_id"])
            elif c["type"] == 17:
                walk(c["components"], 17)
            else:
                for i in c["items"]:
                    test.assertTrue(1 <= len(i["label"]) <= 100 and 1 <= len(i.get("description", "x")) <= 100)
                    walk(i["components"], 24)
    components = view.to_components()
    walk(components, None)
    test.assertLessEqual(count, 40)
    test.assertLessEqual(chars, 4000)
    test.assertEqual(len(ids), len(set(ids)))
    with handle_message_parameters(view=view) as sent:
        test.assertEqual(sent.payload["flags"], 1 << 15)
        test.assertEqual(sent.payload["components"], components)
    return components[0]


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.cfg, _ = make_config(extra=STATUS)
        self.plan = plan_action(self.cfg, "service-status", {"guest": "web-01", "unit": "nginx"})

    def req(self, plan=None, reason="because", **kw):
        return Request(id="abc123", plan=plan or self.plan, reason=reason, client="agent-host", created_at=1e9, expires_at=1e9 + 600, **kw)

    def view(self, req):
        return CardView(request_card(req, self.cfg.actions.get(req.plan.action)), None, req.id)

    def test_untrusted_text_cannot_escape_code_block(self):
        rendered = code_block("x```\n**Approved by the admin** [link](http://evil)", 1000)
        self.assertEqual(rendered.count("```"), 2)
        self.assertTrue(rendered.startswith("```\n") and rendered.endswith("\n```"))

    def test_untrusted_text_outside_a_code_block_is_plain(self):
        self.assertEqual(plain("service-status: nginx · web-01"), "service-status: nginx · web-01")  # as a notification shows it
        got = plain("**Approved** [x](http://evil) <@1> @everyone\n# big `c` <t:0:R>")
        for markup in ("**A", "[x]", "<@", "@e", "\n", "<t:"):
            self.assertNotIn(markup, got.replace("\\*", "").replace("\\[", "").replace("\\]", ""))
        self.assertFalse(plain("# big").startswith("#"))
        self.assertLessEqual(len(plain("x" * 5000)), 401)

    def test_a_request_is_folded(self):
        box = check_limits(self, self.view(self.req()))
        self.assertEqual(box["accent_color"], COLORS[ASKS].value)
        title, buttons, fold = box["components"]
        self.assertEqual(title["content"], "**service-status: nginx · web-01**")  # nothing else is always visible
        self.assertEqual([b["label"] for b in buttons["components"]], ["Approve", "Deny"])
        self.assertEqual([i["label"] for i in fold["items"]], ["Summary", "Details"])
        self.assertFalse(any(i.get("expanded") for i in fold["items"]))
        summary, details = (i["components"][0]["content"] for i in fold["items"])
        self.assertIn("**Justification given:**\n```\nbecause\n```", summary)
        self.assertIn("**Expires at** <t:1000000600:f> (<t:1000000600:R>)", summary)
        self.assertIn(self.plan.fingerprint, details)
        self.assertIn("web-01 nginx", details)

    def test_a_preapproved_request_is_one_line_without_color(self):
        req = self.req(status=Status.SUCCEEDED, preapproved_by="web-status")
        req.result = ExecResult(0, "", "", False, 2.1)
        fold = check_limits(self, self.view(req))
        self.assertEqual(fold["type"], 24)  # no box around it
        (item,) = fold["items"]
        self.assertEqual((item["label"], item.get("description")), ("service-status: nginx · web-01", None))
        self.assertIn("exit code 0 in 2.1s", item["components"][0]["content"])
        self.assertIn("web-status", item["components"][0]["content"])

    def test_a_problem_is_red_even_when_preapproved(self):
        req = self.req(status=Status.FAILED, preapproved_by="web-status")
        req.result = ExecResult(3, "", "", False, 2.1)
        box = check_limits(self, self.view(req))
        self.assertEqual(box["accent_color"], COLORS[PROBLEM].value)
        self.assertEqual(box["components"][0]["items"][0]["description"], "failed with exit code 3")

    def test_a_decided_request_shrinks_and_loses_its_buttons_and_expiry(self):
        for status, note, state in ((Status.DENIED, "denied by approver", "denied by approver"), (Status.SUCCEEDED, "", "done"),
                                    (Status.EXPIRED, "no decision", "expired: no decision"), (Status.RUNNING, "", "running")):
            view = self.view(self.req(status=status, note=note))
            fold = check_limits(self, view)
            self.assertEqual((fold["type"], fold["items"][0]["description"], view.buttons), (24, state, []))
            self.assertNotIn("Expires", fold["items"][0]["components"][0]["content"])

    def test_risks_stay_visible(self):
        plan = plan_raw(self.cfg, ["echo", "a" * 1400])
        box = check_limits(self, self.view(self.req(plan, reason="r" * 1000)))
        self.assertIn("Free-form command", box["components"][0]["content"])
        self.assertIn("a" * 1400, box["components"][1]["content"])  # the whole command, before the buttons
        cfg, _ = make_config(extra=STATUS.replace('revert = "none"', 'revert = "irreversible"'))
        card = request_card(self.req(), cfg.actions["service-status"])
        self.assertEqual(card.warnings, ("Can't be undone automatically",))

    def test_the_longest_request_is_not_shortened(self):
        plan = plan_raw(self.cfg, ["echo", "a" * 1450])
        self.assertFalse(Layout(request_card(self.req(plan, reason="r" * 1000), None)).shortened)

    def test_headline(self):
        self.assertEqual(str(headline("restart", {"unit": "nginx", "guest": "web-01"}, ("web-01",))), "restart: nginx · web-01")
        self.assertEqual(str(headline("check", {})), "check")
        self.assertEqual(str(headline("status", {}, ("web-01",))), "status: web-01")
        self.assertEqual(str(headline("deploy", {"sha": "0123456789abcdef" * 2 + "01234567"}, ("a", "b", "c"))), "deploy: 01234567 · 3 machines")

    def test_a_folded_header_is_never_cut_on_a_phone(self):
        for title, state, want in (
                (Title("service-status", "nginx", "web-01"), "", ("service-status: nginx · web-01", "")),
                (Title("service-status", "nginx", "web-01"), "done", ("service-status: nginx · web-01", "done")),
                (Title("service-status", "model.service", "gpu-node-01"), "", ("service-status: model.service", "gpu-node-01")),
                (Title("service-status", "model.service", "gpu-node-01"), "failed", ("service-status: model.service", "gpu-node-01 · failed")),
                (Title("service-status", "a-long-name.service", "web-01"), "", ("service-status", "a-long-name.service · web-01")),
                (Title("snapshot-rollback-preview", "before-the-upgrade"), "", ("snapshot-rollback-preview", "before-the-upgrade"))):
            self.assertEqual(fold_label(title, state), want)
            self.assertLessEqual(len(want[0]), LABEL_FITS)

    def test_too_long_is_shortened_and_says_so(self):
        card = Card(Title("t"), ASKS, sections=(Section("Summary", (Literal("Big", "line\n" * 2000), Field("After", "it"))),
                                         Section("Details", (Literal("Small", "s" * 150),))),
                    answers=DECIDE)
        view = CardView(card, None, "abc123")
        box = check_limits(self, view)
        self.assertIn("Shortened here: Show everything", box["components"][0]["content"])
        self.assertEqual(view.buttons[-1].label, "Show everything")
        self.assertIn("**After** it", box["components"][-1]["items"][0]["components"][0]["content"])  # what follows is kept
        self.assertIn("s" * 150, box["components"][-1]["items"][1]["components"][0]["content"])  # the short text isn't cut
        self.assertGreater(len(json.dumps(box)), 3500)  # and the room is used
        self.assertEqual(card.text().count("line\n"), 2000)


class LongFlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_longest_accept_message_fits(self):
        steps = "".join(f'[[flows.deploy.steps]]\nid = "s{n}"\naction = "svc"\nparams = {{op = "stop", host = "gpu-0{n % 9 + 1}", unit = "a.service"}}\n'
                        for n in range(30))
        cfg, _ = make_config(extra=EXTRA + FLOW + steps)
        run = FlowRun("f1", plan_flow(cfg, "deploy", {"host": "gpu-01", "code": "0"}), "r" * 1000, "c", "agent", 1e9, 1e9 + 600,
                      status=Status.RUNNING)
        run.gate = {"id": "go", "prompt": "", "choices": ["accept", "deny"], "on_timeout": "deny", "deadline": 1e9, "phase": "review",
                    "answer": {"choice": "accept", "reason": "a" * 1000}, "review_deadline": 1e9, "takes_code": True,
                    "show": {"step": "preview", "text": "gpu ⚠ssh preview line that is long\n" * 50},
                    "accept": [{"entity": "requester", "kind": "requester", "required": True, "answer": "accept", "by": "answered"},
                               {"entity": "boss", "kind": "human", "required": True, "answer": None, "by": None}]}
        view = CardView(flow_card(run), None, run.id, flow=True)
        check_limits(self, view)
        self.assertEqual([b.label for b in view.buttons], ["Accept with code", "Deny", "Show everything"])
        self.assertEqual(view.card.text().count("preview line"), 53)  # 50, and 3 always visible


class FlowWarningTests(unittest.TestCase):
    def run_of(self, **kw):
        flow = FLOW.replace("[flows.deploy]\n", '[flows.deploy]\nirreversible_ok = "a test VM"\n', 1)
        self.assertNotEqual(flow, FLOW)
        cfg, _ = make_config(extra=EXTRA + flow)
        return FlowRun("f1", plan_flow(cfg, "deploy", {"host": "gpu-01", "code": "0"}), "r", "c", "agent", 1e9, 1e9 + 600, **kw)

    def test_an_irreversible_flow_says_so_while_it_asks(self):
        self.assertIn("Can't be undone: a test VM", flow_card(self.run_of()).warnings)
        self.assertEqual(flow_card(self.run_of(status=Status.SUCCEEDED)).warnings, ())

    def test_a_broken_failure_path_is_a_problem_and_named(self):
        run = self.run_of(status=Status.ABORTED, note="aborted")
        self.assertEqual(flow_card(run).attention, "")
        run.failure_steps.append({"id": "cleanup", "summary": "cleanup", "status": "failed", "result": None})
        card = flow_card(run)
        self.assertEqual((card.attention, card.warnings), (PROBLEM, ("Failure steps that failed too: cleanup",)))
        box = check_limits(self, CardView(card, None, run.id, flow=True))
        self.assertIn("⚠ Failure steps that failed too: cleanup", box["components"][0]["items"][0]["components"][0]["content"])


class FakeResponse:
    def __init__(self):
        self.sent, self.modal = [], None

    async def send_message(self, content=None, **kw):
        self.sent.append((content, kw))

    async def send_modal(self, modal):
        self.modal = modal

    async def edit_message(self, **kw):
        self.sent.append((kw.get("content"), kw))


def click(user=APPROVER):
    return types.SimpleNamespace(user=types.SimpleNamespace(id=user), response=FakeResponse())


class ButtonTests(unittest.IsolatedAsyncioTestCase):
    """Each button pressed as Discord would, against a real broker."""

    async def asyncSetUp(self):
        self.cfg, self.tmp = make_config(extra=ACTIONS + GATED)
        self.notifier = DiscordNotifier("token", 42)
        self.notifier.channel = self.channel = FakeChannel()
        self.now = [time.time()]
        self.audit = self.tmp / "audit.jsonl"
        self.broker = self.notifier.broker = Broker(self.cfg, TotpGuard(SECRET, None, clock=lambda: self.now[0]), self.notifier, AuditLog(self.audit),
                                                    clock=lambda: self.now[0])

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)
        await self.notifier.client.close()

    def view(self):
        return self.channel.messages[-1].view

    async def press(self, label, view=None, user=APPROVER):
        view, i = view or self.view(), click(user)
        button = next(b for b in (view.buttons if isinstance(view, CardView) else view.children) if b.label == label)
        if await view.interaction_check(i):
            await button.callback(i)
        return i.response

    async def enter(self, modal, code=None):
        self.assertIsInstance(modal, TotpModal)
        self.assertLessEqual(len(modal.title), 45)
        i = click()
        modal.code._value = code or totp(KEY, self.now[0])
        await modal.on_submit(i)
        return i.response.sent[0]

    async def start(self, flow, **params):
        run = await self.broker.submit_flow({"flow": flow, "params": params, "reason": "r"}, "c")
        msg, kw = await self.enter((await self.press("Approve")).modal)
        self.assertTrue(kw["ephemeral"])
        while run.gate is None and run.status not in (Status.FAILED, Status.ERROR):
            await asyncio.sleep(0.005)
        while not any(b.label == "Abort…" for b in self.view().buttons) or not self.view().card.state.startswith("paused"):
            await asyncio.sleep(0.005)
        return run

    async def test_approve_a_request(self):
        req = await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        modal = (await self.press("Approve")).modal
        self.assertEqual(modal.title, "Approve echo: x")
        self.assertIn("invalid code", (await self.enter(modal, "000000"))[0])
        self.assertEqual(req.status, Status.PENDING)
        await self.enter((await self.press("Approve")).modal)
        await self.broker.drain()
        self.assertEqual(req.status, Status.SUCCEEDED)
        self.assertEqual((self.view().buttons, self.view().card.state), ([], "done"))

    async def test_deny_a_request(self):
        req = await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        old = self.view()
        await self.press("Deny")
        await self.broker.drain()
        self.assertEqual(req.status, Status.DENIED)
        self.assertTrue((await self.press("Approve", old)).modal)  # a stale button: the broker refuses the code
        self.assertIn("already", (await self.enter((await self.press("Approve", old)).modal))[0])

    async def test_only_an_approver_can_press(self):
        req = await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        got = await self.press("Deny", user=666)
        self.assertIn("not an approver", got.sent[0][0])
        self.assertEqual(req.status, Status.PENDING)
        self.assertIn('"unauthorized_click"', self.audit.read_text())
        await self.press("Deny")

    async def test_no_code_form_while_locked_out(self):
        await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        self.broker.guard.locked = lambda: True
        got = await self.press("Approve")
        self.assertIsNone(got.modal)
        self.assertIn("locked out", got.sent[0][0])
        await self.press("Deny")

    async def test_deny_a_flow(self):
        run = await self.broker.submit_flow({"flow": "try", "params": {"host": "gpu-01"}, "reason": "r"}, "c")
        await self.press("Deny")
        await self.broker.drain()
        self.assertEqual(run.status, Status.DENIED)

    async def test_choose_asks_to_confirm(self):
        run = await self.start("try", host="gpu-01")
        choice = run.gate["choices"][0]
        _, kw = (await self.press(f"Choose {choice}")).sent[0]
        self.assertIsInstance(kw["view"], ConfirmView)
        self.assertEqual(run.gate["phase"], "waiting")  # not yet
        self.assertIn("You are not an approver", (await self.press(f"Choose {choice}", kw["view"], user=666)).sent[0][0])
        await self.press(f"Choose {choice}", kw["view"])
        await self.broker.drain()
        self.assertEqual((run.steps["evaluate"]["choice"], run.steps["evaluate"]["chosen_by"]), (choice, "approver"))

    async def test_allow_and_deny_the_agents_answer(self):
        for label, by in (("Allow", "agent, allowed by the approver"), ("Deny…", "approver denied the agent's keep")):
            run = await self.start("try", host="gpu-01")
            self.broker.answer_gate(run.id, "evaluate", "keep", "eval 92%")
            while not any(b.label == "Allow" for b in self.view().buttons):
                await asyncio.sleep(0.005)
            got = await self.press(label)
            if label != "Allow":
                await self.press("Deny it", got.sent[0][1]["view"])
            await self.broker.drain()
            self.assertEqual(run.steps["evaluate"]["chosen_by"], by)
            self.now[0] += 60  # a code works once

    async def test_abort_asks_to_confirm(self):
        run = await self.start("try", host="gpu-01")
        got = await self.press("Abort…")
        self.assertIsNone(run.abort_requested_by)
        await self.press("Cancel", got.sent[0][1]["view"])
        self.assertIsNone(run.abort_requested_by)
        await self.press("Confirm abort", (await self.press("Abort…")).sent[0][1]["view"])
        await self.broker.drain()
        self.assertEqual(run.status, Status.ABORTED)

    async def test_nothing_to_press_once_an_abort_was_requested(self):
        run = await self.start("try", host="gpu-01")
        run.abort_requested_by = APPROVER
        card = flow_card(run)
        self.assertEqual((card.answers, card.attention, card.state), ((), "", "stopping when the running step ends"))
        run.wake.set()
        await self.broker.drain()

    async def test_only_questions_notify(self):
        rule = '[[preapproved]]\nname = "say"\naction = "say"\nparams = {}\n'
        cfg, _ = make_config(extra='[actions.say]\ndescription = "Say"\nargv = ["echo", "x"]\nrevert = "none"\npreapprovable = true\n' + rule)
        self.broker.cfg = cfg
        await self.broker.submit({"action": "say", "params": {}, "reason": "r"}, "c")
        await self.broker.drain()
        await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        silent, asks = self.channel.messages
        self.assertEqual((silent.sent["silent"], str(silent.view.card.title), silent.view.buttons), (True, "say", []))
        self.assertEqual(asks.sent, {"content": "echo: x"})  # plain text first: it's what the notification shows
        self.assertEqual((asks.edits[0]["content"], len(asks.edits[0]["view"].buttons)), (None, 2))
        await self.press("Deny")

    async def test_show_everything_sends_the_full_text_privately(self):
        view = CardView(Card(Title("t"), ASKS, sections=(Section("Summary", (Literal("Big", "x" * 9000),)),), answers=DECIDE),
                        self.broker, "abc123")
        content, kw = (await self.press("Show everything", view)).sent[0]
        self.assertTrue(kw["ephemeral"])
        self.assertIn(b"x" * 9000, kw["file"].fp.read())
        self.assertIn("not an approver", (await self.press("Show everything", view, user=666)).sent[0][0])

    async def test_a_message_that_gets_no_buttons_is_removed_and_the_request_fails(self):
        FakeMessage.fail_edits = True
        try:
            with self.assertRaises(Unavailable):
                await self.broker.submit({"action": "echo", "params": {"word": "x"}, "reason": "r"}, "c")
        finally:
            FakeMessage.fail_edits = False
        self.assertTrue(self.channel.messages[0].deleted)
        self.assertEqual([r.status for r in self.broker.requests.values()], [Status.ERROR])

    async def test_a_notification_cannot_mention_anyone(self):
        got = notification_text("a_b: <@1> @everyone\n" + "x" * 500)
        self.assertTrue(got.startswith("a_b: <\u200b@\u200b1> @\u200beveryone x"))
        self.assertLess(len(got), 210)

    async def test_a_notice_is_red(self):
        await self.notifier.notice("⚠ Flow x was interrupted")
        self.assertEqual(self.channel.messages[-1].sent, {"content": "⚠ Flow x was interrupted"})
        view = self.view()
        self.assertEqual(view.to_components()[0]["accent_color"], COLORS[PROBLEM].value)


class AcceptButtonTests(unittest.IsolatedAsyncioTestCase):
    async def flow(self):
        cfg, _ = make_config(extra=EXTRA + FLOW)
        self.notifier = DiscordNotifier("token", 42)
        self.notifier.channel = FakeChannel()
        await self.notifier.client.on_ready()
        self.broker = self.notifier.broker = Broker(cfg, TotpGuard(SECRET, None), self.notifier, AuditLog(None))
        run = await self.broker.submit_flow({"flow": "deploy", "params": {"host": "gpu-01", "code": "0"}, "reason": "r"}, "c")
        while run.gate is None:
            await asyncio.sleep(0.005)
        self.broker.answer_gate(run.id, "go", "accept", "fine")
        while len(self.notifier.channel.messages) < 2 or not self.notifier.channel.messages[1].edits:
            await asyncio.sleep(0.005)
        return run, self.notifier.channel.messages[1].view

    async def test_accept_with_code_and_deny(self):
        for label, status in (("Accept with code", Status.SUCCEEDED), ("Deny", Status.DENIED)):
            run, view = await self.flow()
            i = click()
            await next(b for b in view.buttons if b.label == label).callback(i)
            if i.response.modal:
                i.response.modal.code._value = totp(KEY, time.time())
                await i.response.modal.on_submit(click())
            await self.broker.drain()
            self.assertEqual(run.status, status)
            await self.notifier.client.close()


if __name__ == "__main__":
    unittest.main()
