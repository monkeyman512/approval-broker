"""Pause points (gates): a flow waits for the agent's answer, with a safe default and per-choice review."""

import asyncio
import json
import os
import sys
import time
import unittest

from aiohttp import web

from approval_broker import broker as broker_mod
from approval_broker.api import create_app, make_runner
from approval_broker.audit import AuditLog
from approval_broker.broker import Broker, DecisionError, Status
from approval_broker.commands import RequestError
from approval_broker.config import ConfigError
from approval_broker.discord_bot import render_flow_embed
from approval_broker.flows import plan_flow
from approval_broker.totp import TotpGuard, totp

from .helpers import SECRET, make_config
from .test_api_client import CLIENT
from .test_broker import APPROVER
from .test_flows import ACTIONS, FlowNotifier
from .test_totp import KEY

broker_mod.GATE_POLL_SECONDS = 0.01

GATED = """
[flows.try]
description = "Change, let the agent evaluate, keep or revert"
[flows.try.params.host]
pattern = "^[a-z0-9-]+$"
[[flows.try.steps]]
id = "change"
action = "svc"
params = {op = "stop", host = "{host}", unit = "a.service"}
[[flows.try.steps]]
id = "evaluate"
gate = {prompt = "Run the eval, then keep or revert.", choices = ["keep", "revert"], timeout_minutes = 30, on_timeout = "revert", review = {keep = "block-allow"}, review_minutes = 5}
[[flows.try.steps]]
id = "undo"
action = "svc"
params = {op = "start", host = "{host}", unit = "a.service"}
when = {gate = "evaluate", choice = ["revert"]}
[[flows.try.steps]]
id = "done"
action = "echo"
params = {word = "done"}

[flows.strict]
description = "Keep needs an explicit allow"
[[flows.strict.steps]]
id = "ask"
gate = {choices = ["keep", "revert"], on_timeout = "revert", review = {keep = "block-deny"}}
[[flows.strict.steps]]
id = "kept"
action = "echo"
params = {word = "kept"}
when = {gate = "ask", choice = ["keep"]}

[flows.shown]
description = "The gate shows the preview step's output"
[[flows.shown.steps]]
id = "preview"
action = "svc"
params = {op = "restart", host = "gpu-01", unit = "a.service"}
[[flows.shown.steps]]
id = "go"
gate = {choices = ["apply", "stop"], on_timeout = "stop", review = {apply = "block-deny"}, show = "preview"}

[flows.quick]
description = "Answers that need no review"
[[flows.quick.steps]]
id = "ask"
gate = {choices = ["a", "b"], on_timeout = "b", review = {a = "none"}}
[[flows.quick.steps]]
id = "for-a"
action = "echo"
params = {word = "aaa"}
when = {gate = "ask", choice = ["a"]}
"""


class GateConfigTests(unittest.TestCase):
    def test_parsed_with_defaults(self):
        cfg, _ = make_config(extra=ACTIONS + GATED, policy='gate_review = "block-deny"\ngate_review_minutes = 7')
        g = cfg.flows["try"].steps[1].gate
        self.assertEqual((g.choices, g.on_timeout, g.timeout_seconds), (("keep", "revert"), "revert", 1800))
        self.assertEqual(g.review, {"keep": "block-allow", "revert": "none"})  # on_timeout's default is none
        q = cfg.flows["quick"].steps[0].gate
        self.assertEqual(q.review, {"a": "none", "b": "none"})
        s = cfg.flows["strict"].steps[0].gate
        self.assertEqual((s.review, s.review_seconds, s.timeout_seconds), ({"keep": "block-deny", "revert": "none"}, 420, 1800))

    def test_bad_gates_are_refused(self):
        base = '[flows.f]\n[[flows.f.steps]]\nid = "g"\ngate = {gate}\n'
        cases = [
            ('{choices = ["a"], on_timeout = "b"}', "on_timeout must be one of its choices"),
            ('{choices = [], on_timeout = "a"}', "choices must be a list of distinct names"),
            ('{choices = ["a", "a"], on_timeout = "a"}', "choices must be a list of distinct names"),
            ('{choices = ["a"], on_timeout = "a", review = {a = "maybe"}}', "gate.review maps choices"),
            ('{choices = ["a"], on_timeout = "a", review = {z = "none"}}', "gate.review maps choices"),
            ('{choices = ["a"], on_timeout = "a", surprise = 1}', "unknown keys in gate"),
        ]
        cases += [('{choices = ["a"], on_timeout = "a", show = "later"}', "gate.show must name an earlier step"),
                  ('{choices = ["a"], on_timeout = "a", show = 3}', "gate.show must name an earlier step")]
        for gate, why in cases:
            with self.subTest(why):
                with self.assertRaisesRegex(ConfigError, why):
                    make_config(extra=ACTIONS + base.replace("{gate}", gate))
        with self.assertRaisesRegex(ConfigError, "when.choice must be"):
            make_config(extra=ACTIONS + base.replace("{gate}", '{choices = ["a"], on_timeout = "a"}')
                        + '[[flows.f.steps]]\nid = "x"\naction = "echo"\nparams = {word = "x"}\nwhen = {gate = "g", choice = ["z"]}\n')
        with self.assertRaisesRegex(ConfigError, "when.gate must name an earlier gate"):
            make_config(extra=ACTIONS + '[flows.f]\n[[flows.f.steps]]\nid = "x"\naction = "echo"\nparams = {word = "x"}\n'
                        'when = {gate = "nope", choice = ["a"]}\n')
        with self.assertRaisesRegex(ConfigError, "a failure path can't wait"):
            make_config(extra=ACTIONS + '[flows.f]\n[[flows.f.steps]]\nid = "x"\naction = "echo"\nparams = {word = "x"}\n'
                        '[[flows.f.on_failure]]\nid = "g"\ngate = {choices = ["a"], on_timeout = "a"}\n')
        with self.assertRaisesRegex(ConfigError, "can't be pre-approved"):
            make_config(extra=ACTIONS + GATED + '[[preapproved]]\nname = "q"\nflow = "quick"\nparams = {}\n')

    def test_show_must_be_an_earlier_action_step(self):
        flow = ('[flows.f]\n[[flows.f.steps]]\nid = "first"\ngate = {choices = ["a"], on_timeout = "a"}\n'
                '[[flows.f.steps]]\nid = "second"\ngate = {choices = ["a"], on_timeout = "a", show = "first"}\n')
        with self.assertRaisesRegex(ConfigError, "gate.show must name an earlier step that runs an action"):
            make_config(extra=ACTIONS + flow)
        cfg, _ = make_config(extra=ACTIONS + GATED)
        self.assertEqual(cfg.flows["shown"].steps[1].gate.show, "preview")
        plan = plan_flow(cfg, "shown", {})
        self.assertEqual(plan.view()["steps"][1]["gate"]["show"], "preview")
        cfg2, _ = make_config(extra=ACTIONS + GATED.replace(', show = "preview"', ""))
        self.assertNotEqual(plan.fingerprint, plan_flow(cfg2, "shown", {}).fingerprint)

    def test_the_plan_covers_the_gate(self):
        cfg, _ = make_config(extra=ACTIONS + GATED)
        plan = plan_flow(cfg, "try", {"host": "gpu-01"})
        self.assertIn("pause: Run the eval", plan.steps[1].summary())
        self.assertEqual(plan.targets, ("gpu-01",))
        cfg2, _ = make_config(extra=ACTIONS + GATED.replace("timeout_minutes = 30", "timeout_minutes = 45"))
        self.assertNotEqual(plan.fingerprint, plan_flow(cfg2, "try", {"host": "gpu-01"}).fingerprint)


class GateBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg, self.tmp = make_config(extra=ACTIONS + GATED)
        self.now = [1_000_000.0]
        clock = lambda: self.now[0]  # noqa: E731
        self.notifier = FlowNotifier()
        self.audit_path = self.tmp / "audit.jsonl"
        self.broker = Broker(self.cfg, TotpGuard(SECRET, self.tmp / "totp.json", clock=clock), self.notifier,
                             AuditLog(self.audit_path), clock=clock)

    async def asyncTearDown(self):
        await asyncio.wait_for(self.broker.drain(), 30)

    async def start(self, name, **params):
        run = await self.broker.submit_flow({"flow": name, "params": params, "reason": "testing"}, "c")
        self.now[0] += 31  # a fresh TOTP window: a code is used once
        self.broker.approve_flow(run.id, APPROVER, totp(KEY, self.now[0]))
        await self.until(lambda: run.gate is not None or run.status in broker_mod.TERMINAL)
        return run

    async def until(self, cond, seconds=10):
        end = time.monotonic() + seconds
        while not cond():
            if time.monotonic() > end:
                self.fail("condition never became true")
            await asyncio.sleep(0.01)

    def events(self):
        return [json.loads(line)["event"] for line in self.audit_path.read_text().splitlines()]

    async def test_keep_goes_ahead_after_review_unless_denied(self):
        run = await self.start("try", host="gpu-01")
        self.assertEqual((run.gate["id"], run.gate["phase"]), ("evaluate", "waiting"))
        self.broker.answer_gate(run.id, "evaluate", "keep", "eval 92% vs 88% baseline")
        self.assertEqual((run.gate["phase"], run.gate["review_mode"]), ("review", "block-allow"))
        self.now[0] += 301  # nobody objects within the 5 minutes
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["evaluate"]["choice"], "keep")
        self.assertEqual(run.steps["undo"]["status"], "skipped")
        self.assertEqual(run.steps["done"]["status"], "succeeded")
        self.assertIn("gate_answered", self.events())

    async def test_denied_answer_takes_the_safe_default(self):
        run = await self.start("try", host="gpu-01")
        self.broker.answer_gate(run.id, "evaluate", "keep", "looks fine")
        self.assertIn("denied keep; taking revert", self.broker.review_gate(run.id, "evaluate", False, APPROVER))
        await self.broker.drain()
        self.assertEqual(run.steps["evaluate"]["choice"], "revert")
        self.assertIn("approver denied", run.steps["evaluate"]["chosen_by"])
        self.assertEqual(run.steps["undo"]["result"].stdout.strip(), "svc start gpu-01 a.service")

    async def test_no_answer_takes_on_timeout(self):
        run = await self.start("try", host="gpu-01")
        self.now[0] += 1801
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED)
        self.assertEqual((run.steps["evaluate"]["choice"], run.steps["evaluate"]["chosen_by"]), ("revert", "timeout (no answer)"))
        self.assertEqual(run.steps["undo"]["status"], "succeeded")

    async def test_waiting_doesnt_count_against_the_flow_time_limit(self):
        run = await self.start("try", host="gpu-01")
        self.now[0] += 3500  # past the flow's 60 minutes, but all of it spent waiting at the gate
        await self.broker.drain()
        self.assertEqual(run.status, Status.SUCCEEDED, run.note)
        self.assertEqual(run.steps["done"]["status"], "succeeded")

    async def test_block_deny_needs_an_explicit_allow(self):
        run = await self.start("strict")
        self.broker.answer_gate(run.id, "ask", "keep", "r")
        self.now[0] += 301
        await self.broker.drain()
        self.assertEqual(run.steps["ask"]["choice"], "revert")
        self.assertEqual(run.steps["kept"]["status"], "skipped")
        run2 = await self.start("strict")
        self.broker.answer_gate(run2.id, "ask", "keep", "r")
        self.broker.review_gate(run2.id, "ask", True, APPROVER)
        await self.broker.drain()
        self.assertEqual(run2.steps["ask"]["choice"], "keep")
        self.assertEqual(run2.steps["kept"]["status"], "succeeded")

    async def test_review_none_and_approver_choice(self):
        run = await self.start("quick")
        self.broker.answer_gate(run.id, "ask", "a", "r")  # review "none": no waiting
        await self.broker.drain()
        self.assertEqual((run.steps["ask"]["choice"], run.steps["for-a"]["status"]), ("a", "succeeded"))
        run2 = await self.start("quick")
        self.assertIn("ask → b", self.broker.choose_gate(run2.id, "ask", "b", APPROVER))
        with self.assertRaisesRegex(DecisionError, "not an approver"):
            self.broker.choose_gate(run2.id, "ask", "a", 666)
        await self.broker.drain()
        self.assertEqual((run2.steps["ask"]["choice"], run2.steps["ask"]["chosen_by"]), ("b", "approver"))

    async def test_bad_answers(self):
        run = await self.start("try", host="gpu-01")
        for args, why in [(("other", "keep", "r"), "waiting at evaluate, not other"), (("evaluate", "maybe", "r"), "one of"),
                          (("evaluate", "keep", " "), "reason")]:
            with self.subTest(why):
                with self.assertRaisesRegex(RequestError, why):
                    self.broker.answer_gate(run.id, *args)
        self.broker.answer_gate(run.id, "evaluate", "revert", "worse")
        await self.broker.drain()
        with self.assertRaisesRegex(RequestError, "isn't waiting"):
            self.broker.answer_gate(run.id, "evaluate", "keep", "r")

    async def test_abort_while_paused(self):
        run = await self.start("try", host="gpu-01")
        self.assertIn("stops waiting at evaluate", self.broker.abort_flow(run.id, APPROVER))
        await self.broker.drain()
        self.assertEqual(run.status, Status.ABORTED)
        self.assertEqual(run.steps["undo"]["status"], "waiting")

    async def test_embed_while_paused_and_in_review(self):
        run = await self.start("try", host="gpu-01")
        embed = render_flow_embed(run)
        self.assertIn("Paused at evaluate", " ".join(f.name for f in embed.fields))
        self.assertIn("⏸", embed.description)
        self.broker.answer_gate(run.id, "evaluate", "keep", "eval 92%")
        embed = render_flow_embed(run)
        self.assertIn("the agent chose `keep`", " ".join(f.name for f in embed.fields))
        for f in embed.fields:
            self.assertLessEqual(len(f.value), 1024)
        self.broker.review_gate(run.id, "evaluate", True, APPROVER)
        await self.broker.drain()
        self.assertIn("→ keep (agent, allowed by the approver)", render_flow_embed(run).description)


    async def test_the_gate_shows_an_earlier_steps_output(self):
        run = await self.start("shown")
        self.assertEqual(run.gate["show"], {"step": "preview", "text": "svc restart gpu-01 a.service"})
        self.assertEqual(run.gate_view()["show"]["step"], "preview")
        embed = render_flow_embed(run)
        field = next(f for f in embed.fields if f.name.startswith("Output of step preview"))
        self.assertIn("(from the broker, not the agent)", field.name)
        self.assertIn("svc restart gpu-01 a.service", field.value)
        self.broker.answer_gate(run.id, "go", "apply", "the preview shows one change")
        self.assertIn("Output of step preview", " ".join(f.name for f in render_flow_embed(run).fields))
        self.broker.review_gate(run.id, "go", True, APPROVER)
        await self.broker.drain()
        self.assertEqual(run.steps["go"]["choice"], "apply")

    def test_shown_output_is_bounded(self):
        from approval_broker.executor import ExecResult
        self.assertEqual(broker_mod.shown_output(None), "(that step didn't run)")
        self.assertEqual(broker_mod.shown_output(ExecResult(0, "  \n", "", False, 0.1)), "(no output)")
        long = broker_mod.shown_output(ExecResult(0, "x" * 5000, "", False, 0.1))
        self.assertLessEqual(len(long), broker_mod.SHOW_LIMIT + 2)

    async def test_a_long_flow_message_still_fits_discord(self):
        from approval_broker.discord_bot import EMBED_LIMIT, fit_embed
        import discord
        embed = discord.Embed(title="t", description="```\n" + "step line\n" * 600 + "```")
        embed.add_field(name="Reason", value="r" * 1000)
        self.assertLessEqual(len(fit_embed(embed)), EMBED_LIMIT)
        self.assertIn("shortened for Discord", embed.description)


class GateClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cfg, self.tmp = make_config(extra=ACTIONS + GATED)
        self.broker = Broker(cfg, TotpGuard(SECRET, None), FlowNotifier(), AuditLog(None))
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

    async def test_pause_answer_and_finish(self):
        rc, out, err = await self.client("flow", "run", "quick", "--reason", "r", "--detach")
        self.assertEqual(rc, 0, err)
        flow_id = out.strip()
        self.broker.approve_flow(flow_id, APPROVER, totp(KEY, time.time()))
        rc, out, err = await self.client("flow", "status", flow_id, "--wait")
        self.assertEqual(rc, 4, err)  # the agent's turn
        self.assertIn("PAUSED at ask", out)
        self.assertIn(f"request-elevated flow answer {flow_id} --gate ask --choice CHOICE", out)
        rc, _, err = await self.client("flow", "answer", flow_id, "--gate", "ask", "--choice", "nope", "--reason", "r")
        self.assertEqual(rc, 65, err)
        rc, _, err = await self.client("flow", "answer", flow_id, "--gate", "ask", "--choice", "a", "--reason", "found it")
        self.assertEqual(rc, 0, err)
        self.assertIn("answer a taken", err)
        rc, out, err = await self.client("flow", "status", flow_id, "--wait")
        self.assertEqual(rc, 0, err)
        self.assertIn("=== for-a (succeeded, exit 0)\nhello aaa", out)
        rc, out, _ = await self.client("list")
        self.assertIn("PAUSE ask:", out)


if __name__ == "__main__":
    unittest.main()


class ClientExitNoteTests(unittest.TestCase):
    def test_a_failed_step_names_the_codes_its_flow_accepts(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("request_elevated_client", CLIENT)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        view = {"steps": [{"id": "fail-on-purpose", "ok_exit": [99]}, {"id": "ok", "ok_exit": [0]}]}
        self.assertEqual(mod._exit_note(view, {"id": "fail-on-purpose", "status": "failed", "result": {"exit_code": 0}}),
                         "exit 0, expected 99")
        self.assertEqual(mod._exit_note(view, {"id": "ok", "status": "succeeded", "result": {"exit_code": 0}}), "exit 0")
        self.assertEqual(mod._exit_note(view, {"id": "ok", "status": "failed", "result": {"exit_code": None}}),
                         "exit None, expected 0")
