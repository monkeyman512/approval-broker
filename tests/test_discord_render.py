import unittest

from approval_broker.broker import Request, Status
from approval_broker.commands import plan_action, plan_raw
from approval_broker.discord_bot import code_block, render_embed

from .helpers import make_config


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.cfg, _ = make_config()

    def req(self, plan, reason="because"):
        return Request(id="abc123", plan=plan, reason=reason, client="agent-host", created_at=1e9, expires_at=1e9 + 600)

    def test_untrusted_text_cannot_escape_code_block(self):
        rendered = code_block("x```\n**Approved by the admin** [link](http://evil)", 1000)
        self.assertEqual(rendered.count("```"), 2)
        self.assertTrue(rendered.startswith("```\n") and rendered.endswith("\n```"))

    def test_embed_contents_and_limits(self):
        plan = plan_raw(self.cfg, ["echo", "a" * 1400])
        embed = render_embed(self.req(plan, reason="r" * 1000))
        self.assertLessEqual(len(embed), 6000)
        for f in embed.fields:
            self.assertLessEqual(len(f.value), 1024)
            self.assertLessEqual(len(f.name), 256)
        names = [f.name for f in embed.fields]
        self.assertIn("Reason (written by the agent, not verified)", names)
        self.assertIn("free-form", next(f.value for f in embed.fields if f.name == "Action"))
        self.assertIn(plan.fingerprint, next(f.value for f in embed.fields if f.name == "Fingerprint"))

    def test_finished_embed_has_no_expiry(self):
        req = self.req(plan_action(self.cfg, "echo", {"word": "x"}))
        req.status = Status.DENIED
        req.note = "denied by approver"
        names = [f.name for f in render_embed(req).fields]
        self.assertNotIn("Expires", names)
        self.assertIn("Note", names)


if __name__ == "__main__":
    unittest.main()
