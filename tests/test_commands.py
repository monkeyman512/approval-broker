import os
import shutil
import textwrap
import unittest
from pathlib import Path

from approval_broker.commands import RequestError, plan_action, plan_raw
from approval_broker.config import ConfigError, load_config

from .helpers import make_config


class ConfigTests(unittest.TestCase):
    def _load(self, body):
        cfg, tmp = make_config()
        p = Path(tmp) / "bad.toml"
        p.write_text(textwrap.dedent(body))
        return load_config(p, load_secrets_file=False)

    def test_param_needs_pattern(self):
        with self.assertRaises(ConfigError):
            self._load("""
                [discord]
                channel_id = 1
                approver_user_ids = [1]
                [actions.x]
                argv = ["echo", "{a}"]
                revert = "none"
                [actions.x.params.a]
                description = "no pattern"
            """)

    def test_output_limit_is_bounded(self):
        body = """
            [discord]
            channel_id = 1
            approver_user_ids = [1]
            [actions.x]
            argv = ["echo", "hi"]
            revert = "none"
            output_limit_bytes = {limit}
        """
        self.assertEqual(self._load(body.format(limit=1 << 20)).actions["x"].output_limit_bytes, 1 << 20)
        for bad in ("100", "8388608", "true", '"big"'):
            with self.assertRaisesRegex(ConfigError, "output_limit_bytes", msg=bad):
                self._load(body.format(limit=bad))

    def test_placeholders_must_match_params(self):
        with self.assertRaises(ConfigError):
            self._load("""
                [discord]
                channel_id = 1
                approver_user_ids = [1]
                [actions.x]
                argv = ["echo", "{a}"]
                revert = "none"
            """)

    def test_executable_cannot_be_param(self):
        with self.assertRaises(ConfigError):
            self._load("""
                [discord]
                channel_id = 1
                approver_user_ids = [1]
                [actions.x]
                argv = ["{a}"]
                revert = "none"
                [actions.x.params.a]
                pattern = ".*"
            """)

    def test_approvers_required(self):
        with self.assertRaises(ConfigError):
            self._load("""
                [discord]
                channel_id = 1
                approver_user_ids = []
            """)


class DiscordFileTests(unittest.TestCase):
    def test_ids_come_from_discord_file(self):
        _, tmp = make_config()
        ids = Path(tmp) / "discord.toml"
        ids.write_text("channel_id = 555\napprover_user_ids = [777]\n")
        p = Path(tmp) / "c.toml"
        p.write_text(f'discord_file = "{ids}"\n')
        cfg = load_config(p, load_secrets_file=False)
        self.assertEqual((cfg.discord_channel_id, cfg.approver_user_ids), (555, frozenset({777})))

    def test_discord_file_only_holds_ids(self):
        _, tmp = make_config()
        ids = Path(tmp) / "discord.toml"
        ids.write_text("channel_id = 555\napprover_user_ids = [777]\nlisten_port = 1\n")
        p = Path(tmp) / "c.toml"
        p.write_text(f'discord_file = "{ids}"\n')
        with self.assertRaises(ConfigError):
            load_config(p, load_secrets_file=False)


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.cfg, self.tmp = make_config()

    def test_action_substitution(self):
        plan = plan_action(self.cfg, "echo", {"word": "world"})
        self.assertEqual(plan.argv, (shutil.which("echo", path="/usr/bin:/bin"), "hello", "world"))
        self.assertEqual(plan.exec_argv, plan.argv)  # no run_as -> no sudo
        self.assertEqual(len(plan.fingerprint), 16)

    def test_param_pattern_is_full_match(self):
        for bad in ["World", "a b", "abc;rm", "abc\n", ""]:
            with self.assertRaises(RequestError, msg=bad):
                plan_action(self.cfg, "echo", {"word": bad})

    def test_param_set_must_be_exact(self):
        with self.assertRaises(RequestError):
            plan_action(self.cfg, "echo", {})
        with self.assertRaises(RequestError):
            plan_action(self.cfg, "echo", {"word": "a", "other": "b"})
        with self.assertRaises(RequestError):
            plan_action(self.cfg, "nope", {})

    def test_fingerprint_changes_with_command(self):
        a = plan_action(self.cfg, "echo", {"word": "a"}).fingerprint
        b = plan_action(self.cfg, "echo", {"word": "b"}).fingerprint
        self.assertNotEqual(a, b)

    def test_raw_resolves_executable(self):
        plan = plan_raw(self.cfg, ["ls", "-l", "/etc"])
        self.assertTrue(os.path.isabs(plan.argv[0]))
        self.assertEqual(plan.display.split()[1:], ["-l", "/etc"])

    def test_raw_disabled(self):
        cfg, _ = make_config(raw=False)
        with self.assertRaises(RequestError):
            plan_raw(cfg, ["ls"])

    def test_untrusted_paths_refused(self):
        u = str(self.tmp / "untrusted")
        script = Path(u) / "s.sh"
        script.write_text("#!/bin/sh\necho hi\n")
        script.chmod(0o755)
        cases = [
            [str(script)],
            ["sh", str(script)],
            ["cat", f"--file={u}/x"],
            ["cat", f"/etc/../{u.lstrip('/')}/x"],
            ["cat", "~/x"],
            ["cat", "/home/agent/work/x"],
            ["env", f"LD_PRELOAD={u}/evil.so", "id"],
            ["./relative"],
        ]
        for argv in cases:
            with self.assertRaises(RequestError, msg=argv):
                plan_raw(self.cfg, argv)

    def test_symlink_into_untrusted_refused(self):
        u = self.tmp / "untrusted"
        target = u / "data"
        target.write_text("x")
        link = self.tmp / "link"
        link.symlink_to(target)
        plan_raw(self.cfg, ["cat", str(self.tmp / "config.toml")])  # outside untrusted: fine
        with self.assertRaises(RequestError):
            plan_raw(self.cfg, ["cat", str(link)])

    def test_command_length_limit(self):
        with self.assertRaises(RequestError):
            plan_raw(self.cfg, ["echo", "x" * 2000])

    def test_allowed_executables(self):
        cfg, _ = make_config(extra="")
        object.__setattr__(cfg.raw, "allowed_executables", ("/usr/bin/true",))
        with self.assertRaises(RequestError):
            plan_raw(cfg, ["ls"])


if __name__ == "__main__":
    unittest.main()
