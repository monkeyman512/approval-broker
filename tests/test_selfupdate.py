"""Self-update: real git repos and real files under a temporary root; systemd, venvs and the network are faked."""

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from approval_broker import selfupdate as su

su.ECHO = False

UNIT_TEXT = "[Service]\nExecStart=/opt/approval-broker/current/venv/bin/approval-broker serve # {v}\n"


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main",
                           "-c", "advice.detachedHead=false", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class FakeEnv(su.Env):
    def __init__(self, paths):
        super().__init__(paths)
        self.is_root = False
        self.calls = []
        self.notes = []
        self.unhealthy = lambda cfg: False
        self.preflight_fail = False
        self.merged_by = ""  # one login for every commit, or {sha: login}
        self.github_checked = []
        self.discord_down = False
        self.discord_required = []

    def broker_uid(self):
        return os.getuid()

    def systemctl(self, *args, check=True):
        self.calls.append(args)
        return "active" if args and args[0] == "is-active" else ""

    def build_venv(self, rel):
        bin_dir = rel / "venv/bin"
        bin_dir.mkdir(parents=True)
        for name in ("approval-broker", "approval-broker-update", "python"):
            (bin_dir / name).write_text("#!/bin/sh\n")
            (bin_dir / name).chmod(0o755)

    def preflight(self, rel, settings):
        if self.preflight_fail:
            raise su.StepError("fake preflight failure")
        return ["config check passed (fake)"]

    def visudo_check(self, path):
        if b"BAD" in Path(path).read_bytes():
            raise su.StepError("visudo: syntax error")

    def secrets_present(self, cfg):
        return True

    def health(self, cfg, since, timeout, require_discord=True):
        self.discord_required.append(require_discord)
        if self.unhealthy(cfg) or (require_discord and self.discord_down):
            raise su.StepError("fake: not healthy")
        return f"fake healthy ({len(cfg.get('actions', {}))} actions)" + ("" if require_discord else ", discord not required")

    def notify(self, cfg, text, alert=False):
        self.notes.append((text, alert))
        return "posted (fake)"

    def github_merged_by(self, repo, sha, token_file):
        self.github_checked.append(sha)
        return self.merged_by.get(sha, "") if isinstance(self.merged_by, dict) else self.merged_by


class SelfUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ab-su-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.paths = su.Paths.under(self.tmp / "root")
        self.paths.spool.parent.mkdir(parents=True)
        self.env = FakeEnv(self.paths)

        self.pub = self.tmp / "public"
        (self.pub / "deploy").mkdir(parents=True)
        git(self.pub, "init", "-q")
        (self.pub / "deploy/constraints.txt").write_text("")
        for unit in su.UNITS:
            (self.pub / "deploy" / unit).write_text(f"# {unit}\n")
        self.public_release("v0.1.9")
        self.public_release("v0.2.0")
        self.public_release("v0.2.1")
        self.public_release("v0.2.2")

        self.origin = self.tmp / "site-origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q")
        self.clone = self.tmp / "site-clone"
        self.c1 = self.site_commit("Initial config", actions=["selftest"])
        git(self.tmp, "clone", "-q", str(self.origin), str(self.clone))

    # --- fixtures

    def public_release(self, tag):
        (self.pub / "deploy/approval-broker.service").write_text(UNIT_TEXT.format(v=tag))
        git(self.pub, "add", "-A")
        git(self.pub, "commit", "-qm", f"Release {tag}")
        git(self.pub, "tag", tag)

    def site_commit(self, message, actions, update_extra="", files=None):
        acts = "".join(f'\n[actions.{a}]\nargv = ["true"]\n' for a in actions)
        (self.origin / "config.toml").write_text(textwrap.dedent(f"""\
            [policy]
            max_pending = 3
            [update]
            public_repo = "{self.pub}"
            config_repo = "{self.clone}"
            health_timeout_seconds = 10
            run_tests = false
            {update_extra}
            """) + acts)
        for name, content in (files or {}).items():
            (self.origin / name).write_text(content)
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", message)
        return git(self.origin, "rev-parse", "HEAD")

    def install(self, ref, commit):
        return su.main(["install", "--public-repo", str(self.pub), "--ref", ref, "--config-repo", str(self.clone),
                        "--config-commit", commit], env=self.env, paths=self.paths)

    def self_update(self, ref, commit):
        self.assertEqual(su.cmd_request(self.paths, ref, commit), 0)
        return su.main(["run"], env=self.env, paths=self.paths)

    def latest(self):
        return su.read_result(self.paths, "latest")

    def current(self):
        return su.read_manifest(su.resolve_link(self.paths.current))

    def previous(self):
        return su.read_manifest(su.resolve_link(self.paths.previous))

    # --- tests

    def test_install_then_self_update_reports_changes(self):
        self.assertEqual(self.install("v0.2.0", self.c1), 0)
        self.assertEqual(self.latest()["status"], "succeeded")
        self.assertEqual((self.current()["ref"], self.current()["config_commit"]), ("v0.2.0", self.c1))
        self.assertIn("v0.2.0", (self.paths.units / "approval-broker.service").read_text())
        self.assertIsNone(self.previous())

        c2 = self.site_commit("Add audit-tail", actions=["selftest", "audit-tail"])
        self.assertEqual(self.self_update("v0.2.1", c2), 0)
        res = self.latest()
        self.assertEqual(res["status"], "succeeded", res)
        self.assertEqual((self.current()["ref"], self.current()["config_commit"]), ("v0.2.1", c2))
        self.assertEqual((self.previous()["ref"], self.previous()["config_commit"]), ("v0.2.0", self.c1))
        self.assertIsNotNone(self.current()["healthy_at"])
        ch = res["changes"]
        self.assertEqual(ch["actions_added"], ["audit-tail"])
        self.assertEqual(ch["actions_removed"], [])
        self.assertIn("approval-broker.service", ch["units_changed"])
        self.assertTrue(any("Release v0.2.1" in c for c in ch["public_commits"]))
        self.assertTrue(any("Add audit-tail" in c for c in ch["config_commits"]))
        self.assertIn("+audit-tail", res["summary"])
        self.assertIn("v0.2.1", (self.paths.units / "approval-broker.service").read_text())
        self.assertFalse(self.paths.spool.exists())
        self.assertFalse(self.paths.journal.exists())
        self.assertTrue(self.env.notes[-2][0].startswith("[STARTED]"))
        self.assertEqual(self.env.notes[-1], (res["summary"], False))

    def test_unhealthy_update_rolls_back_everything(self):
        self.install("v0.2.0", self.c1)
        old = su.resolve_link(self.paths.current)
        c2 = self.site_commit("Add a broken action", actions=["selftest", "broken"])
        self.env.unhealthy = lambda cfg: "broken" in cfg.get("actions", {})
        self.assertEqual(self.self_update("v0.2.1", c2), 70)
        res = self.latest()
        self.assertEqual(res["status"], "rolled_back")
        self.assertIn("not healthy", res["error"])
        self.assertEqual(res["failed_phase"], "health check")
        self.assertIn("Error (health check)", res["summary"])
        self.assertIn("previous version restored", res["health"])
        self.assertEqual(su.resolve_link(self.paths.current), old)
        self.assertIsNone(su.resolve_link(self.paths.previous))
        self.assertIn("v0.2.0", (self.paths.units / "approval-broker.service").read_text())
        self.assertFalse((self.paths.releases / f"v0.2.1-{c2[:12]}").exists())
        self.assertFalse(self.paths.journal.exists())
        self.assertTrue(self.env.notes[-1][1], "a failure should alert the approver")

    def test_discord_outage_rolls_back_to_a_working_broker(self):
        self.install("v0.2.0", self.c1)
        old = su.resolve_link(self.paths.current)
        c2 = self.site_commit("Change", actions=["selftest", "x"])
        self.env.discord_down = True
        self.assertEqual(self.self_update("v0.2.1", c2), 70)
        res = self.latest()
        self.assertEqual(res["status"], "rolled_back")  # not rollback_failed: the old release is up
        self.assertEqual(self.env.discord_required[-2:], [True, False])
        self.assertEqual(su.resolve_link(self.paths.current), old)

    def test_failed_rollback_is_reported(self):
        self.install("v0.2.0", self.c1)
        c2 = self.site_commit("Change", actions=["selftest", "x"])
        self.env.unhealthy = lambda cfg: True
        self.assertEqual(self.self_update("v0.2.1", c2), 71)
        res = self.latest()
        self.assertEqual(res["status"], "rollback_failed")
        self.assertIn("deploy.sh status", res["summary"])

    def test_self_updates_only_move_forward(self):
        c2 = self.site_commit("Second", actions=["selftest", "two"])
        self.install("v0.2.1", c2)
        before = self.current()
        git(self.origin, "checkout", "-qb", "feature")
        c3 = self.site_commit("Unmerged", actions=["selftest", "two", "three"])
        git(self.origin, "checkout", "-q", "main")
        for ref, commit, why in [
            ("v0.2.0", c2, "older than"),
            ("v0.2.1", c2, "already deployed"),
            ("v0.2.1", self.c1, "not a descendant"),
            ("v0.2.2", c3, "not on main"),
        ]:
            with self.subTest(ref=ref, why=why):
                self.assertEqual(self.self_update(ref, commit), 65)
                res = self.latest()
                self.assertEqual(res["status"], "rejected")
                self.assertIn(why, res["error"])
                self.assertEqual(self.current(), before)

    def test_update_is_refused_while_the_broker_has_a_flow_in_progress(self):
        """The switch restarts the broker, which would end the flow; nothing changes and the old release keeps running."""
        self.install("v0.2.0", self.c1)
        before = self.current()
        flows = self.paths.spool.parent / "flows"
        flows.mkdir()
        (flows / "a1b2c3d4e5f6.json").write_text(json.dumps({"id": "a1b2c3d4e5f6", "flow": "deploy-app",
                                                             "gate": {"id": "go", "phase": "answer"}}))
        c2 = self.site_commit("Second", actions=["selftest", "two"])
        self.assertEqual(self.self_update("v0.2.1", c2), 65)
        res = self.latest()
        self.assertEqual(res["status"], "rejected")
        self.assertIn("a1b2c3d4e5f6 (deploy-app, paused at gate go)", res["error"])
        self.assertEqual(self.current(), before)
        self.assertEqual(len(list(self.paths.releases.iterdir())), 1)  # the half-built release is gone
        (flows / "a1b2c3d4e5f6.json").unlink()
        self.assertEqual(self.self_update("v0.2.1", c2), 0)
        self.assertEqual(self.current()["config_commit"], c2)

    def test_in_progress_sees_a_queued_or_running_update_but_not_a_finished_or_dead_one(self):
        self.assertIsNone(su.in_progress(self.paths))
        self.install("v0.2.0", self.c1)
        self.assertIsNone(su.in_progress(self.paths))  # finished
        c2 = self.site_commit("Second", actions=["selftest", "two"])
        self.assertEqual(su.cmd_request(self.paths, "v0.2.1", c2), 0)
        self.assertEqual(su.in_progress(self.paths)["status"], "queued")
        self.paths.spool.unlink()
        res = self.paths.results / "u-20300101T120000-abc123.json"
        res.write_text(json.dumps({"id": "u-20300101T120000-abc123", "status": "running", "phase": "building"}))
        self.assertEqual(su.in_progress(self.paths)["phase"], "building")
        old = os.stat(res).st_mtime - su.UPDATE_STALE_SECONDS - 60
        os.utime(res, (old, old))
        self.assertIsNone(su.in_progress(self.paths))  # its updater died long ago

    def test_request_file_is_validated_without_echoing_it(self):
        self.install("v0.2.0", self.c1)
        secret_file = self.tmp / "not-for-you"
        secret_file.write_text('{"id": "SECRET-CONTENT"}')
        cases = {
            "symlink": lambda: self.paths.spool.symlink_to(secret_file),
            "not json": lambda: self.paths.spool.write_text("SECRET-CONTENT"),
            "wrong keys": lambda: self.paths.spool.write_text('{"id": "SECRET-CONTENT", "ref": "v0.2.1"}'),
            "too big": lambda: self.paths.spool.write_text(" " * 5000),
        }
        for name, make in cases.items():
            with self.subTest(name):
                make()
                self.assertEqual(su.main(["run"], env=self.env, paths=self.paths), 65)
                self.assertFalse(self.paths.spool.exists() or self.paths.spool.is_symlink())
                res = self.latest()
                self.assertEqual(res["status"], "rejected")
                self.assertNotIn("SECRET-CONTENT", json.dumps(res))
        self.assertTrue(secret_file.exists())

    def test_request_command_checks_and_refuses_a_second_queue(self):
        self.assertEqual(su.cmd_request(self.paths, "latest", self.c1), 65)
        self.assertEqual(su.cmd_request(self.paths, "v0.2.0", "abc"), 65)
        self.assertEqual(su.cmd_request(self.paths, "v0.2.0", self.c1), 0)
        self.assertEqual(su.cmd_request(self.paths, "v0.2.1", self.c1), 75)
        view = su.read_result(self.paths, "latest")
        self.assertEqual(view["status"], "queued")
        self.assertEqual(su.read_result(self.paths, view["id"])["status"], "queued")

    def test_self_update_may_not_change_sudoers_but_install_may(self):
        self.install("v0.2.0", self.c1)
        sudo = "approval-broker ALL=(root) NOPASSWD: /usr/bin/true\n"
        c2 = self.site_commit("Add sudoers", actions=["selftest"], files={"sudoers": sudo})
        self.assertEqual(self.self_update("v0.2.1", c2), 65)
        self.assertIn("changes sudoers", self.latest()["error"])
        self.assertFalse(self.paths.sudoers.exists())
        self.assertFalse((self.paths.releases / f"v0.2.1-{c2[:12]}").exists())
        self.assertEqual(self.install("v0.2.1", c2), 0)
        self.assertEqual(self.paths.sudoers.read_text(), sudo)
        self.assertTrue(self.latest()["changes"]["sudoers_changed"])

    def test_bad_sudoers_fails_before_switching(self):
        self.install("v0.2.0", self.c1)
        c2 = self.site_commit("Bad sudoers", actions=["selftest"], files={"sudoers": "BAD\n"})
        self.assertEqual(self.install("v0.2.1", c2), 70)
        self.assertEqual(self.latest()["failed_phase"], "preflight")
        self.assertEqual(self.current()["ref"], "v0.2.0")

    def test_interrupted_switch_is_recovered(self):
        self.install("v0.2.0", self.c1)
        a = su.resolve_link(self.paths.current)
        c2 = self.site_commit("Two", actions=["selftest", "two"])
        self.install("v0.2.1", c2)
        b = su.resolve_link(self.paths.current)
        # Simulate a crash half-way through switching from a to b.
        su.point(self.paths.current, a)
        su.point(self.paths.previous, None)
        saved = su.backup_system_files(self.paths)
        su.write_json_atomic(self.paths.journal, {"update_id": "u-20260101T000000-abcdef", "from": str(a), "previous": None,
                                                  "to": str(b), "legacy": False, "saved": saved})
        su.point(self.paths.current, b)
        (self.paths.units / "approval-broker.service").write_text("half-written")
        self.assertEqual(su.main(["recover"], env=self.env, paths=self.paths), 0)
        self.assertEqual(su.resolve_link(self.paths.current), a)
        self.assertIn("v0.2.1", (self.paths.units / "approval-broker.service").read_text())
        self.assertFalse(self.paths.journal.exists())
        res = self.latest()
        self.assertEqual(res["status"], "rolled_back")
        self.assertEqual((res["from"]["ref"], res["to"]["ref"]), ("v0.2.1", "v0.2.0"))

    def test_manual_rollback_swaps_and_refuses_an_unhealthy_previous(self):
        self.install("v0.2.0", self.c1)
        a = su.resolve_link(self.paths.current)
        c2 = self.site_commit("Two", actions=["selftest", "two"])
        self.install("v0.2.1", c2)
        b = su.resolve_link(self.paths.current)
        self.assertEqual(su.main(["rollback"], env=self.env, paths=self.paths), 0)
        self.assertEqual((su.resolve_link(self.paths.current), su.resolve_link(self.paths.previous)), (a, b))
        self.assertEqual(self.latest()["changes"]["actions_removed"], ["two"])
        self.assertEqual(su.main(["rollback"], env=self.env, paths=self.paths), 0)
        self.assertEqual(su.resolve_link(self.paths.current), b)
        self.env.unhealthy = lambda cfg: "two" not in cfg.get("actions", {})
        self.assertEqual(su.main(["rollback"], env=self.env, paths=self.paths), 70)
        self.assertEqual(self.latest()["status"], "failed")
        self.assertEqual(su.resolve_link(self.paths.current), b)

    def test_old_releases_are_pruned(self):
        c = self.site_commit("Keep two", actions=["selftest"], update_extra="keep_releases = 2")
        for ref in ("v0.1.9", "v0.2.0", "v0.2.1", "v0.2.2"):
            self.assertEqual(self.install(ref, c), 0)
        names = sorted(p.name for p in self.paths.releases.iterdir())
        self.assertEqual(names, [f"v0.2.1-{c[:12]}", f"v0.2.2-{c[:12]}"])

    def test_merged_by_check(self):
        token = self.tmp / "gh-token"
        token.write_text("x")
        extra = f'require_merged_by = "approver-login"\ngithub_repo = "o/site"\ngithub_token_file = "{token}"'
        c1 = self.site_commit("Require merges", actions=["selftest"], update_extra=extra)
        self.install("v0.2.0", c1)
        c2 = self.site_commit("Next", actions=["selftest", "two"], update_extra=extra)
        self.env.merged_by = "someone-else"
        self.assertEqual(self.self_update("v0.2.1", c2), 65)
        self.assertIn("merged by: someone-else", self.latest()["error"])
        self.env.merged_by = "approver-login"
        self.assertEqual(self.self_update("v0.2.1", c2), 0)

    def test_every_commit_since_the_deployed_one_must_be_a_merge(self):
        token = self.tmp / "gh-token"
        token.write_text("x")
        extra = f'require_merged_by = "approver-login"\ngithub_repo = "o/site"\ngithub_token_file = "{token}"'
        c1 = self.site_commit("Require merges", actions=["selftest"], update_extra=extra)
        self.install("v0.2.0", c1)
        pushed = self.site_commit("Pushed straight to main", actions=["selftest", "sneaky"], update_extra=extra)
        merged = self.site_commit("A real merge on top", actions=["selftest", "sneaky", "two"], update_extra=extra)
        self.env.merged_by = {merged: "approver-login"}
        self.assertEqual(self.self_update("v0.2.1", merged), 65)
        err = self.latest()["error"]
        self.assertIn(f"config commit {pushed[:12]} (between the deployed {c1[:12]} and the requested {merged[:12]})", err)
        self.assertIn("no PR found", err)
        self.assertEqual(self.current()["config_commit"], c1)

        self.env.merged_by = {merged: "approver-login", pushed: "approver-login"}
        self.env.github_checked.clear()
        self.assertEqual(self.self_update("v0.2.1", merged), 0)
        self.assertEqual(sorted(self.env.github_checked), sorted([merged, pushed]))  # c1 (deployed) isn't checked again
        self.assertIn("2 config commit(s), each the merge commit of a PR merged by approver-login", "\n".join(self.latest()["log"]))

    def test_a_code_only_update_still_checks_the_deployed_commit(self):
        token = self.tmp / "gh-token"
        token.write_text("x")
        extra = f'require_merged_by = "approver-login"\ngithub_repo = "o/site"\ngithub_token_file = "{token}"'
        c1 = self.site_commit("Require merges", actions=["selftest"], update_extra=extra)
        self.install("v0.2.0", c1)
        self.env.merged_by = {c1: "approver-login"}
        self.assertEqual(self.self_update("v0.2.1", c1), 0)
        self.assertEqual(self.env.github_checked, [c1])
        self.env.merged_by = {}
        self.assertEqual(self.self_update("v0.2.2", c1), 65)

    def test_missing_token_and_unexpected_errors_still_produce_a_result(self):
        extra = f'require_merged_by = "approver-login"\ngithub_repo = "o/site"\ngithub_token_file = "{self.tmp}/missing"'
        c1 = self.site_commit("Require merges", actions=["selftest"], update_extra=extra)
        self.install("v0.2.0", c1)
        c2 = self.site_commit("Next", actions=["selftest", "two"], update_extra=extra)
        self.env.github_merged_by = su.Env.github_merged_by.__get__(self.env)  # the real one: reads the token file
        self.assertEqual(self.self_update("v0.2.1", c2), 70)
        self.assertIn("can't read the GitHub token", self.latest()["error"])

        def boom(*a, **k):
            raise KeyError("bug")
        self.env.github_merged_by = boom
        self.assertEqual(self.self_update("v0.2.1", c2), 70)
        res = self.latest()
        self.assertEqual(res["status"], "failed")
        self.assertIn("unexpected KeyError", res["error"])
        self.assertEqual(self.current()["config_commit"], c1)

    def test_settings_validation(self):
        for table, err in [({}, "public_repo is required"), ({"public_repo": "x", "keep_releases": 1}, "at least 2"),
                           ({"public_repo": "x", "bogus": 1}, "unknown keys"), ({"public_repo": "x", "run_tests": "yes"}, "must be a bool"),
                           ({"public_repo": "x", "require_merged_by": "d"}, "needs github_repo")]:
            with self.subTest(err):
                with self.assertRaisesRegex(su.StepError, err):
                    su.Settings.from_config({"update": table})

    def make_legacy(self):
        (self.paths.base / "venv").mkdir(parents=True)
        (self.paths.base / "DEPLOYED").write_text("v0.1.1\n")
        self.paths.etc.mkdir(parents=True)
        (self.paths.etc / "config.toml").write_text('[actions.selftest]\nargv = ["true"]\n')
        self.paths.units.mkdir(parents=True)
        (self.paths.units / "approval-broker.service").write_text("legacy unit\n")

    def test_migration_from_the_v01_layout(self):
        self.make_legacy()
        self.assertEqual(self.install("v0.2.0", self.c1), 0, self.latest())
        self.assertTrue((self.paths.legacy / "DEPLOYED").exists())
        self.assertEqual(self.current()["ref"], "v0.2.0")
        self.assertIn("v0.2.0", (self.paths.units / "approval-broker.service").read_text())
        self.assertIn(("stop", su.SERVICE), self.env.calls)

    def test_failed_migration_restores_the_v01_layout(self):
        self.make_legacy()
        self.env.preflight_fail = True
        self.assertEqual(self.install("v0.2.0", self.c1), 70)
        self.assertTrue((self.paths.base / "DEPLOYED").exists())
        self.assertFalse(self.paths.legacy.exists())
        self.assertEqual((self.paths.units / "approval-broker.service").read_text(), "legacy unit\n")
        self.assertIn(("start", su.SERVICE), self.env.calls)

    def test_unhealthy_migration_restores_the_v01_layout(self):
        self.make_legacy()
        self.env.unhealthy = lambda cfg: "update" in cfg  # the new config is broken; the legacy one is fine
        self.assertEqual(self.install("v0.2.0", self.c1), 70)
        self.assertEqual(self.latest()["status"], "rolled_back")
        self.assertTrue((self.paths.base / "DEPLOYED").exists())
        self.assertEqual((self.paths.units / "approval-broker.service").read_text(), "legacy unit\n")
        self.assertFalse((self.paths.units / "approval-broker-update.path").exists())


if __name__ == "__main__":
    unittest.main()


class EnvRunTests(unittest.TestCase):
    """The real Env.run and preflight: hangs end in a bounded time, with enough detail to fix them."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ab-run-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = su.Env(su.Paths.under(self.tmp))

    def test_timeout_kills_the_whole_process_group(self):
        """Killing only the direct child (runuser) would leave e.g. a hung test process running."""
        import time
        pidfile = self.tmp / "bg.pid"
        start = time.monotonic()
        with self.assertRaisesRegex(su.StepError, "timed out after 1s"):
            self.env.run(["sh", "-c", f"sleep 30 & echo $! > {pidfile}; sleep 30"], timeout=1)
        self.assertLess(time.monotonic() - start, 8)
        bg = int(pidfile.read_text())
        for _ in range(50):
            try:
                os.kill(bg, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(bg, 9)
            self.fail("the background child survived the timeout")

    def test_stdin_is_not_the_terminal(self):
        self.assertEqual(self.env.run(["sh", "-c", "cat; echo done"], timeout=5).stdout.strip(), "done")

    def test_hung_release_test_is_aborted_and_named(self):
        import sys
        import time
        from unittest import mock
        rel = self.tmp / "rel"
        (rel / "venv/bin").mkdir(parents=True)
        (rel / "venv/bin/approval-broker").write_text("#!/bin/sh\nexit 0\n")
        (rel / "venv/bin/approval-broker").chmod(0o755)
        (rel / "venv/bin/python").symlink_to(sys.executable)
        (rel / "app/tests").mkdir(parents=True)
        (rel / "app/tests/__init__.py").write_text("")
        (rel / "app/tests/test_hang.py").write_text(
            "import time, unittest\nclass T(unittest.TestCase):\n    def test_hangs_forever(self):\n        time.sleep(120)\n")
        (rel / "config").mkdir()
        start = time.monotonic()
        with mock.patch.object(su, "TEST_TIMEOUT_SECONDS", 2):
            with self.assertRaises(su.StepError) as cm:
                self.env.preflight(rel, su.Settings(public_repo="x"))
        msg = str(cm.exception)
        self.assertLess(time.monotonic() - start, 20)
        self.assertIn("hung and were aborted after 2s; running: test_hangs_forever (tests.test_hang.T.test_hangs_forever)", msg)
        self.assertIn('test_hang.py", line 4', msg)  # faulthandler's stack points at the line
        self.assertNotIn("Binary file", msg)

    def make_release(self, app_test="", config_test=""):
        import sys
        rel = self.tmp / "rel"
        (rel / "venv/bin").mkdir(parents=True)
        (rel / "venv/bin/approval-broker").write_text("#!/bin/sh\nexit 0\n")
        (rel / "venv/bin/approval-broker").chmod(0o755)
        (rel / "venv/bin/python").symlink_to(sys.executable)
        for where, body in (("app", app_test), ("config", config_test)):
            (rel / where).mkdir(parents=True)
            if body:
                (rel / where / "tests").mkdir()
                (rel / where / "tests/__init__.py").write_text("")
                (rel / where / "tests/test_x.py").write_text(body)
        return rel

    def test_config_repo_tests_run_too(self):
        ok = "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
        bad = "import unittest\nclass C(unittest.TestCase):\n    def test_helper(self):\n        self.fail('no')\n"
        notes = self.env.preflight(self.make_release(app_test=ok, config_test=ok), su.Settings(public_repo="x"))
        self.assertEqual(notes, ["config check passed", "unit tests passed", "config repo tests passed"])
        shutil.rmtree(self.tmp / "rel")
        with self.assertRaises(su.StepError) as cm:
            self.env.preflight(self.make_release(app_test=ok, config_test=bad), su.Settings(public_repo="x"))
        self.assertIn("config repo tests failed (exit 1); FAIL: test_helper (tests.test_x.C.test_helper)", str(cm.exception))
        shutil.rmtree(self.tmp / "rel")
        # No tests/ in the config repo: nothing extra runs.
        notes = self.env.preflight(self.make_release(app_test=ok), su.Settings(public_repo="x"))
        self.assertEqual(notes, ["config check passed", "unit tests passed"])

    def test_failing_release_test_is_named(self):
        import sys
        rel = self.tmp / "rel"
        (rel / "venv/bin").mkdir(parents=True)
        (rel / "venv/bin/approval-broker").write_text("#!/bin/sh\nexit 0\n")
        (rel / "venv/bin/approval-broker").chmod(0o755)
        (rel / "venv/bin/python").symlink_to(sys.executable)
        (rel / "app/tests").mkdir(parents=True)
        (rel / "app/tests/__init__.py").write_text("")
        (rel / "app/tests/test_bad.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_wrong(self):\n        self.assertEqual(1, 2)\n")
        with self.assertRaises(su.StepError) as cm:
            self.env.preflight(rel, su.Settings(public_repo="x"))
        self.assertIn("unit tests failed (exit 1); FAIL: test_wrong (tests.test_bad.T.test_wrong)", str(cm.exception))
