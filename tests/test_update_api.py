"""/v1/updates and `request-elevated update-status`, against result files like the updater writes."""

import asyncio
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

from aiohttp import web

from approval_broker import selfupdate as su
from approval_broker.api import create_app

from .test_api_client import CLIENT

su.ECHO = False
UID = "u-20261129T120000-abc123"


class UpdateApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ab-upd-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.paths = su.Paths.under(self.tmp)
        self.paths.results.mkdir(parents=True)
        self.paths.spool.parent.mkdir(parents=True)
        self.runner = web.AppRunner(create_app(None, "", update_paths=self.paths))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        self.env.update(APPROVAL_BROKER_URL=f"http://127.0.0.1:{self.port}", NO_PROXY="*")

    async def asyncTearDown(self):
        await self.runner.cleanup()

    def write_result(self, status, update_id=UID, **extra):
        res = su.Result(self.paths, update_id, "self-update")
        res.data["from"] = {"ref": "v0.2.0", "config_commit": "a" * 40}
        res.data["to"] = {"ref": "v0.2.1", "config_commit": "b" * 40}
        res.data.update(extra)
        if status == "running":
            res.save()
        else:
            res.finish(status, "boom" if status != "succeeded" else "")
        return res

    async def client(self, *args, url=None):
        env = dict(self.env)
        if url:
            env["APPROVAL_BROKER_URL"] = url
        proc = await asyncio.create_subprocess_exec(sys.executable, CLIENT, *args, env=env,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await proc.communicate()
        return proc.returncode, out.decode(), err.decode()

    async def test_status_by_id_and_latest(self):
        self.write_result("succeeded", changes={"actions_added": ["audit-tail"]})
        rc, out, _ = await self.client("update-status", UID)
        self.assertEqual(rc, 0)
        self.assertIn("[OK] self-update", out)
        self.assertIn("+audit-tail", out)
        rc, out, _ = await self.client("update-status", "--json")
        self.assertEqual(json.loads(out)["id"], UID)

    async def test_exit_codes_follow_the_outcome(self):
        for status, code in [("rolled_back", 70), ("rejected", 65), ("rollback_failed", 71), ("failed", 70)]:
            with self.subTest(status):
                self.write_result(status)
                rc, out, _ = await self.client("update-status", UID)
                self.assertEqual(rc, code, out)

    async def test_bad_and_unknown_ids(self):
        rc, _, err = await self.client("update-status", "../../etc/passwd")
        self.assertEqual(rc, 65)  # normalised away before routing: 404
        rc, _, err = await self.client("update-status", "u-bad")
        self.assertEqual(rc, 65)
        self.assertIn("400", err)
        rc, _, err = await self.client("update-status", "u-20000101T000000-000000")
        self.assertEqual(rc, 65)
        self.assertIn("no such update", err)

    async def test_queued_request_is_visible(self):
        self.assertEqual(su.cmd_request(self.paths, "v0.2.1", "c" * 40), 0)
        rc, out, _ = await self.client("update-status", "--json")
        view = json.loads(out)
        self.assertEqual(view["status"], "queued")
        rc, out, _ = await self.client("update-status", view["id"], "--json")
        self.assertEqual(json.loads(out)["status"], "queued")

    async def test_wait_follows_the_update_to_the_end(self):
        self.write_result("running")

        async def finish_later():
            await asyncio.sleep(1.5)
            self.write_result("succeeded")

        task = asyncio.create_task(finish_later())
        rc, out, err = await self.client("update-status", UID, "--wait")
        await task
        self.assertEqual(rc, 0, err)
        self.assertIn("running", err)
        self.assertIn("[OK]", out)

    async def test_wait_retries_an_update_that_isnt_visible_yet(self):
        """Right after the self-update request runs, the updater may not have written the update's first
        result: the client used to stop with 'no such update' (2026-12-02)."""

        async def appear_later():
            await asyncio.sleep(1)
            self.write_result("succeeded")

        task = asyncio.create_task(appear_later())
        rc, out, err = await self.client("update-status", UID, "--wait")
        await task
        self.assertEqual(rc, 0, err)
        self.assertIn("[OK]", out)
        rc, _, err = await self.client("update-status", "u-20261129T120000-ffffff")  # without --wait: no retry
        self.assertEqual(rc, 65, err)

    async def test_wait_survives_the_broker_restarting(self):
        """The update restarts the broker; the client keeps retrying instead of failing."""
        self.write_result("succeeded")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            free_port = s.getsockname()[1]
        url = f"http://127.0.0.1:{free_port}"

        async def start_later():
            await asyncio.sleep(2)
            runner = web.AppRunner(create_app(None, "", update_paths=self.paths))
            await runner.setup()
            await web.TCPSite(runner, "127.0.0.1", free_port).start()
            return runner

        task = asyncio.create_task(start_later())
        rc, out, err = await self.client("update-status", UID, "--wait", url=url)
        runner = await task
        await runner.cleanup()
        self.assertEqual(rc, 0, err)
        self.assertIn("retrying", err)
        self.assertIn("[OK]", out)


if __name__ == "__main__":
    unittest.main()


class RealHealthAndNotifyTests(unittest.IsolatedAsyncioTestCase):
    """The real Env.health (HTTP, journal, systemd stubbed) and the Discord payload."""

    async def asyncSetUp(self):
        from approval_broker.audit import AuditLog
        from approval_broker.broker import Broker
        from approval_broker.totp import TotpGuard

        from .helpers import SECRET, make_config
        from .test_broker import FakeNotifier

        cfg, tmp = make_config()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.broker = Broker(cfg, TotpGuard(SECRET, None), FakeNotifier(), AuditLog(None))
        self.runner = web.AppRunner(create_app(self.broker, ""))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.actions = sorted(cfg.actions)
        self.tmp = tmp

    async def asyncTearDown(self):
        await self.runner.cleanup()

    def env(self, journal="INFO connected to Discord as bot#1", state="active"):
        class E(su.Env):
            def systemctl(s, *a, check=True):
                return state if a[0] == "is-active" else "1234"

            def journal_since(s, since):
                return journal

        e = E(su.Paths.under(self.tmp))
        return e

    def cfg(self, actions):
        return {"server": {"listen_host": "0.0.0.0", "listen_port": self.port}, "secrets_file": "/nonexistent",
                "actions": {a: {} for a in actions}}

    async def health(self, env, cfg, timeout=0.1, **kw):
        from unittest import mock
        with mock.patch.object(su.time, "sleep", lambda s: None):
            return await asyncio.to_thread(env.health, cfg, 0, timeout, **kw)

    async def test_healthy(self):
        detail = await self.health(self.env(), self.cfg(self.actions))
        self.assertIn(f"API lists {len(self.actions)} action(s)", detail)

    async def test_rollback_check_reports_but_does_not_require_discord(self):
        detail = await self.health(self.env(journal=""), self.cfg(self.actions), require_discord=False)
        self.assertIn("Discord NOT connected", detail)

    async def test_unhealthy_reasons(self):
        cases = [
            (self.env(), self.cfg(self.actions + ["missing"]), "config has"),
            (self.env(journal="still connecting"), self.cfg(self.actions), "connected to Discord"),
            (self.env(state="failed"), self.cfg(self.actions), "service is failed"),
        ]
        for env, cfg, why in cases:
            with self.subTest(why):
                with self.assertRaisesRegex(su.StepError, why):
                    await self.health(env, cfg)

    def test_discord_payload(self):
        from unittest import mock
        (self.tmp / "secrets.toml").write_text('discord_token = "tok"\ntotp_secret = "x"\n')
        cfg = {"secrets_file": str(self.tmp / "secrets.toml"), "discord": {"channel_id": 42, "approver_user_ids": [7]}}
        sent = []

        class Resp:
            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

        def fake_urlopen(req, timeout):
            sent.append(req)
            return Resp()

        with mock.patch.object(su.urllib.request, "urlopen", fake_urlopen):
            self.assertEqual(su.Env(su.Paths.under(self.tmp)).notify(cfg, "[OK] hi ```x```"), "posted to Discord")
            su.Env(su.Paths.under(self.tmp)).notify(cfg, "[ROLLED BACK] no", alert=True)
        quiet, loud = (json.loads(r.data) for r in sent)
        self.assertTrue(sent[0].full_url.endswith("/channels/42/messages"))
        self.assertEqual(sent[0].get_header("Authorization"), "Bot tok")
        self.assertEqual(quiet["allowed_mentions"], {"parse": []})
        self.assertNotIn("```x```", quiet["content"])  # can't break out of the code block
        self.assertTrue(loud["content"].startswith("<@7>"))
        self.assertEqual(loud["allowed_mentions"], {"parse": [], "users": ["7"]})
