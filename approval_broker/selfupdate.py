"""Versioned installs, self-update and automatic rollback for the broker host.

Standard library only, and no imports from the rest of the package, so it can run
straight from a fresh checkout (`python3 -I approval_broker/selfupdate.py install ...`)
before any venv exists.

Layout (root-owned; the broker user can't write any of it):

    /opt/approval-broker/
        releases/<ref>-<config-id>/
            app/          the public repo at <ref>
            venv/         built in place (a venv hard-codes its own path)
            config/       config.toml (+ sudoers, helpers, ...) from the config repo at a commit
            RELEASE.json  what this release is, and when it last passed a health check
        current  -> releases/<id>   what the service runs
        previous -> releases/<id>   the release before current (the rollback target)
    /var/lib/approval-broker-update/            root, 0755
        results/<update-id>.json                one per install/update/rollback; the broker serves these
        journal.json                            exists only while a switch is in progress
        backup/                                 unit files and sudoers from before the switch
    /var/lib/approval-broker/update-request.json  a queued self-update, written by the broker user

Switching releases = write the journal, back up the unit files and sudoers, repoint two
symlinks, install the new release's unit files (and sudoers), restart, health-check. If the
health check fails, the same steps run in reverse to the release that was running before.

Commands:
    install   build a release and switch to it (root; install.sh and deploy.sh use this)
    request   queue a self-update (the broker user; this is what the self-update action runs)
    run       apply the queued request (root; approval-broker-update.service)
    rollback  switch back to the previous release (root)
    recover   undo a switch that was interrupted (root; `run` and `install` do this first)
    status    show releases and the latest result
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import secrets as pysecrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

BROKER_USER = "approval-broker"
SERVICE = "approval-broker.service"
UNITS = ("approval-broker.service", "approval-broker-update.service", "approval-broker-update.path")
TAG_RE = re.compile(r"^v(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ID_RE = re.compile(r"^u-\d{8}T\d{6}-[0-9a-f]{6}$")
TERMINAL = frozenset({"succeeded", "failed", "rolled_back", "rollback_failed", "rejected"})
SPOOL_MAX_BYTES = 4096
LOG_LINES = 200
TEST_TIMEOUT_SECONDS = 300  # the release's unit tests; then SIGABRT (stack dump), then SIGKILL
ECHO = True  # print progress (to the journal); tests turn it off


class StepError(Exception):
    """A step failed. The message is safe to show the approver and the agent."""


class Rejected(Exception):
    """The request was refused before anything changed."""


@dataclasses.dataclass(frozen=True)
class Paths:
    base: Path = Path("/opt/approval-broker")
    legacy: Path = Path("/opt/approval-broker-legacy")
    state: Path = Path("/var/lib/approval-broker-update")
    spool: Path = Path("/var/lib/approval-broker/update-request.json")
    units: Path = Path("/etc/systemd/system")
    sudoers: Path = Path("/etc/sudoers.d/approval-broker")
    etc: Path = Path("/etc/approval-broker")

    @classmethod
    def under(cls, root: Path) -> "Paths":
        d = cls()
        return cls(**{f.name: root / str(getattr(d, f.name)).lstrip("/") for f in dataclasses.fields(cls)})

    @property
    def releases(self) -> Path:
        return self.base / "releases"

    @property
    def current(self) -> Path:
        return self.base / "current"

    @property
    def previous(self) -> Path:
        return self.base / "previous"

    @property
    def results(self) -> Path:
        return self.state / "results"

    @property
    def journal(self) -> Path:
        return self.state / "journal.json"

    @property
    def backup(self) -> Path:
        return self.state / "backup"

    @property
    def lock(self) -> Path:
        return self.state / "lock"


DEFAULT_PATHS = Paths()


# ---------------------------------------------------------------------------
# Settings: the [update] table of config.toml


@dataclasses.dataclass(frozen=True)
class Settings:
    public_repo: str
    config_repo: str = ""  # local clone of the config repo (root's), fetched before each update
    config_branch: str = "main"
    keep_releases: int = 5
    health_timeout_seconds: int = 120
    run_tests: bool = True
    allow_sudoers_change: bool = False  # for self-updates; installs by hand may always change it
    require_merged_by: str = ""  # GitHub login that must have merged the PR whose merge commit is deployed
    github_repo: str = ""  # owner/name of the config repo, for that check
    github_token_file: str = ""

    @classmethod
    def from_config(cls, data: dict) -> "Settings":
        table = data.get("update")
        if not isinstance(table, dict):
            raise StepError("config.toml has no [update] table")
        known = {f.name: f for f in dataclasses.fields(cls)}
        unknown = set(table) - set(known)
        if unknown:
            raise StepError(f"[update]: unknown keys {sorted(unknown)}")
        values = {}
        for name, f in known.items():
            if name not in table:
                if f.default is dataclasses.MISSING:
                    raise StepError(f"[update]: {name} is required")
                continue
            value = table[name]
            want = type(f.default) if f.default is not dataclasses.MISSING else str
            if type(value) is not want:
                raise StepError(f"[update]: {name} must be a {want.__name__}")
            values[name] = value
        s = cls(**values)
        if s.keep_releases < 2:
            raise StepError("[update]: keep_releases must be at least 2")
        if s.health_timeout_seconds < 10:
            raise StepError("[update]: health_timeout_seconds must be at least 10")
        if s.require_merged_by and not (s.github_repo and s.github_token_file):
            raise StepError("[update]: require_merged_by needs github_repo and github_token_file")
        if s.config_repo and not os.path.isabs(s.config_repo):
            raise StepError("[update]: config_repo must be an absolute path")
        return s


def load_toml(path: Path) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


# ---------------------------------------------------------------------------
# Results: what the approver and the agent see


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def new_update_id() -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"u-{stamp}-{pysecrets.token_hex(3)}"


def write_json_atomic(path: Path, data: dict, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class Result:
    def __init__(self, paths: Paths, update_id: str, kind: str, echo: bool | None = None) -> None:
        self.paths = paths
        self.echo = ECHO if echo is None else echo
        self.data: dict = {
            "id": update_id,
            "kind": kind,
            "status": "running",
            "phase": "starting",
            "started_at": now_iso(),
            "finished_at": None,
            "from": None,
            "to": None,
            "error": "",
            "changes": {},
            "health": "",
            "summary": "",
            "log": [],
        }

    @property
    def id(self) -> str:
        return self.data["id"]

    def log(self, msg: str) -> None:
        line = f"{datetime.datetime.now().strftime('%H:%M:%S')} {msg}"
        self.data["log"] = (self.data["log"] + [line])[-LOG_LINES:]
        if self.echo:
            print(line, flush=True)
        self.save()

    def phase(self, name: str) -> None:
        self.data["phase"] = name
        self.log(f"== {name}")

    def save(self) -> None:
        write_json_atomic(self.paths.results / f"{self.id}.json", self.data)

    def fail_here(self, error: str) -> None:
        """Record the first failure and the phase it happened in, before rolling back."""
        if not self.data.get("failed_phase"):
            self.data["failed_phase"] = self.data["phase"]
        self.data["error"] = error

    def finish(self, status: str, error: str = "") -> None:
        if error and not self.data.get("failed_phase"):
            self.data["failed_phase"] = self.data["phase"]
        self.data["status"] = status
        self.data["error"] = error
        self.data["phase"] = "done"
        self.data["finished_at"] = now_iso()
        self.data["summary"] = summarize(self.data)
        self.save()
        if self.echo:
            print(self.data["summary"], flush=True)


def describe_release(manifest: dict | None) -> str:
    if not manifest:
        return "nothing"
    cfg = manifest.get("config_commit") or manifest.get("config_hash") or "?"
    return f"{manifest.get('ref')} + config {cfg[:12]}"


def summarize(data: dict) -> str:
    icon = {"succeeded": "OK", "rolled_back": "ROLLED BACK", "rollback_failed": "BROKER DOWN",
            "failed": "FAILED", "rejected": "REJECTED"}.get(data["status"], data["status"].upper())
    lines = [f"[{icon}] {data['kind']} {data['id']}: {describe_release(data.get('from'))} -> {describe_release(data.get('to'))}"]
    if data.get("error"):
        lines.append(f"Error ({data.get('failed_phase') or data.get('phase')}): {data['error']}")
    ch = data.get("changes") or {}
    if ch:
        for key, label in (("public_commits", "Public commits"), ("config_commits", "Config commits")):
            items = ch.get(key)
            if items:
                lines.append(f"{label}:")
                lines += [f"  {c}" for c in items[:15]]
                if len(items) > 15:
                    lines.append(f"  ... {len(items) - 15} more")
        acts = [f"+{a}" for a in ch.get("actions_added", [])] + [f"-{a}" for a in ch.get("actions_removed", [])] + [
            f"~{a}" for a in ch.get("actions_changed", [])]
        lines.append(f"Actions: {' '.join(acts) if acts else 'unchanged'}")
        flags = []
        if ch.get("sudoers_changed"):
            flags.append("SUDOERS CHANGED")
        if ch.get("raw_changed"):
            flags.append("[raw] CHANGED")
        if ch.get("policy_changed"):
            flags.append(f"[policy] changed: {', '.join(ch['policy_changed'])}")
        if ch.get("update_changed"):
            flags.append("[update] changed")
        if ch.get("units_changed"):
            flags.append(f"units changed: {', '.join(ch['units_changed'])}")
        if flags:
            lines.append("Also: " + "; ".join(flags))
    if data.get("health"):
        lines.append(f"Health: {data['health']}")
    if data["status"] == "rollback_failed":
        lines.append("The broker may be down. SSH in and run: deploy.sh status")
    return "\n".join(lines)


def read_result(paths: Paths, update_id: str) -> dict | None:
    """For the API. update_id is 'latest' or a validated ID."""
    queued = read_spool_view(paths)
    if update_id == "latest":
        try:
            files = sorted(paths.results.glob("u-*.json"), key=lambda p: p.stat().st_mtime)
        except OSError:
            files = []
        latest = None
        if files:
            with contextlib.suppress(OSError, ValueError):
                latest = json.loads(files[-1].read_text())
        if queued and (latest is None or queued["requested_at"] >= (latest.get("started_at") or "")):
            return queued
        return latest
    if not ID_RE.fullmatch(update_id):
        return None
    try:
        return json.loads((paths.results / f"{update_id}.json").read_text())
    except FileNotFoundError:
        return queued if queued and queued["id"] == update_id else None
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# The spool: a queued request from the broker user


def validate_request(data: object) -> dict:
    if not isinstance(data, dict) or set(data) != {"id", "ref", "config_commit", "requested_at"}:
        raise Rejected("malformed request file")
    if not (isinstance(data["id"], str) and ID_RE.fullmatch(data["id"])):
        raise Rejected("malformed request id")
    if not (isinstance(data["ref"], str) and TAG_RE.fullmatch(data["ref"])):
        raise Rejected("ref must be a release tag vX.Y.Z")
    if not (isinstance(data["config_commit"], str) and SHA_RE.fullmatch(data["config_commit"])):
        raise Rejected("config commit must be a full 40-character SHA")
    if not isinstance(data["requested_at"], str) or len(data["requested_at"]) > 40:
        raise Rejected("malformed requested_at")
    return data


def read_spool_file(path: Path, expect_uid: int) -> dict:
    """Read the request without following links and without echoing its content anywhere."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Rejected("request file is a symlink") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Rejected("request file is not a regular file")
        if st.st_uid != expect_uid:
            raise Rejected("request file has the wrong owner")
        if st.st_size > SPOOL_MAX_BYTES:
            raise Rejected("request file is too large")
        raw = os.read(fd, SPOOL_MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        data = json.loads(raw)
    except ValueError:
        raise Rejected("request file is not JSON") from None
    return validate_request(data)


def read_spool_view(paths: Paths) -> dict | None:
    try:
        data = read_spool_file(paths.spool, os.getuid())
    except (OSError, Rejected):
        return None
    return {"id": data["id"], "kind": "self-update", "status": "queued", "phase": "queued",
            "requested_at": data["requested_at"], "started_at": data["requested_at"],
            "to": {"ref": data["ref"], "config_commit": data["config_commit"]},
            "summary": f"[QUEUED] self-update {data['id']} to {data['ref']} + config {data['config_commit'][:12]}"}


UPDATE_STALE_SECONDS = 3600  # a result not written for this long belongs to an updater that died


def in_progress(paths: Paths) -> dict | None:
    """The queued or running self-update, if any. The broker starts nothing new meanwhile: the switch restarts it,
    and a restart ends whatever it is running (a flow paused at a gate is lost)."""
    queued = read_spool_view(paths)
    if queued:
        return queued
    try:
        files = sorted(paths.results.glob("u-*.json"), key=lambda p: p.stat().st_mtime)
        if not files:
            return None
        data = json.loads(files[-1].read_text())
        age = time.time() - files[-1].stat().st_mtime
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("status") in TERMINAL or age > UPDATE_STALE_SECONDS:
        return None
    return data


def broker_flows(paths: Paths, cfg: dict | None) -> list[str]:
    """Flows a restart would harm: those the running broker has journaled (approved and not finished), from its
    state directory, except one that still waits at its accept step."""
    state = Path(cfg["state_dir"]) if cfg and isinstance(cfg.get("state_dir"), str) else paths.spool.parent
    out = []
    try:
        journals = sorted((state / "flows").glob("*.json"))
    except OSError:
        return out
    for path in journals:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        gate = data.get("gate") if isinstance(data, dict) else None
        if isinstance(data, dict) and data.get("asking") is True and data.get("may_change") is False:
            continue  # waiting at its accept step: nothing has changed, and it is reported and asked for again
        where = f"paused at gate {gate.get('id')}" if isinstance(gate, dict) else "running"
        out.append(f"{path.stem} ({data.get('flow', '?') if isinstance(data, dict) else '?'}, {where})")
    return out


def cmd_request(paths: Paths, ref: str, config_commit: str) -> int:
    """Runs as the broker user, via the approved self-update action."""
    try:
        validate_request({"id": "u-00000000T000000-000000", "ref": ref, "config_commit": config_commit, "requested_at": ""})
    except Rejected as e:
        print(f"refused: {e}", file=sys.stderr)
        return 65
    if paths.spool.exists() or paths.spool.is_symlink():
        print("refused: an update is already queued", file=sys.stderr)
        return 75
    latest = read_result(paths, "latest")
    if latest and latest.get("status") == "running":
        print(f"refused: update {latest.get('id')} is still running", file=sys.stderr)
        return 75
    data = {"id": new_update_id(), "ref": ref, "config_commit": config_commit, "requested_at": now_iso()}
    tmp = paths.spool.with_name(f".{paths.spool.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, paths.spool)
    print(data["id"])
    print(f"queued self-update {data['id']}: {ref} + config {config_commit[:12]}", file=sys.stderr)
    print(f"follow it with: request-elevated update-status {data['id']} --wait", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# Side effects. Tests replace the ones that need root, systemd or the network.


TEST_LINE_RE = re.compile(r"(test_\w+) \(([\w.]+)\) \.\.\.")


def summarize_test_failure(returncode: int, output: str, label: str = "unit tests") -> str:
    """The parts of a unittest -v run that say what broke: the running test, its stack, FAIL/ERROR sections."""
    lines = [ln for ln in output.splitlines() if not ln.lstrip().startswith("Binary file")]  # C stack (3.14+)
    if returncode == 124:
        running = TEST_LINE_RE.findall(output)
        head = f"the release's {label} hung and were aborted after {TEST_TIMEOUT_SECONDS}s"
        if running:
            head += f"; running: {running[-1][0]} ({running[-1][1]})"
        frames = [ln.strip() for ln in lines if ln.lstrip().startswith('File "')][:20]
        return head + ("\nstack (most recent call first):\n" + "\n".join(frames) if frames else "")
    failing = [ln for ln in lines if ln.startswith(("FAIL: ", "ERROR: "))]
    return (f"the release's {label} failed (exit {returncode})"
            + ("; " + "; ".join(failing[:10]) if failing else "") + "\n" + tail("\n".join(lines), 1500))


def _text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else value.decode("utf-8", "replace")


def tail(text: str, n: int = 1500) -> str:
    text = text.strip()
    return text if len(text) <= n else "..." + text[-n:]


class Env:
    def __init__(self, paths: Paths) -> None:
        self.paths = paths
        self.is_root = os.geteuid() == 0

    def broker_uid(self) -> int:
        return pwd.getpwnam(BROKER_USER).pw_uid

    def run(self, argv: list[str], *, cwd: Path | None = None, user: str | None = None,
            timeout: float = 600, input: bytes | None = None, check: bool = True, text: bool = True):
        home = os.environ.get("HOME", "/root")
        if user:
            argv = ["runuser", "-u", user, "--", *argv]
            home = pwd.getpwnam(user).pw_dir
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "HOME": home, "GIT_TERMINAL_PROMPT": "0", "PYTHONDONTWRITEBYTECODE": "1"}
        # Hosts behind a proxy need it for git and pip.
        env.update({k: v for k, v in os.environ.items() if k.lower() in ("http_proxy", "https_proxy", "no_proxy")})
        # Own process group and no terminal stdin: on timeout the whole group is killed, so a child
        # that keeps the output pipes open can't make us wait forever.
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, text=text, start_new_session=True,
                                    stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as e:
            raise StepError(f"{argv[0]}: {e}") from None
        try:
            out, err = proc.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.kill()
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                out, err = ("", "") if text else (b"", b"")
            raise StepError(f"{shlex.join(argv)} timed out after {timeout:.0f}s: {tail(_text(err or out), 2500)}") from None
        p = subprocess.CompletedProcess(argv, proc.returncode, out, err)
        if check and p.returncode != 0:
            raise StepError(f"{shlex.join(argv)} exited {p.returncode}: {tail(_text(p.stderr or p.stdout), 2500)}")
        return p

    def git(self, *args: str, cwd: Path | None = None, text: bool = True):
        return self.run(["git", *args], cwd=cwd, text=text)

    def systemctl(self, *args: str, check: bool = True) -> str:
        return self.run(["systemctl", *args], check=check).stdout.strip()

    def build_venv(self, rel: Path) -> None:
        self.run([sys.executable if not self.is_root else "python3", "-m", "venv", str(rel / "venv")])
        self.run([str(rel / "venv/bin/pip"), "install", "--quiet", "--no-cache-dir", "--disable-pip-version-check",
                  "-c", str(rel / "app/deploy/constraints.txt"), str(rel / "app")], timeout=900)

    def fix_ownership(self, rel: Path) -> None:
        if not self.is_root:
            return
        for root, dirs, files in os.walk(rel):
            for name in [*dirs, *files]:
                p = os.path.join(root, name)
                os.lchown(p, 0, 0)
                if not os.path.islink(p):
                    os.chmod(p, os.lstat(p).st_mode & ~0o022)
        os.chown(rel, 0, 0)
        os.chmod(rel, 0o755)

    def preflight(self, rel: Path, settings: Settings) -> list[str]:
        user = BROKER_USER if self.is_root else None
        notes = []
        self.run([str(rel / "venv/bin/approval-broker"), "check-config", "--config", str(rel / "config/config.toml"),
                  "--current-release", str(rel)], user=user)
        notes.append("config check passed")
        if settings.run_tests:
            # The public code's tests, then the config repo's own tests (e.g. for its helper scripts).
            for where, label in (("app", "unit tests"), ("config", "config repo tests")):
                if (rel / where / "tests").is_dir():
                    self.run_tests(rel, rel / where, label, user)
                    notes.append(f"{label} passed")
        return notes

    def run_tests(self, rel: Path, cwd: Path, label: str, user: str | None) -> None:
        # timeout(1) runs inside runuser (which may start its own session), so a hung test gets
        # SIGABRT: faulthandler prints every thread's stack, and -v names the test, in the error.
        p = self.run(["timeout", "-s", "ABRT", "-k", "15", str(TEST_TIMEOUT_SECONDS),
                      str(rel / "venv/bin/python"), "-X", "faulthandler", "-m", "unittest", "discover", "-v",
                      "-s", "tests", "-t", "."], cwd=cwd, user=user, timeout=TEST_TIMEOUT_SECONDS + 60, check=False)
        if p.returncode != 0:
            raise StepError(summarize_test_failure(p.returncode, _text(p.stderr) + _text(p.stdout), label))

    def visudo_check(self, path: Path) -> None:
        self.run(["visudo", "-c", "-q", "-f", str(path)])

    def secrets_present(self, cfg: dict) -> bool:
        return Path(cfg.get("secrets_file", "/etc/approval-broker/secrets.toml")).exists()

    def journal_since(self, since: float) -> str:
        return self.run(["journalctl", "-u", SERVICE, "--since", f"@{int(since)}", "-o", "cat", "--no-pager"],
                        check=False).stdout

    def http_actions(self, cfg: dict) -> list[str]:
        server = cfg.get("server", {})
        host = server.get("listen_host", "127.0.0.1")
        host = {"0.0.0.0": "127.0.0.1", "::": "::1", "": "127.0.0.1"}.get(host, host)
        if ":" in host:
            host = f"[{host}]"
        req = urllib.request.Request(f"http://{host}:{server.get('listen_port', 8787)}/v1/actions")
        token = read_secrets(cfg).get("api_token", "")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5) as resp:
            return sorted(a["name"] for a in json.load(resp)["actions"])

    def health(self, cfg: dict, since: float, timeout: float, require_discord: bool = True) -> str:
        """Healthy = active, API answers with exactly this config's actions, Discord connected, still up 5s later.

        Rolling back to a release that was healthy before skips the Discord requirement (it's reported
        instead): if Discord itself is down, the old release is still the best place to be.
        """
        want = sorted((cfg.get("actions") or {}).keys())
        deadline = time.monotonic() + timeout
        last = "not checked yet"
        while True:
            try:
                state = self.systemctl("is-active", SERVICE, check=False)
                if state != "active":
                    raise StepError(f"service is {state}")
                try:
                    got = self.http_actions(cfg)
                except (OSError, ValueError, KeyError) as e:
                    raise StepError(f"API not answering: {e}") from None
                if got != want:
                    raise StepError(f"API lists actions {got}, config has {want}")
                discord_ok = "connected to Discord" in self.journal_since(since)
                if require_discord and not discord_ok:
                    raise StepError("bot has not logged 'connected to Discord' yet")
                pid = self.systemctl("show", "-p", "MainPID", "--value", SERVICE)
                time.sleep(5)
                if self.systemctl("is-active", SERVICE, check=False) != "active" or \
                        self.systemctl("show", "-p", "MainPID", "--value", SERVICE) != pid:
                    raise StepError("service restarted during the stability check")
                return (f"service active, API lists {len(want)} action(s), "
                        + ("Discord connected" if discord_ok else "Discord NOT connected yet (is Discord down?)"))
            except StepError as e:
                last = str(e)
            if time.monotonic() >= deadline:
                log = tail(self.journal_since(since), 1200)
                raise StepError(f"not healthy after {timeout:.0f}s: {last}" + (f"\nservice log:\n{log}" if log else ""))
            time.sleep(2)

    def notify(self, cfg: dict, text: str, alert: bool = False) -> str:
        """Post to the approval channel through Discord's REST API (works while the broker is down)."""
        token = read_secrets(cfg).get("discord_token", "")
        discord = dict(cfg.get("discord", {}))
        if cfg.get("discord_file"):
            with contextlib.suppress(OSError, ValueError):
                discord.update(load_toml(Path(cfg["discord_file"])))
        channel = discord.get("channel_id")
        if not token or not channel:
            return "no Discord token or channel; not posted"
        mention = ""
        allowed: dict = {"parse": []}
        approvers = [u for u in discord.get("approver_user_ids", []) if isinstance(u, int)]
        if alert and approvers:
            mention = " ".join(f"<@{u}>" for u in approvers) + "\n"
            allowed = {"parse": [], "users": [str(u) for u in approvers]}
        body = mention + "```\n" + text.replace("```", "'''")[: 1900 - len(mention)] + "\n```"
        req = urllib.request.Request(
            f"https://discord.com/api/v10/channels/{int(channel)}/messages",
            data=json.dumps({"content": body, "allowed_mentions": allowed}).encode(),
            headers={"Authorization": f"Bot {token}", "Content-Type": "application/json",
                     "User-Agent": "approval-broker-update (selfupdate, 1)"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15):
                return "posted to Discord"
        except (urllib.error.URLError, OSError) as e:
            return f"Discord post failed: {e}"

    def github_merged_by(self, repo: str, sha: str, token_file: str) -> str:
        try:
            token = Path(token_file).read_text().strip()
        except OSError as e:
            raise StepError(f"can't read the GitHub token ({token_file}): {e.strerror}") from None

        def get(path: str):
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}{path}", headers={
                "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "approval-broker-update"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.load(resp)

        try:
            for pr in get(f"/commits/{sha}/pulls"):
                if pr.get("merged_at") and pr.get("merge_commit_sha") == sha:
                    return (get(f"/pulls/{int(pr['number'])}").get("merged_by") or {}).get("login", "")
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise StepError(f"GitHub check failed: {e}") from None
        return ""


def read_secrets(cfg: dict) -> dict:
    try:
        return load_toml(Path(cfg.get("secrets_file", "/etc/approval-broker/secrets.toml")))
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------------------
# Releases


def semver(ref: str) -> tuple[int, int, int] | None:
    m = TAG_RE.fullmatch(ref)
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def read_manifest(rel: Path | None) -> dict | None:
    if rel is None:
        return None
    try:
        return json.loads((rel / "RELEASE.json").read_text())
    except (OSError, ValueError):
        return None


def resolve_link(link: Path) -> Path | None:
    if not link.is_symlink():
        return None
    target = link.resolve()
    return target if target.is_dir() else None


def point(link: Path, target: Path | None) -> None:
    """Atomically repoint (or remove) a symlink. Targets are stored relative to the link."""
    if target is None:
        with contextlib.suppress(FileNotFoundError):
            link.unlink()
        return
    tmp = link.with_name(f".{link.name}.tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    os.symlink(os.path.relpath(target, link.parent), tmp)
    os.replace(tmp, link)


def is_legacy(paths: Paths) -> bool:
    """The single-directory layout from v0.1.x: /opt/approval-broker/venv, no releases/."""
    return (paths.base / "venv").is_dir() and not paths.releases.exists()


@dataclasses.dataclass
class Source:
    ref: str  # tag (or full commit SHA for installs by hand)
    public_repo: str
    config_repo: Path | None = None  # git clone to take config/ from
    config_commit: str = ""
    config_branch: str = "main"
    config_files: dict[str, Path] = dataclasses.field(default_factory=dict)  # name in config/ -> local file

    def release_id(self) -> str:
        ref = self.ref if TAG_RE.fullmatch(self.ref) else self.ref[:12]
        if self.config_commit:
            return f"{ref}-{self.config_commit[:12]}"
        h = hashlib.sha256()
        for name in sorted(self.config_files):
            h.update(name.encode() + b"\0" + self.config_files[name].read_bytes() + b"\0")
        return f"{ref}-cfg{h.hexdigest()[:9]}"

    def config_hash(self) -> str:
        return self.release_id().rsplit("-cfg", 1)[-1] if not self.config_commit else ""


def fetch_config_repo(env: Env, src: Source, result: Result) -> None:
    repo = src.config_repo
    assert repo is not None
    env.git("-C", str(repo), "fetch", "--quiet", "origin")
    if env.run(["git", "-C", str(repo), "cat-file", "-e", f"{src.config_commit}^{{commit}}"], check=False).returncode:
        raise Rejected(f"config commit {src.config_commit} not found")
    branch = f"origin/{src.config_branch}"
    if env.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", src.config_commit, branch], check=False).returncode:
        raise Rejected(f"config commit {src.config_commit[:12]} is not on {src.config_branch} (merge the PR first)")
    result.log(f"config commit {src.config_commit[:12]} is on {src.config_branch}")


def build_release(env: Env, paths: Paths, src: Source, result: Result) -> Path:
    rel = paths.releases / src.release_id()
    current, previous = resolve_link(paths.current), resolve_link(paths.previous)
    if rel.exists():
        if rel == current:
            raise Rejected(f"{rel.name} is already the current release")
        if rel == previous and read_manifest(rel):
            result.log(f"reusing the existing release {rel.name}")
            return rel
        shutil.rmtree(rel)
    paths.releases.mkdir(parents=True, exist_ok=True)
    rel.mkdir(mode=0o755)
    (rel / "BUILDING").touch()
    try:
        result.log(f"public code {src.ref} from {src.public_repo}")
        env.git("clone", "--quiet", src.public_repo, str(rel / "app"))
        refspec = f"refs/tags/{src.ref}" if TAG_RE.fullmatch(src.ref) else src.ref
        env.git("-C", str(rel / "app"), "-c", "advice.detachedHead=false", "checkout", "--quiet", refspec)
        public_commit = env.git("-C", str(rel / "app"), "rev-parse", "HEAD").stdout.strip()
        result.log(f"public commit {public_commit[:12]}")

        cfg_dir = rel / "config"
        cfg_dir.mkdir()
        if src.config_repo:
            blob = env.git("-C", str(src.config_repo), "archive", "--format=tar", src.config_commit, text=False).stdout
            with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
                tar.extractall(cfg_dir, filter="data")
        else:
            for name, path in src.config_files.items():
                shutil.copyfile(path, cfg_dir / name)
        if not (cfg_dir / "config.toml").is_file():
            raise StepError("the config source has no config.toml")

        result.log("building the venv (pinned dependencies)")
        env.build_venv(rel)
        manifest = {
            "release": rel.name,
            "ref": src.ref,
            "public_commit": public_commit,
            "config_commit": src.config_commit,
            "config_hash": src.config_hash(),
            "built_at": now_iso(),
            "update_id": result.id,
            "healthy_at": None,
        }
        write_json_atomic(rel / "RELEASE.json", manifest)
        (rel / "BUILDING").unlink()
        env.fix_ownership(rel)
        return rel
    except BaseException:
        shutil.rmtree(rel, ignore_errors=True)
        raise


def config_changes(old: Path | None, new: Path) -> dict:
    def tables(rel: Path | None) -> dict:
        if rel is None:
            return {}
        with contextlib.suppress(OSError, ValueError):
            return load_toml(rel / "config/config.toml")
        return {}

    o, n = tables(old), tables(new)
    oa, na = o.get("actions") or {}, n.get("actions") or {}
    dump = lambda v: json.dumps(v, sort_keys=True, default=str)  # noqa: E731
    op, np_ = o.get("policy") or {}, n.get("policy") or {}

    def read(rel: Path | None, rel_path: str) -> bytes:
        try:
            return (rel / rel_path).read_bytes() if rel else b""
        except OSError:
            return b""

    return {
        "actions_added": sorted(set(na) - set(oa)),
        "actions_removed": sorted(set(oa) - set(na)),
        "actions_changed": sorted(a for a in set(oa) & set(na) if dump(oa[a]) != dump(na[a])),
        "policy_changed": sorted(k for k in set(op) | set(np_) if dump(op.get(k)) != dump(np_.get(k))),
        "raw_changed": dump(o.get("raw")) != dump(n.get("raw")),
        "update_changed": dump(o.get("update")) != dump(n.get("update")),
        "sudoers_changed": read(old, "config/sudoers") != read(new, "config/sudoers"),
        "units_changed": [u for u in UNITS if read(old, f"app/deploy/{u}") != read(new, f"app/deploy/{u}")] if old else [],
    }


MAX_CHAIN = 200  # first-parent commits checked in one update (each is a GitHub API lookup)


def check_merged_chain(env: Env, src: "Source", deployed: str, settings: Settings, result: "Result") -> None:
    """Every first-parent commit after the deployed config commit, up to and including the requested one, must be
    the merge commit of a PR merged by require_merged_by. Checking only the requested commit isn't enough where
    the branch isn't protected: a commit pushed straight to it would come along with the next real merge."""
    new = src.config_commit
    chain: list[str] = []
    if deployed and deployed != new:
        out = env.git("-C", str(src.config_repo), "rev-list", "--first-parent", f"{deployed}..{new}").stdout
        chain = out.split()
    if new not in chain:
        chain.insert(0, new)  # a code-only update (or the first install): still the requested commit itself
    if len(chain) > MAX_CHAIN:
        raise Rejected(f"{len(chain)} config commits since the deployed {deployed[:12]}; more than {MAX_CHAIN} to check "
                       f"(install this one by hand)")
    for sha in chain:
        who = env.github_merged_by(settings.github_repo, sha, settings.github_token_file)
        if who != settings.require_merged_by:
            where = "" if sha == new else f" (between the deployed {deployed[:12]} and the requested {new[:12]})"
            raise Rejected(f"config commit {sha[:12]}{where} is not the merge commit of a PR merged by "
                           f"{settings.require_merged_by} (merged by: {who or 'no PR found'})")
    result.log(f"{len(chain)} config commit(s), each the merge commit of a PR merged by {settings.require_merged_by}")


def commit_log(env: Env, repo: Path, old: str, new: str) -> list[str]:
    if not old or old == new:
        return []
    if env.run(["git", "-C", str(repo), "cat-file", "-e", f"{old}^{{commit}}"], check=False).returncode:
        return [f"(previous commit {old[:12]} not in this history)"]
    if env.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", old, new], check=False).returncode:
        return [f"(not a fast-forward from {old[:12]})"]
    out = env.git("-C", str(repo), "log", "--no-merges", "--format=%h %s", f"{old}..{new}").stdout
    return out.splitlines()[:50]


# ---------------------------------------------------------------------------
# Switching


def backup_system_files(paths: Paths) -> dict:
    """Copy the installed units and sudoers file, so a rollback restores exactly what was there."""
    shutil.rmtree(paths.backup, ignore_errors=True)
    paths.backup.mkdir(parents=True)
    saved = {}
    for name, path in [*((u, paths.units / u) for u in UNITS), ("sudoers", paths.sudoers)]:
        if path.exists():
            shutil.copy2(path, paths.backup / name)
            saved[name] = True
        else:
            saved[name] = False
    return saved


def restore_system_files(paths: Paths, saved: dict) -> None:
    for name, path in [*((u, paths.units / u) for u in UNITS), ("sudoers", paths.sudoers)]:
        if saved.get(name):
            tmp = path.with_name(f".{path.name}.restore")
            shutil.copy2(paths.backup / name, tmp)
            os.replace(tmp, path)
        else:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()


def install_system_files(env: Env, paths: Paths, rel: Path) -> None:
    paths.units.mkdir(parents=True, exist_ok=True)
    for unit in UNITS:
        src = rel / "app/deploy" / unit
        if src.is_file():
            tmp = paths.units / f".{unit}.new"
            shutil.copyfile(src, tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, paths.units / unit)
    sudoers = rel / "config/sudoers"
    if sudoers.is_file():
        env.visudo_check(sudoers)
        paths.sudoers.parent.mkdir(parents=True, exist_ok=True)
        tmp = paths.sudoers.parent / ".approval-broker.new"  # sudo ignores names with a '.'
        shutil.copyfile(sudoers, tmp)
        os.chmod(tmp, 0o440)
        os.replace(tmp, paths.sudoers)


def activate(env: Env, paths: Paths, rel: Path | None, settings_timeout: int, result: Result | None,
             legacy: bool = False, require_discord: bool = True) -> str:
    """Reload systemd and (re)start the service on what `current` now points to; returns health detail."""
    env.systemctl("daemon-reload")
    if legacy:
        try:
            cfg = load_toml(paths.etc / "config.toml")
        except (OSError, ValueError) as e:
            raise StepError(f"can't read the v0.1 config: {e}") from None
    else:
        assert rel is not None
        cfg = load_toml(rel / "config/config.toml")
    env.systemctl("enable", "--quiet", SERVICE, check=False)
    env.systemctl("enable", "--quiet", "--now", "approval-broker-update.path", check=False)
    if not env.secrets_present(cfg):
        return "installed; not started because the secrets don't exist yet (deploy.sh secrets)"
    since = time.time() - 1
    env.systemctl("restart", SERVICE)
    if result:
        result.log("waiting for the health check")
    return env.health(cfg, since, settings_timeout, require_discord=require_discord)


def switch_and_check(env: Env, paths: Paths, new: Path, settings: Settings, result: Result,
                     legacy_from: bool = False) -> None:
    old = resolve_link(paths.current)
    old_previous = resolve_link(paths.previous)
    result.phase("switching")
    saved = backup_system_files(paths)
    journal = {"update_id": result.id, "from": str(old) if old else None, "previous": str(old_previous) if old_previous else None,
               "to": str(new), "legacy": legacy_from, "saved": saved, "at": now_iso()}
    write_json_atomic(paths.journal, journal, 0o600)
    try:
        point(paths.previous, old if old else old_previous)
        point(paths.current, new)
        install_system_files(env, paths, new)
        result.phase("health check")
        result.data["health"] = activate(env, paths, new, settings.health_timeout_seconds, result)
    except Exception as e:  # noqa: BLE001 - whatever went wrong, put the old version back
        err = str(e) if isinstance(e, StepError) else f"{type(e).__name__}: {e}"
        result.fail_here(err)
        result.log(f"!! {err.splitlines()[0]}")
        result.phase("rolling back")
        try:
            revert(env, paths, journal, settings.health_timeout_seconds, result)
        except Exception as e2:  # noqa: BLE001
            result.data["health"] = f"rollback failed too: {e2}"
            result.finish("rollback_failed", err)
            return
        result.finish("rolled_back", err)
        if new not in (resolve_link(paths.current), resolve_link(paths.previous)):
            shutil.rmtree(new, ignore_errors=True)
        return
    manifest = read_manifest(new) or {}
    manifest["healthy_at"] = now_iso()
    write_json_atomic(new / "RELEASE.json", manifest)
    paths.journal.unlink()
    result.finish("succeeded")


def revert(env: Env, paths: Paths, journal: dict, timeout: int, result: Result | None) -> None:
    """Put back what the journal says was running before the switch, then health-check it."""
    old = Path(journal["from"]) if journal.get("from") else None
    prev = Path(journal["previous"]) if journal.get("previous") else None
    restore_system_files(paths, journal.get("saved", {}))
    if journal.get("legacy"):
        env.systemctl("stop", SERVICE, check=False)
        point(paths.current, None)
        point(paths.previous, None)
        restore_legacy(paths)
        detail = activate(env, paths, None, timeout, result, legacy=True, require_discord=False)
    elif old is None:
        env.systemctl("stop", SERVICE, check=False)
        point(paths.current, None)
        point(paths.previous, prev)
        paths.journal.unlink(missing_ok=True)
        if result:
            result.data["health"] = "nothing was installed before; service stopped"
        return
    else:
        point(paths.current, old)
        point(paths.previous, prev)
        detail = activate(env, paths, old, timeout, result, require_discord=False)
    paths.journal.unlink(missing_ok=True)
    if result:
        result.data["health"] = f"previous version restored: {detail}"


def restore_legacy(paths: Paths) -> None:
    if not paths.legacy.is_dir():
        raise StepError(f"{paths.legacy} is missing; can't restore the old layout")
    if paths.base.exists():
        failed = paths.base.with_name(paths.base.name + ".failed")
        shutil.rmtree(failed, ignore_errors=True)
        os.rename(paths.base, failed)
    os.rename(paths.legacy, paths.base)


def prune(paths: Paths, keep: int, result: Result) -> None:
    keepers = {resolve_link(paths.current), resolve_link(paths.previous)}
    rels = sorted((p for p in paths.releases.iterdir() if p.is_dir()),
                  key=lambda p: ((read_manifest(p) or {}).get("built_at", ""), p.stat().st_mtime_ns), reverse=True)
    kept = 0
    for rel in rels:
        if rel in keepers or kept < keep:
            kept += 1
            continue
        shutil.rmtree(rel, ignore_errors=True)
        result.log(f"removed old release {rel.name}")


def recover(env: Env, paths: Paths) -> str:
    if not paths.journal.exists():
        return ""
    journal = json.loads(paths.journal.read_text())
    res = Result(paths, journal.get("update_id") or new_update_id(), "recover")
    res.data["from"] = read_manifest(Path(journal["to"])) if journal.get("to") else None
    res.data["to"] = read_manifest(Path(journal["from"])) if journal.get("from") else (
        {"ref": "v0.1 layout", "config_hash": "legacy"} if journal.get("legacy") else None)
    res.phase("recovering an interrupted switch")
    res.log("restoring what ran before it")
    try:
        revert(env, paths, journal, 120, res)
    except Exception as e:  # noqa: BLE001
        res.finish("rollback_failed", f"interrupted switch, and restoring failed: {e}")
        return res.data["summary"]
    res.finish("rolled_back", "the previous switch was interrupted")
    return res.data["summary"]


# ---------------------------------------------------------------------------
# Commands


@contextlib.contextmanager
def locked(paths: Paths):
    paths.state.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.state, 0o755)
    paths.results.mkdir(exist_ok=True)
    os.chmod(paths.results, 0o755)
    with open(paths.lock, "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StepError("another install or update is running") from None
        yield


def apply(env: Env, paths: Paths, src: Source, settings: Settings, result: Result, *, self_update: bool) -> None:
    """Build `src`, report what changes, switch to it, health-check, roll back on failure."""
    current = resolve_link(paths.current)
    cur_manifest = read_manifest(current)
    result.data["from"] = cur_manifest
    result.phase("building")
    new = build_release(env, paths, src, result)
    result.data["to"] = read_manifest(new)
    try:
        result.phase("preflight")
        if self_update and not settings.allow_sudoers_change:
            installed = paths.sudoers.read_bytes() if paths.sudoers.exists() else b""
            wanted = (new / "config/sudoers").read_bytes() if (new / "config/sudoers").exists() else installed
            if wanted != installed:
                raise Rejected("this update changes sudoers; self-updates may not (deploy it by hand with deploy.sh install)")
        for note in env.preflight(new, settings):
            result.log(note)
        if (new / "config/sudoers").is_file():
            env.visudo_check(new / "config/sudoers")
        changes = config_changes(current, new)
        if cur_manifest:
            changes["public_commits"] = commit_log(env, new / "app", cur_manifest.get("public_commit", ""), result.data["to"]["public_commit"])
            if src.config_repo and cur_manifest.get("config_commit"):
                changes["config_commits"] = commit_log(env, src.config_repo, cur_manifest["config_commit"], src.config_commit)
        result.data["changes"] = changes
        if self_update:
            # The broker refuses to start anything while an update is queued or running; this catches a flow that
            # started anyway (an older broker, a race). Restarting under it would lose it.
            cfg = None
            with contextlib.suppress(OSError, ValueError):
                cfg = load_toml(current / "config/config.toml") if current else None
            if flows := broker_flows(paths, cfg):
                raise Rejected(f"the broker has a flow in progress: {', '.join(flows)}; restarting would end it. "
                               "Ask for the update again once it has finished")
    except (StepError, Rejected):
        if new != resolve_link(paths.previous):
            shutil.rmtree(new, ignore_errors=True)
        raise
    switch_and_check(env, paths, new, settings, result)
    if result.data["status"] == "succeeded":
        prune(paths, settings.keep_releases, result)
        checkout_deployed(env, src)


def checkout_deployed(env: Env, src: Source) -> None:
    """Leave the config clone at the deployed commit, so scripts run from it match what's deployed."""
    if src.config_repo and env.is_root:
        env.run(["git", "-C", str(src.config_repo), "-c", "advice.detachedHead=false", "checkout", "--quiet",
                 "--detach", src.config_commit], check=False)


def finish_with(env: Env, result: Result, cfg: dict | None, exc: BaseException | None) -> int:
    if exc is not None:
        status = "rejected" if isinstance(exc, Rejected) else "failed"
        result.finish(status, str(exc))
    if cfg is not None:
        alert = result.data["status"] != "succeeded"
        result.log(env.notify(cfg, result.data["summary"], alert=alert))
    return {"succeeded": 0, "rejected": 65, "rollback_failed": 71}.get(result.data["status"], 70)


def cmd_install(env: Env, paths: Paths, args) -> int:
    """By hand (deploy.sh / install.sh): no forward-only rule, sudoers may change."""
    if not (TAG_RE.fullmatch(args.ref) or SHA_RE.fullmatch(args.ref)):
        print("--ref must be a tag vX.Y.Z or a full commit SHA", file=sys.stderr)
        return 2
    with locked(paths):
        if msg := recover(env, paths):
            print(msg)
        result = Result(paths, new_update_id(), "install")
        cfg = None
        legacy = False
        try:
            if args.config_repo:
                if not SHA_RE.fullmatch(args.config_commit or ""):
                    raise Rejected("--config-commit must be a full 40-character SHA")
                src = Source(args.ref, args.public_repo, Path(args.config_repo), args.config_commit, args.config_branch)
                fetch_config_repo(env, src, result)
            else:
                files = {"config.toml": Path(args.config_file)} if args.config_file else {}
                if args.sudoers:
                    files["sudoers"] = Path(args.sudoers)
                if not files:
                    cur = resolve_link(paths.current)
                    if not cur:
                        raise Rejected("first install: pass --config-file or --config-repo")
                    files = {p.name: p for p in (cur / "config").iterdir() if p.is_file()}
                src = Source(args.ref, args.public_repo, config_files=files)
            if is_legacy(paths):
                result.log(f"moving the v0.1 layout aside to {paths.legacy}")
                env.systemctl("stop", SERVICE, check=False)
                shutil.rmtree(paths.legacy, ignore_errors=True)
                os.rename(paths.base, paths.legacy)
                legacy = True
            try:
                staged_cfg = settings_for_install(env, paths, src, result)
                cfg = staged_cfg[1]
                apply_install(env, paths, src, staged_cfg[0], result, legacy)
            except BaseException:
                if legacy and not resolve_link(paths.current):
                    result.log("restoring the v0.1 layout")
                    shutil.rmtree(paths.base, ignore_errors=True)
                    os.rename(paths.legacy, paths.base)
                    env.systemctl("start", SERVICE, check=False)
                raise
        except (StepError, Rejected) as e:
            return finish_with(env, result, cfg, e)
        except Exception as e:  # noqa: BLE001
            return finish_with(env, result, cfg, StepError(f"unexpected {type(e).__name__}: {e}"))
        return finish_with(env, result, cfg, None)


def settings_for_install(env: Env, paths: Paths, src: Source, result: Result) -> tuple[Settings, dict]:
    """Installs by hand use the [update] settings of the config being installed."""
    if src.config_repo:
        text = env.git("-C", str(src.config_repo), "show", f"{src.config_commit}:config.toml").stdout
        data = tomllib.loads(text)
    else:
        data = load_toml(src.config_files["config.toml"])
    if "update" not in data:
        result.log("config has no [update] table; using defaults (self-update not possible)")
        return Settings(public_repo=src.public_repo), data
    return Settings.from_config(data), data


def apply_install(env: Env, paths: Paths, src: Source, settings: Settings, result: Result, legacy: bool) -> None:
    if not legacy:
        apply(env, paths, src, settings, result, self_update=False)
        return
    # Coming from v0.1: there is no release to roll back to, only the moved-aside directory.
    result.data["from"] = {"ref": "v0.1 layout", "config_hash": "legacy"}
    result.phase("building")
    new = build_release(env, paths, src, result)
    result.data["to"] = read_manifest(new)
    result.phase("preflight")
    for note in env.preflight(new, settings):
        result.log(note)
    result.data["changes"] = config_changes(None, new)
    saved = backup_system_files(paths)
    journal = {"update_id": result.id, "from": None, "previous": None, "to": str(new), "legacy": True,
               "saved": saved, "at": now_iso()}
    write_json_atomic(paths.journal, journal, 0o600)
    result.phase("switching")
    try:
        point(paths.current, new)
        install_system_files(env, paths, new)
        result.phase("health check")
        result.data["health"] = activate(env, paths, new, settings.health_timeout_seconds, result)
    except Exception as e:  # noqa: BLE001
        result.fail_here(str(e))
        result.phase("rolling back")
        try:
            revert(env, paths, journal, settings.health_timeout_seconds, result)
        except Exception as e2:  # noqa: BLE001
            result.data["health"] = f"rollback failed too: {e2}"
            result.finish("rollback_failed", str(e))
            return
        result.finish("rolled_back", str(e))
        return
    m = read_manifest(new) or {}
    m["healthy_at"] = now_iso()
    write_json_atomic(new / "RELEASE.json", m)
    paths.journal.unlink()
    checkout_deployed(env, src)
    result.log(f"the v0.1 layout stays at {paths.legacy} until you delete it")
    result.finish("succeeded")


def cmd_run(env: Env, paths: Paths) -> int:
    """approval-broker-update.service: apply the queued self-update, if any."""
    with locked(paths):
        if msg := recover(env, paths):
            print(msg)
        if not (paths.spool.exists() or paths.spool.is_symlink()):
            print("no queued update")
            return 0
        try:
            req = read_spool_file(paths.spool, env.broker_uid())
            update_id = req["id"]
        except (Rejected, OSError) as e:
            req, update_id = None, new_update_id()
            reject_reason = str(e) if isinstance(e, Rejected) else "can't read the request file"
        finally:
            with contextlib.suppress(FileNotFoundError):
                paths.spool.unlink()  # consumed either way, so a bad file can't loop
        result = Result(paths, update_id, "self-update")
        current = resolve_link(paths.current)
        cfg = None
        with contextlib.suppress(OSError, ValueError):
            cfg = load_toml(current / "config/config.toml") if current else None
        try:
            if req is None:
                raise Rejected(reject_reason)
            if not current:
                raise Rejected("no current release; install by hand first (deploy.sh install)")
            cur = read_manifest(current) or {}
            if cfg is None:
                raise StepError("can't read the current config")
            # Policy comes from the running, known-good config, not from the one being installed.
            settings = Settings.from_config(cfg)
            if not settings.config_repo:
                raise Rejected("[update] config_repo is not set; self-update needs a config repo")
            src = Source(req["ref"], settings.public_repo, Path(settings.config_repo), req["config_commit"], settings.config_branch)
            result.data["from"] = cur
            result.data["to"] = {"ref": src.ref, "config_commit": src.config_commit}
            result.log(f"requested at {req['requested_at']}: {src.ref} + config {src.config_commit[:12]}")
            check_forward(env, src, cur, result)
            fetch_config_repo(env, src, result)
            if cur.get("config_commit") and cur["config_commit"] != src.config_commit:
                if env.run(["git", "-C", str(src.config_repo), "merge-base", "--is-ancestor", cur["config_commit"],
                            src.config_commit], check=False).returncode:
                    raise Rejected(f"config {src.config_commit[:12]} is not a descendant of the deployed "
                                   f"{cur['config_commit'][:12]}; self-updates only move forward")
            if settings.require_merged_by:
                check_merged_chain(env, src, cur.get("config_commit", ""), settings, result)
            result.log(env.notify(cfg, f"[STARTED] self-update {result.id}: {describe_release(cur)} -> "
                                       f"{src.ref} + config {src.config_commit[:12]}"))
            apply(env, paths, src, settings, result, self_update=True)
        except (StepError, Rejected) as e:
            return finish_with(env, result, cfg, e)
        except Exception as e:  # noqa: BLE001 - a bug must still produce a result and a report
            return finish_with(env, result, cfg, StepError(f"unexpected {type(e).__name__}: {e}"))
        new_cfg = cfg
        if result.data["status"] == "succeeded":
            with contextlib.suppress(OSError, ValueError):
                new_cfg = load_toml(paths.current / "config/config.toml")
        return finish_with(env, result, new_cfg, None)


def check_forward(env: Env, src: Source, cur: dict, result: Result) -> None:
    new_v, cur_v = semver(src.ref), semver(cur.get("ref", ""))
    if new_v is None:
        raise Rejected("self-updates need a release tag vX.Y.Z")
    if cur_v and new_v < cur_v:
        raise Rejected(f"{src.ref} is older than the deployed {cur['ref']}; self-updates only move forward "
                       "(use deploy.sh rollback or install by hand)")
    if src.ref == cur.get("ref") and src.config_commit == cur.get("config_commit"):
        raise Rejected(f"{src.ref} + config {src.config_commit[:12]} is already deployed")


def cmd_rollback(env: Env, paths: Paths, timeout: int) -> int:
    with locked(paths):
        if msg := recover(env, paths):
            print(msg)
            return 0
        cur, prev = resolve_link(paths.current), resolve_link(paths.previous)
        result = Result(paths, new_update_id(), "rollback")
        cfg = None
        with contextlib.suppress(OSError, ValueError):
            cfg = load_toml(cur / "config/config.toml") if cur else None
        if not (cur and prev):
            return finish_with(env, result, cfg, Rejected("there is no previous release to go back to"))
        result.data["from"], result.data["to"] = read_manifest(cur), read_manifest(prev)
        result.data["changes"] = config_changes(cur, prev)
        # After a rollback, previous points at the release we left, so it can be re-applied.
        saved = backup_system_files(paths)
        journal = {"update_id": result.id, "from": str(cur), "previous": str(prev), "to": str(prev),
                   "legacy": False, "saved": saved, "at": now_iso()}
        write_json_atomic(paths.journal, journal, 0o600)
        result.phase("switching")
        try:
            point(paths.current, prev)
            point(paths.previous, cur)
            install_system_files(env, paths, prev)
            result.phase("health check")
            result.data["health"] = activate(env, paths, prev, timeout, result)
        except Exception as e:  # noqa: BLE001
            result.fail_here(str(e))
            result.phase("undoing the rollback")
            try:
                revert(env, paths, journal, timeout, result)
            except Exception as e2:  # noqa: BLE001
                result.data["health"] = f"restoring failed too: {e2}"
                result.finish("rollback_failed", str(e))
                return finish_with(env, result, cfg, None)
            result.finish("failed", f"the previous release is not healthy, so nothing changed: {e}")
            return finish_with(env, result, cfg, None)
        paths.journal.unlink()
        result.finish("succeeded")
        return finish_with(env, result, load_toml(prev / "config/config.toml"), None)


def cmd_status(paths: Paths, as_json: bool) -> int:
    cur, prev = resolve_link(paths.current), resolve_link(paths.previous)
    rels = sorted(p.name for p in paths.releases.iterdir()) if paths.releases.is_dir() else []
    latest = read_result(paths, "latest")
    info = {"current": read_manifest(cur), "previous": read_manifest(prev), "releases": rels,
            "interrupted_switch": paths.journal.exists(), "legacy_layout": is_legacy(paths) or paths.legacy.is_dir(),
            "latest": {k: latest.get(k) for k in ("id", "kind", "status", "phase", "started_at", "finished_at", "error")} if latest else None}
    if as_json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"Current:   {describe_release(info['current'])}  ({cur.name if cur else '-'})")
    print(f"Previous:  {describe_release(info['previous'])}  ({prev.name if prev else '-'})")
    print(f"Releases:  {', '.join(rels) or '-'}")
    if info["interrupted_switch"]:
        print("!! A switch was interrupted. Run: approval-broker-update recover")
    if paths.legacy.is_dir():
        print(f"Old v0.1 layout kept at {paths.legacy} (delete it once you're happy)")
    if latest:
        print(f"Latest:    {latest.get('id')} {latest.get('kind')} {latest.get('status')} ({latest.get('finished_at') or latest.get('phase')})")
        if latest.get("summary"):
            print("\n" + latest["summary"])
    return 0


def main(argv: list[str] | None = None, env: Env | None = None, paths: Paths | None = None) -> int:
    parser = argparse.ArgumentParser(prog="approval-broker-update", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("install", help="build a release and switch to it (root)")
    p.add_argument("--public-repo", required=True)
    p.add_argument("--ref", required=True, help="release tag vX.Y.Z, or a full commit SHA")
    p.add_argument("--config-repo", help="local clone of the config repo")
    p.add_argument("--config-commit", help="full SHA of the config commit (with --config-repo)")
    p.add_argument("--config-branch", default="main")
    p.add_argument("--config-file", help="a config.toml file (instead of --config-repo)")
    p.add_argument("--sudoers", help="a sudoers file (with --config-file)")
    p = sub.add_parser("request", help="queue a self-update (the broker's self-update action)")
    p.add_argument("ref")
    p.add_argument("config_commit")
    sub.add_parser("run", help="apply the queued self-update (approval-broker-update.service)")
    p = sub.add_parser("rollback", help="switch back to the previous release (root)")
    p.add_argument("--health-timeout", type=int, default=120)
    sub.add_parser("recover", help="undo an interrupted switch (root)")
    p = sub.add_parser("status", help="show releases and the latest result")
    p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    paths = paths or DEFAULT_PATHS
    if args.cmd == "status":
        return cmd_status(paths, args.json)
    if args.cmd == "request":
        return cmd_request(paths, args.ref, args.config_commit)
    env = env or Env(paths)
    if not env.is_root and env.__class__ is Env:
        print("run as root", file=sys.stderr)
        return 1
    os.umask(0o022)
    try:
        if args.cmd == "install":
            if args.config_repo and (args.config_file or args.sudoers or not args.config_commit):
                print("give --config-repo with --config-commit, or --config-file [--sudoers]", file=sys.stderr)
                return 2
            if args.sudoers and not args.config_file:
                print("--sudoers needs --config-file", file=sys.stderr)
                return 2
            return cmd_install(env, paths, args)
        if args.cmd == "run":
            return cmd_run(env, paths)
        if args.cmd == "rollback":
            return cmd_rollback(env, paths, args.health_timeout)
        if args.cmd == "recover":
            with locked(paths):
                print(recover(env, paths) or "nothing to recover")
            return 0
    except StepError as e:
        print(f"approval-broker-update: {e}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
