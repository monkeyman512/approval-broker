"""Command line: serve, gen-totp, test-totp, check-config, gen-caller-token."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import signal
import stat
import sys
import time
from pathlib import Path

from .config import Config, ConfigError, load_config, load_secrets

CURRENT = "/opt/approval-broker/current"
# Versioned layout (v0.2+) first, then the v0.1 single-file location.
DEFAULT_CONFIG = next(
    (p for p in (f"{CURRENT}/config/config.toml", "/etc/approval-broker/config.toml") if os.path.exists(p)),
    "/etc/approval-broker/config.toml",
)
log = logging.getLogger("approval_broker")


def check_not_writable_by_others(path: Path) -> None:
    """The config decides what can run, so only root or the broker user may change it."""
    for p in [path, *path.resolve().parents]:
        st = p.stat()
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not (p.is_dir() and st.st_mode & stat.S_ISVTX):
            raise ConfigError(f"{p} is writable by group or others")
        if st.st_uid not in (0, os.getuid()):
            raise ConfigError(f"{p} is owned by uid {st.st_uid}; it must be root or the broker user")


async def serve(cfg: Config) -> None:
    from aiohttp import web

    from .api import create_app, make_runner
    from .audit import AuditLog
    from .broker import TERMINAL, Broker, Status
    from .discord_bot import DiscordNotifier
    from . import selfupdate
    from .totp import TotpGuard

    assert cfg.secrets is not None
    cfg.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    guard = TotpGuard(
        cfg.secrets.totp_secret,
        cfg.state_dir / "totp_state.json",
        max_failures=cfg.policy.totp_max_failures,
        lockout_seconds=cfg.policy.totp_lockout_seconds,
    )
    audit = AuditLog(cfg.audit_log)
    notifier = DiscordNotifier(cfg.secrets.discord_token, cfg.discord_channel_id)
    broker = Broker(cfg, guard, notifier, audit, update_paths=selfupdate.DEFAULT_PATHS)
    await notifier.start(broker)
    for report in broker.recover_interrupted():
        log.warning("%s", report)
        try:
            await notifier.notice("⚠ " + report)
        except Exception:  # noqa: BLE001 - the audit log has it either way
            log.exception("could not post the interrupted-flow report")

    runner = make_runner(create_app(broker, cfg.secrets.api_token, caller_tokens=cfg.secrets.caller_tokens))
    await runner.setup()
    await web.TCPSite(runner, cfg.listen_host, cfg.listen_port).start()
    expiry = asyncio.create_task(broker.expire_loop())
    audit.write("started", user=getpass.getuser(), listen=f"{cfg.listen_host}:{cfg.listen_port}", actions=sorted(cfg.actions),
                flows=sorted(cfg.flows), callers=sorted(cfg.callers), raw=cfg.raw.enabled)
    log.info("listening on %s:%s", cfg.listen_host, cfg.listen_port)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()

    log.info("shutting down")
    expiry.cancel()
    await runner.cleanup()
    for req in list(broker.requests.values()):
        if req.status is Status.PENDING:
            broker._finish(req, Status.ERROR, note="broker shut down before a decision")
    for run in list(broker.flows.values()):
        if run.status is Status.PENDING:
            broker._finish_flow(run, Status.ERROR, note="broker shut down before a decision")
    # Give running commands a moment, then exit regardless.
    try:
        await asyncio.wait_for(broker.drain(), timeout=10)
    except asyncio.TimeoutError:
        log.warning("commands still running at shutdown: %s", [r.id for r in broker.requests.values() if r.status not in TERMINAL])
    audit.write("stopped")
    await notifier.close()


def cmd_serve(args) -> int:
    cfg_path = Path(args.config)
    if not args.skip_permission_checks:
        check_not_writable_by_others(cfg_path)
    cfg = load_config(cfg_path)
    if not args.skip_permission_checks:
        check_not_writable_by_others(cfg.secrets_file)
        if cfg.discord_file:
            check_not_writable_by_others(cfg.discord_file)
    assert cfg.secrets is not None
    missing = [c.name for c in cfg.callers.values() if c.require_token and c.name not in cfg.secrets.caller_tokens]
    if missing:
        raise ConfigError(f"callers {missing} require a token but {cfg.secrets_file} has no caller_tokens entry "
                          "for them (approval-broker gen-caller-token prints one)")
    for c in cfg.callers.values():
        if not c.require_token:
            log.warning("caller %s is identified by its address only (require_token = false)", c.name)
    if os.getuid() == 0:
        log.warning("running as root; a dedicated user plus narrow sudoers rules is safer")
    asyncio.run(serve(cfg))
    return 0


def cmd_gen_totp(args) -> int:
    from .totp import generate_secret, provisioning_uri

    secret = generate_secret()
    print("Add this to your authenticator app, and put it in secrets.toml as totp_secret.")
    print("Store it nowhere Claude can read.\n")
    print(f"secret: {secret}")
    print(f"uri:    {provisioning_uri(secret, args.label)}")
    print("\nTo show a QR code: qrencode -t ansiutf8 '<uri>'")
    return 0


def cmd_test_totp(args) -> int:
    """Check a code without consuming it, to confirm the authenticator is set up right."""
    from .totp import decode_secret, totp

    cfg = load_config(Path(args.config), load_secrets_file=False)
    key = decode_secret(load_secrets(cfg.secrets_file).totp_secret)
    code = input("Code from your authenticator: ").strip()
    now = time.time()
    ok = any(totp(key, now + d * 30) == code for d in (-1, 0, 1))
    print("OK: code matches" if ok else "MISMATCH: check the secret and the clocks")
    return 0 if ok else 1


def cmd_check_config(args) -> int:
    cfg = load_config(Path(args.config), load_secrets_file=False)
    print(f"listen: {cfg.listen_host}:{cfg.listen_port}")
    print(f"approvers: {sorted(cfg.approver_user_ids)}  channel: {cfg.discord_channel_id}")
    print(f"untrusted paths: {', '.join(cfg.policy.untrusted_paths)}")
    print(f"free-form commands: {'ENABLED' if cfg.raw.enabled else 'disabled'}")
    from .commands import RequestError, _resolve_executable
    from .selfupdate import Settings, StepError, load_toml

    problems = 0
    data = load_toml(Path(args.config))
    if "update" in data:
        try:
            s = Settings.from_config(data)
            merged = f", PR must be merged by {s.require_merged_by}" if s.require_merged_by else ""
            print(f"self-update: config repo {s.config_repo or '(not set)'} @ {s.config_branch}{merged}")
        except StepError as e:
            print(f"self-update: {e}", file=sys.stderr)
            problems += 1
    for a in cfg.actions.values():
        params = ", ".join(f"{p.name}~/{p.pattern.pattern}/" for p in a.params.values()) or "none"
        exe_name = a.argv[0]
        # Preflight runs before the switch: resolve paths under current/ against the new release.
        if args.current_release and exe_name.startswith(CURRENT + "/"):
            exe_name = args.current_release.rstrip("/") + exe_name[len(CURRENT):]
        try:
            exe = _resolve_executable(exe_name, cfg.policy.untrusted_paths)
        except RequestError as e:
            exe, problems = f"<{e}>", problems + 1
        print(f"  {a.name}: {' '.join((exe, *a.argv[1:]))}  [run_as={a.run_as or 'broker user'}, params: {params}]")
        extras = [f"revert: {a.revert.describe()}"]
        if a.target:
            extras.append(f"target {a.target}" + (" (restore point)" if a.restore_point else ""))
        if a.flow_only:
            extras.append("flow only")
        elif a.callers is not None:
            extras.append(f"callers: {', '.join(a.callers) or 'none'}")
        print(f"      {'; '.join(extras)}")
    for f in cfg.flows.values():
        params = ", ".join(f"{p.name}~/{p.pattern.pattern}/" for p in f.params.values()) or "none"
        who = "" if f.callers is None else f"; callers: {', '.join(f.callers) or 'none'}"
        print(f"  flow {f.name}: params {params}; {f.timeout_seconds // 60} min{who}")
        for s in f.steps:
            cond = (f"  (if {s.when_step} exits {'/'.join(map(str, s.when_exit))})" if s.when_step else
                    f"  (if {s.when_gate} is {'/'.join(s.when_choice)})" if s.when_gate else "")
            if s.gate is not None and s.gate.accept:
                print(f"      {s.id}: ACCEPT [{', then '.join(e.describe() for e in s.gate.accept)}"
                      f"{'; the human gives the code here' if s.gate.takes_code else ''}]{cond}"
                      + (f"; shows {s.gate.show}'s output" if s.gate.show else ""))
                continue
            if s.gate is not None:
                review = ", ".join(f"{c}: {m}" for c, m in s.gate.review.items())
                print(f"      {s.id}: PAUSE [{' | '.join(s.gate.choices)}; {s.gate.on_timeout} after "
                      f"{s.gate.timeout_seconds // 60} min; review {review}]{cond}"
                      + (f"; shows {s.gate.show}'s output" if s.gate.show else ""))
                continue
            print(f"      {s.id}: {s.action} {' '.join(f'{k}={v}' for k, v in s.params.items())}{cond}")
            for h in s.on_failure:
                print(f"          if it fails: {h.action} {' '.join(f'{k}={v}' for k, v in h.params.items())}")
        print("      on failure: " + ("revert the completed steps" if f.revert_on_failure else
                                       "; ".join(f"{s.action} {' '.join(f'{k}={v}' for k, v in s.params.items())}"
                                                 for s in f.on_failure) or "stop"))
    for c in cfg.callers.values():
        print(f"  caller {c.name}: {', '.join(c.addresses)}" + ("" if c.require_token else "  (address only, no token)"))
    for r in cfg.preapproved:
        vals = ", ".join(f"{k}={'|'.join(sorted(v))}" for k, v in sorted(r.params.items())) or "no params"
        who = "" if r.callers is None else f", callers={'|'.join(r.callers)}"
        print(f"  pre-approved {r.name}: {r.kind} {r.action} ({vals}) [announce={r.announce}{who}]")
    if problems:
        print(f"{problems} action(s) cannot run on this host", file=sys.stderr)
    return 1 if problems else 0


def cmd_gen_caller_token(args) -> int:
    """A new token for one caller: the token goes to the caller, only its hash to the secrets file."""
    import hashlib
    import secrets as pysecrets

    token = pysecrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    print(f"Token for caller {args.name} (give it to that host only; it isn't stored here):\n\n  {token}\n")
    print("Add this line under [caller_tokens] in the broker's secrets file, then restart the broker:\n")
    print(f'  {args.name} = "sha256:{digest}"')
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="approval-broker")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="run the broker")
    p.add_argument("--config", default=DEFAULT_CONFIG)
    p.add_argument("--skip-permission-checks", action="store_true", help="for local testing only")
    p.set_defaults(func=cmd_serve)
    p = sub.add_parser("gen-totp", help="generate a new TOTP secret")
    p.add_argument("--label", default="approval-broker")
    p.set_defaults(func=cmd_gen_totp)
    p = sub.add_parser("test-totp", help="check an authenticator code against the configured secret")
    p.add_argument("--config", default=DEFAULT_CONFIG)
    p.set_defaults(func=cmd_test_totp)
    p = sub.add_parser("check-config", help="validate the config and list actions")
    p.add_argument("--config", default=DEFAULT_CONFIG)
    p.add_argument("--current-release", help=f"resolve executables under {CURRENT}/ in this release directory instead")
    p.set_defaults(func=cmd_check_config)
    p = sub.add_parser("gen-caller-token", help="generate a token for one caller (prints the secrets line)")
    p.add_argument("name")
    p.set_defaults(func=cmd_gen_caller_token)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
