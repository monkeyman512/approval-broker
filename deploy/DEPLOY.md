# Deploying

This guide installs the broker on a dedicated Debian 13 host (VM or container)
and connects a Claude Code agent host to it.

**Who does what.** The approver runs every step here. Agents should not run
any of them: each one either sets up the thing that limits the agent or
changes the agent's own limits.

**Run scripts from a reviewed release.** Download the scripts at a release tag
or commit you reviewed. Never use a working copy the agent can write.

```sh
REF=v0.2.0
curl -fsSL "<repo-url>/archive/refs/tags/$REF.tar.gz" | tar xz -C /root
cd "/root/approval-broker-${REF#v}"
```

## 1. Discord bot
1. In the [Discord developer portal](https://discord.com/developers/applications),
   create an application, then go to **Bot** and **Reset Token**. Keep the token for step 4. No
   privileged intents are needed.
2. Under **OAuth2 → URL Generator**, choose scope `bot` with the permissions View Channels,
   Send Messages, Embed Links and Read Message History. Open the URL and add the bot to your server.
3. Create a private channel that only you and the bot can see.
4. Turn on Developer Mode in Discord settings. Right-click the channel → Copy Channel ID, and
   right-click yourself → Copy User ID.

## 2. Broker host and network
- Use Debian 13 or newer (the pinned dependencies need Python 3.13+), with no other services on it.
- **Inbound:**
  - TCP 8787 (or your `listen_port`) from the agent host only.
  - SSH from your admin workstation only. This is how you run everything below.
  - Nothing else. The agent host must not be able to reach SSH. If you can, enforce this
    outside the host too (hypervisor or network firewall).
- **SSH:** put your public key in root's `authorized_keys` when you create the host. `install.sh`
  turns off password logins.
- **Outbound:** DNS and HTTPS only. That covers Discord, GitHub, PyPI and the Debian mirrors.
  `install.sh` switches apt to HTTPS before its first update when the image has a CA bundle, as
  Debian images usually do, so the host never needs HTTP.
- Give it a DNS name the agent host can resolve. Claude Code's sandbox can bypass its proxy
  for private address ranges, so the client should use a hostname.

## 3. Install
Write your `config.toml` from `deploy/config.example.toml`. Set
`discord_file = "/etc/approval-broker/discord.toml"` and keep only your actions. Then, as root
on the broker host:

```sh
deploy/install.sh <repo-url> v0.2.0 --config /root/config.toml [--sudoers /root/sudoers]
# or, with the config in a git repo (needed for self-updates; see docs/self-update.md):
deploy/install.sh <repo-url> v0.2.0 --config-repo /root/<config-repo> --config-commit <sha>
```

It does the following:
- switches apt to HTTPS and installs packages
- restricts SSH to key-based logins (password logins off)
- creates the `approval-broker` user
- builds a release in `/opt/approval-broker/releases/<ref>-<config>/` (code at that ref, a venv with
  pinned dependencies, and the config), then points `/opt/approval-broker/current` at it
- installs the systemd units, including `approval-broker-update.path` for self-updates
- if the secrets exist, restarts the service and health-checks it, and switches back to the previous
  release if it isn't healthy

The service won't start until the secrets exist.

## 4. Secrets (approver only, over SSH on the broker host)
```sh
/opt/approval-broker/current/app/deploy/setup-secrets.sh
```
It asks for the channel ID, your user ID and the bot token (the token isn't echoed). It shows a
TOTP QR code to scan and checks one code before writing anything. Then it starts the service.
The log should say `connected to Discord`. Run `clear` afterwards.

## 5. Agent host (root)
From a copy of the release that the agent's user can't write:

```sh
deploy/agent-host/install-client.sh --url http://<broker-hostname>:8787 --agent-user <user>
```

It installs `/usr/local/bin/request-elevated`. It also adds the broker's hostname to the
sandbox allowlist, sets `APPROVAL_BROKER_URL` and appends the usage rules to the managed
`CLAUDE.md`, backing up each file first. Then start a new Claude Code session.

## 6. End-to-end test
Have the agent run each of these. You approve, deny or ignore in Discord:

1. `request-elevated list`. This checks the network path from the agent's sandbox.
2. `request-elevated run --action selftest --reason "end-to-end test"`. Approve it with a code.
   It should print the broker's hostname.
3. Another selftest. Enter a wrong code first (it should be refused and stay pending), then
   deny it (exit 77).
4. One you ignore. It should expire (exit 78).

## Upgrading

**Self-update (recommended once it's set up).** Add `[update]` and the `self-update` action to the
config (see `deploy/config.example.toml`). The agent then asks for an update to a tag and config
commit, and you approve it in Discord like any other request. See
[`docs/self-update.md`](../docs/self-update.md).

**By hand.** Over SSH on the broker host, download the new release and run its `deploy/install.sh`
with the new ref. Without `--config` or `--config-repo`, it keeps the current release's config.
If the new release fails its health check, the previous one is switched back in.

**Rolling back.** `approval-broker-update rollback` swaps `current` and `previous`. It is
health-checked, and undone if the previous release isn't healthy.

**From v0.1.x.** Run v0.2's `install.sh` once by hand, as above. It moves the old install to
`/opt/approval-broker-legacy`, and moves it back if the new release fails. Delete it once you're
happy. Also reinstall the agent host's client from the new release (step 5), for
`request-elevated update-status`.
