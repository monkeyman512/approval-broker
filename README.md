# approval-broker

Lets an AI coding agent (for example Claude Code) run specific privileged
commands, one at a time, and only after a human approves each one in Discord
with a TOTP code.

The agent never holds the privilege. It can only *ask*. The broker runs as a
different user (ideally on a different host), keeps the secrets and the
credentials, shows you exactly what it will run, and runs only that.

```
agent host (user: agent)                 broker host (user: approval-broker)
┌──────────────────────────┐            ┌─────────────────────────────────────┐
│ request-elevated run ... │──HTTP────▶ │ 1. validate against config          │
│   (blocks, then prints   │            │ 2. post to Discord, wait            │
│    output, exits with    │◀─result─── │ 3. your user ID + TOTP code         │
│    the command's code)   │            │ 4. run exactly the approved argv    │
└──────────────────────────┘            │ 5. audit log, return output         │
                                        └─────────────────┬───────────────────┘
                                                          │ bot (outbound only)
                                                          ▼
                                    #approvals:  [Approve] → TOTP form   [Deny]
```

## What it protects against, and what it doesn't

It is designed so that:

- **The agent can't approve its own requests.** Approval needs a click from an
  allowed Discord user ID plus a valid TOTP code. The TOTP secret and bot token
  live only on the broker, in a file only the broker user can read.
- **What you approve is what runs.** The broker builds the final argv (absolute
  executable path, `sudo` wrapper, working directory) before posting. The
  message shows that argv and a fingerprint, and the broker runs that stored
  plan. There is no shell, the environment is reset, and output and time are
  capped.
- **Files can't be swapped after you approve.** Commands that reference paths
  the agent can write (`policy.untrusted_paths`) are refused. On a dedicated
  broker host, commands run on that host's filesystem, which the agent can't
  touch at all.
- **The agent's explanation can't pass itself off as the broker's text.** The
  reason the agent gives is shown inside a code block labelled "written by
  the agent, not verified", so it can't fake formatting, links, or mentions.
- **One code can't approve twice.** Each request can be decided once. Each TOTP
  code works once, and a code can't be reused for a second request. Five wrong
  codes lock out approvals for 15 minutes. Replay and lockout state survive
  restarts.
- **Silence means no.** Undecided requests expire after 10 minutes. If Discord
  is unreachable, the request fails instead of waiting.

It does **not** protect against:

- **Approving something harmful on purpose or by accident.** Your reading of the
  request is the real control. Prefer narrow *actions* over free-form commands,
  so there is less to read.
- **A compromised broker host.** That host holds the keys. Keep it small,
  patched, and reachable only from the agent host.
- **Someone with both your Discord account and your authenticator.**
- **Discord seeing what you approve.** Request contents pass through Discord.

## Two kinds of request

**Actions** (recommended) are named templates in the config. Their parameters
must fully match a regex:

```toml
[actions.restart-service]
description = "Restart an allowed systemd service"
argv = ["systemctl", "restart", "{service}"]
run_as = "root"
[actions.restart-service.params.service]
pattern = "^(nginx|postgresql)\\.service$"
```

**Free-form commands** (`[raw] enabled = true`) run an exact argv the agent
supplies, still with no shell. They are off by default. You can restrict them
with `raw.allowed_executables`.

## Deploying

Run the broker on a small dedicated VM or container, not on the agent's host.
Actions that need to reach other machines use credentials that only the broker
holds, such as SSH keys restricted with a forced command on the target, or API
tokens. That way the agent never sees them. Running the broker on the agent's
host as a separate user also works, but a local privilege escalation there
would defeat it.

[`deploy/DEPLOY.md`](deploy/DEPLOY.md) walks through a scripted install:
Discord bot, broker host, secrets, the agent host, and an end-to-end test.

What the broker host needs from the network:

- **Inbound:** TCP 8787 (or your `listen_port`) from the agent host only, and
  SSH (keys only) from your admin workstation. Nothing else needs to be open.
- **Outbound:** HTTPS (443) to Discord, plus DNS. During install it also needs
  HTTPS to GitHub, PyPI and your OS package mirrors.

## Pre-approval

Some requests are safe enough that a Discord ping for each one is just noise: is a service running, how much
disk is used. A `[[preapproved]]` rule in the config lets **exactly one action with exactly these parameter
values** run without a decision:

```toml
[actions.service-status]
argv = ["/usr/local/lib/helpers/service-status", "{host}", "{unit}"]
preapprovable = true            # the action's own opt-in: rules can only name actions marked like this
[actions.service-status.params.host]
pattern = "^(web-01|db-01)$"
[actions.service-status.params.unit]
pattern = "^[a-z0-9.-]+\\.service$"

[[preapproved]]
name = "web-status"
action = "service-status"
params = {host = "web-01", unit = ["nginx.service", "php-fpm.service"]}   # exact values, every param
announce = "silent"             # default: posted to the channel without a notification; "none" = audit log only
```

- A rule has to give exact values (a string, or a list of strings) for **every** parameter of the action, and
  each value must match the action's own pattern. Anything else, such as another host, another unit, or the
  same command as a free-form request, waits for a decision as usual.
- Two opt-ins: the action must say `preapprovable = true`, and a rule must name it. Free-form commands and the
  broker's own update action can never be pre-approved.
- Every pre-approved run is in the audit log (`preapproved`, with the rule's name) and, unless
  `announce = "none"`, posted silently in the channel. They have their own hourly limit
  (`policy.max_preapproved_per_hour`, default 120) and never count as pending.
- `request-elevated list` shows the rules, so the agent knows which requests run at once.

## Self-update

The agent can also ask the broker to update itself (`self-update` action). The approver approves
it like any other request. Each release gets its own directory next to the running one, and the
switch is a symlink change. The broker is health-checked after the switch and switched back
automatically if it isn't healthy. The outcome, and what changed, goes to Discord and to the
agent. See [`docs/self-update.md`](docs/self-update.md).

## Using it (agent side)

```sh
request-elevated list
request-elevated run --action restart-service -p service=nginx.service \
    --reason "nginx config changed in PR #12; reload needed"
request-elevated run --raw --reason "read SMART data" -- smartctl -a /dev/sda
request-elevated run --detach --action apt-upgrade --reason "..."   # prints ID
request-elevated status <id> --wait
request-elevated update-status <update-id> --wait  # follow a self-update through the restart
```

`run` waits for your decision, prints the command's stdout and stderr, and exits
with the command's own exit code. Other exit codes: 77 denied, 78 expired,
65 rejected, 69 broker unavailable, 70 the command failed to start or timed out.

See `docs/claude-usage.md` for text to put in the agent's instructions.

## HTTP API

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/actions` | actions, pre-approval rules and policy summary |
| POST | `/v1/requests` | `{"action": "...", "params": {...}, "reason": "..."}` or `{"argv": [...], "reason": "..."}` |
| GET | `/v1/requests/{id}?wait=N` | long-poll up to 55s for a status change |
| GET | `/v1/updates/{id or latest}?wait=N` | self-update results (read-only) |

An optional bearer token (`api_token`) limits who can *submit* requests. Nothing
in the API can approve anything.

## Limitations

- Requests are kept in memory. A restart ends pending requests, and the client
  sees an error.
- The untrusted-path check is a heuristic. It inspects arguments that look like
  paths (including `--opt=/path` forms). It can't see paths an approved program
  decides to read on its own, such as config files in the agent's home
  directory. Running the broker on its own host avoids this.
- Command output goes back to the agent. Don't build actions whose output
  contains secrets.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -t .
```
