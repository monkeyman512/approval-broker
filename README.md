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
  agent's own words appear only in code blocks, under "Justification given",
  "Requester's note" or "The agent chose ...", so they can't fake formatting,
  links, or mentions. The broker doesn't check whether they're true.
- **One code can't approve twice.** Each request can be decided once. Each TOTP
  code works once, and a code can't be reused for a second request. Five wrong
  codes lock out approvals for 15 minutes. Replay and lockout state survive
  restarts.
- **Silence means no.** Nothing that changes a system runs without a code from
  you. Undecided requests expire after 10 minutes. (A flow you already gave a
  code can let you object to a later step, and take silence as a yes; see
  "Accept steps".) If Discord
  is unreachable, the request fails instead of waiting.

It does **not** protect against:

- **Approving something harmful on purpose or by accident.** Your reading of the
  request is the real control. Prefer narrow *actions* over free-form commands,
  so there is less to read.
- **A compromised broker host.** That host holds the keys. Keep it small,
  patched, and reachable only from the agent host.
- **Someone with both your Discord account and your authenticator.**
- **Discord seeing what you approve.** Request contents pass through Discord.

## What a message looks like

```
service-restart: nginx · web-01
[Approve] [Deny]
▸ Summary     who asks, what it does, the justification given, when it expires
▸ Details     the exact command, limits, fingerprint, IDs
```

- **Folded:** Summary and Details open with a tap. Once a message has nothing left to answer, it shrinks to one line
  that opens, with a second, smaller one if the header is long. Pre-approved requests look like that from the start.
- **Always visible:** the action and its target, and warnings: a free-form command (with the command itself), something
  that can't be undone, and the lines an accept step's shown output marks with ⚠.
- **Color is only for what needs attention:** orange asks for your answer, red is a problem. Everything else has none.
- **Notifications** show the title. Discord leaves out the text for messages with foldable parts, so a request is sent as
  plain text and becomes this layout right after. Only messages that need you, or report a problem, notify.
- **Too long for Discord:** the message says so, and **Show everything** sends the full text as a file only you see.

## Two kinds of request

**Actions** (recommended) are named templates in the config. Their parameters
must fully match a regex:

```toml
[actions.restart-service]
description = "Restart an allowed systemd service"
argv = ["systemctl", "restart", "{service}"]
run_as = "root"
revert = "transient"            # required: what undoes it (see "Reverts")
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
revert = "none"                 # read-only: only these can be preapprovable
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

## Reverts

Every action declares what undoes it (`revert` is required). The approval shows it, flows use it, and only
`"none"` actions can be pre-approved.

| `revert =` | Meaning |
|---|---|
| `"none"` | read-only |
| `"transient"` | a brief change with nothing to undo afterwards (a restart, a reboot) |
| `{action = "...", params = {...}}` | an inverse action; its params may only use this action's own params and literals |
| `"irreversible"` | no action undoes it; take a restore point first |
| `"own"` | undone by its own mechanism (the self-update's rollback) |

Where it depends on a parameter, give it per value. A value that isn't listed, with no `default`, counts as
irreversible:

```toml
[actions.service.revert]
by = "op"
stop = {action = "service", params = {op = "start", host = "{host}", unit = "{unit}"}}
start = {action = "service", params = {op = "stop", host = "{host}", unit = "{unit}"}}
restart = "transient"
```

Four more keys support flows:

| Key | Meaning |
|---|---|
| `ok_exit = [0, 10]` | exit codes that count as success (default `[0]`), e.g. 10 = "a reboot is required"; flow steps inherit it |
| `target = "{host}"` | what the action acts on; a running flow locks its targets |
| `restore_point = true` | it makes a restore point (a snapshot) for its target |
| `unchanged_exit = N` | exit N means it succeeded but changed nothing, so it isn't reverted |

One more key, for actions that return data (an export): `output_limit_bytes = N` keeps up to N bytes of each output
stream for the requester instead of `[policy] output_limit_bytes` (256 bytes to 4 MiB). Results are held in the
broker's memory until they expire, and a gate shows at most 1,800 characters of a step's output either way. The audit
log keeps at most the policy's limit of each stream (with the full size); anything longer is in the output spool.

## Flows

A flow is a reviewed sequence of existing actions, approved **once**. Claude picks a flow and fills in its
parameters; it can't add, drop or reorder steps. Step parameters come only from the flow's parameters and
literals, never from another step's output, so every command is known, shown and fingerprinted at approval time.

```toml
[flows.patch]
description = "Restore point, install updates, reboot if needed, check health"
timeout_minutes = 60
[flows.patch.params.host]
pattern = "^(web-01|db-01)$"

[[flows.patch.steps]]
id = "snapshot"
action = "snapshot-create"              # restore_point = true, target = "{host}"
params = {host = "{host}", label = "before-patch"}
[[flows.patch.steps]]
id = "install"
action = "updates-install"              # revert = "irreversible": needs the restore point above
params = {host = "{host}"}
[[flows.patch.steps]]
id = "need-reboot"
action = "reboot-required"
params = {host = "{host}"}
ok_exit = [0, 10]                       # 10 = "a reboot is required"
[[flows.patch.steps]]
id = "reboot"
action = "reboot"
params = {host = "{host}"}
when = {step = "need-reboot", exit = [10]}

[[flows.patch.on_failure]]              # or: on_failure = "revert"
id = "status"
action = "status"
params = {host = "{host}"}
```

**Running:**
- Steps run in order and stop at the first failure (an exit code outside `ok_exit`, which defaults to `[0]`).
- `when` tests only an earlier step's exit code.
- **`on_failure`** is either a list of steps run in order (best effort), or `"revert"`. With `"revert"`, the
  reverts of the steps that changed something run, newest first. Reverting stops at a step that can't be
  reverted, and the restore point is kept. If the step that *failed* can't be reverted, nothing is undone at
  all: it may have changed things before failing, and its restore point is the way back.
- **Restore points:** a flow with an irreversible step on a target is refused unless an earlier step makes a
  restore point for that target, or the flow says why that's acceptable (`irreversible_ok = "..."`, shown in
  the approval). A step that itself makes the restore point (say, one that replaces a checkpoint) counts as
  covered.
- **Failure handlers on one step:** `[[flows.X.steps.on_failure]]` under a step runs only if *that* step
  fails, before the flow's own failure path. In a flow that patches several hosts, each host's risky steps
  can roll back just that host, leaving the hosts already done as they are.

  ```toml
  [[flows.patch-all.steps]]
  id = "install-web-01"
  action = "updates-install"
  params = {host = "web-01"}
  [[flows.patch-all.steps.on_failure]]
  id = "rollback-web-01"
  action = "checkpoint-rollback"            # flow_only = true: never requested on its own
  params = {host = "web-01"}
  ```

**Discord:**
- The approval message lists, under Details, every step, its revert marker (↺ revertible, • read-only or transient,
  ⚠ irreversible) and the failure path.
- One code approves the lot. The message is edited as the steps run.
- **Abort** asks for confirmation in a reply only you see. The running step finishes first (killing an apt
  run midway is worse), then the failure path runs.

**Safety:**
- **Locks:** a running flow locks its targets. Other requests that change one are refused until it ends;
  read-only ones still run. One flow runs at a time, and the broker refuses to update itself while one runs.
- **Restarts:** a broker restart mid-flow doesn't resume anything. A small journal in
  `state_dir/flows/` makes it report, at the next start, which steps ran and that the failure path didn't.
- **Pre-approval:** a flow can be pre-approved (`[[preapproved]]` with `flow = "..."`) only if every step is
  pre-approvable, which means read-only.

```sh
request-elevated flow run patch -p host=web-01 --reason "..."   # 0 done, 1 stopped (failure path ran), 77/78
request-elevated flow status <id> --wait
```

## Gates: pause for the agent's answer

A flow can pause and wait for the agent: for example, change a config, let the agent run its own tests, then
keep or revert. The agent can only pick one of the declared choices; every path is in the plan you approved.

```toml
[[flows.try-config.steps]]
id = "evaluate"
gate = {prompt = "Run the eval set, then keep or revert.", choices = ["keep", "revert"],
        timeout_minutes = 45, on_timeout = "revert",         # no answer in time: the safe choice
        review = {keep = "block-allow"}, review_minutes = 10} # how the agent's answer is reviewed
[[flows.try-config.steps]]
id = "restore"
action = "restore-config"
when = {gate = "evaluate", choice = ["revert"]}
```

**Answers:**
- Without an answer before `timeout_minutes`, the flow takes `on_timeout`. Usually that's the safe choice
  ("commit confirmed"): if the agent disappears, the system goes back to a known state.
- The agent answers with `request-elevated flow answer <id> --gate evaluate --choice keep --reason "..."`.
  While a flow waits for it, `flow run` and `flow status --wait` exit with **4** and print how to answer.
- You can also answer with the buttons on the flow's message.

**Each choice has a review mode** for the agent's answer:

| Mode | What happens |
|---|---|
| `none` | Shown and logged; the flow goes on at once. The default for `on_timeout`'s choice. |
| `block-allow` | Shown with **Allow** / **Deny…**; it goes ahead after `review_minutes` unless you deny it. The default for other choices (`policy.gate_review`, `policy.gate_review_minutes` = 5). |
| `block-deny` | Shown with **Allow** / **Deny…**; it goes ahead only if you allow it in time. |

**Also:**
- A denied answer takes `on_timeout`, so the flow never stops halfway.
- Choosing a choice and Deny ask for confirmation, like Abort. No code is needed: every choice was in the plan
  you approved.
- `show = "<step id>"` puts that earlier step's output in the gate's message, as the broker captured it. Its
  lines with a ⚠ are visible without opening the message (a legend that starts with `⚠ =` isn't one). Use it when you decide on what a step found, such as a preview of a change: you read the step's
  own output, not only the agent's summary of it.
- Time spent waiting at a gate doesn't count against the flow's `timeout_minutes`.
- Flows with gates can't be pre-approved, and a failure path can't contain a gate.

## Accept steps: who must agree before a flow changes anything

By default a flow takes your code before it starts, so before you can see what it found. An accept step moves the
decision to the point where there is something to read: a preview runs first, then the people and agents on the
flow's list are asked, and only then does anything change.

```toml
[entities.alice]                 # a human the flows can ask: the approver (the Discord user IDs and the TOTP secret)
kind = "human"

[actions.preview]
before_accept = true             # may run before anyone has accepted; only for revert = "none"
# ...

[flows.deploy]
code_at = "accept"               # starts without a code; the default is "start"
[[flows.deploy.steps]]
id = "preview"
action = "preview"
[[flows.deploy.steps]]
id = "go"
accept = {requester = "required(30m)", alice = "required(180m)"}
show = "preview"                 # everyone is shown this step's output, from the broker
[[flows.deploy.steps]]
id = "apply"
action = "apply"
```

`requester` is whichever caller asked for the flow. Each entity has one of three settings:

| Setting | Asked? | No answer in time |
|---|---|---|
| `no` (or not listed) | no | |
| `optional(5m)` | yes | counts as an accept |
| `required(10m)` | yes | the flow ends |

**How it goes:**
- The requester is asked first, so you see what it found. Its answer is `request-elevated flow answer <id> --gate go
  --choice accept` (or `deny`). It can still withdraw with `deny` while you decide.
- You are asked in a **new Discord message** (an edited one sends no notification), with **Accept with code** and
  **Deny**. Your time starts when that message is delivered. The flow goes on in that message.
- Anyone's deny ends the flow. So does a skipped accept step (its `when` didn't match): there was nothing to accept.
- Whenever a flow ends at or before its accept step, nothing was changed, and no failure path runs.

**Rules.** A config that breaks one of these doesn't load:
- `code_at = "accept"` needs a `required` human at the accept step, who enters the code there. With the default, the code
  was given at the start and the accept step takes a button press.
- Before the accept step only actions marked `before_accept = true` may run, and those must be read-only.
- A flow with `irreversible_ok` needs a `required` human at its accept step.
- One accept step per flow, one human entity (there is one TOTP secret), and no gate before the accept step.

**Also:**
- `optional` silence only counts while the broker is connected to Discord. If it isn't when your time runs out, the
  flow waits for a real answer instead.
- A waiting flow locks nothing, and a self-update may interrupt it. Accepting is refused while another request is still
  changing one of its targets.
- Flows that start without a code count against `max_requests_per_hour`, and one flow runs at a time.
- Every answer is in the audit log, with the flow's fingerprint and a hash of the output that was shown.

## Callers: who may ask

Without `[callers]`, any client that reaches the port (and has the optional `api_token`) may use everything,
as before v0.4. With it, each agent host is named, and each action, flow and pre-approval rule says who may
use it. A request from anyone else is refused before anyone is asked.

```toml
[policy]
default_callers = ["agent-a"]          # for actions, flows and rules that don't name their own

[callers.agent-a]
addresses = ["192.0.2.10"]              # requests must come from here...
require_token = true                    # ...and carry this caller's token (its SHA-256 is in the secrets file)

[actions.open-window]
flow_only = true                        # nobody may request it alone; only flows (which close it again) use it

[actions.restart-service]
callers = ["agent-a", "agent-b"]
lease_callers = ["agent-a"]            # for leases (planned); must be a subset of callers
```

**Tokens:**
- `approval-broker gen-caller-token agent-a` prints a token for the agent host and the line for the secrets
  file (`[caller_tokens]`, the hash only). The broker refuses to start if a caller that requires a token has
  none.
- `require_token = false` identifies a caller by its address alone. That's useful while rolling out, but
  weaker: inside a VLAN another machine can borrow an address.

**What each caller sees:**
- `request-elevated list` shows each caller only what it may use.
- A caller sees only its own requests and flows.
- Loopback (the broker host itself) may read the full action list, which is what the self-update health check
  does, but may not submit anything.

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
request-elevated flow run <flow> -p key=value --reason "..."
request-elevated flow status <id> --wait
request-elevated flow answer <id> --gate <gate> --choice <choice> --reason "..."
request-elevated output <id>                       # all of a result that was cut short (saved to files)
request-elevated output <flow-id> --step <step>    # the same for a flow step (--failure: a failure-path step)
```

`run` waits for your decision, prints the command's stdout and stderr, and exits
with the command's own exit code. Other exit codes: 77 denied, 78 expired,
65 rejected, 66 this caller may not use it, 69 broker unavailable (or a wrong
token), 70 the command failed to start or timed out.

When a result is longer than `[policy] output_limit_bytes` (or the action's own limit), `run` and `flow status` show
the first part and say how much there was. The broker keeps each stream in full (up to `output_spool_bytes`, 8 MiB by
default) for `output_spool_days` (7); `request-elevated output <id>` saves it to `request-elevated-<id>.stdout` and
`.stderr` in the current folder (`--out FILE`, or `--out -` for stdout). It runs nothing again, so it needs no decision,
and only the caller that asked can read it. The audit log keeps at most `output_limit_bytes` of each stream with the
full size; the full text lives only in the spool.

See `docs/claude-usage.md` for text to put in the agent's instructions.

## HTTP API

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/actions` | what this caller may use: actions, flows, pre-approval rules, policy summary |
| POST | `/v1/requests` | `{"action": "...", "params": {...}, "reason": "..."}` or `{"argv": [...], "reason": "..."}` |
| GET | `/v1/requests/{id}?wait=N` | long-poll up to 55s for a status change |
| POST | `/v1/flows` | `{"flow": "...", "params": {...}, "reason": "..."}` |
| GET | `/v1/flows/{id}?wait=N` | long-poll for the next step, a pause, or the end |
| POST | `/v1/flows/{id}/answer` | `{"gate": "...", "choice": "...", "reason": "..."}` (the agent's answer at a pause, or `accept` / `deny` at an accept step) |
| GET | `/v1/requests/{id}/output?stream=stdout\|stderr&offset=N&length=N` | a cut-short result in full, from the spool: raw bytes, size in `X-Total-Bytes` (up to 4 MiB per call) |
| GET | `/v1/flows/{id}/steps/{step}/output?stream=…&offset=N[&failure=1]` | the same for a flow step |
| GET | `/v1/updates/{id or latest}?wait=N` | self-update results (read-only) |

Who may ask is decided by `[callers]` (address plus token), or, without it, the
optional shared `api_token`. Nothing in the API can approve anything: a requester's
"accept" never replaces a human's code.

## Limitations

- Requests are kept in memory. A restart ends pending requests, and the client
  sees an error. A flow running at a restart is reported, not resumed.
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

[docs/design.md](docs/design.md) has the design requirements every change must meet (such as support for several messaging
platforms), and ideas that aren't decided yet.
