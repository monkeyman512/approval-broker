# Text for the agent's instructions

Put something like this in the instructions your agent reads. For Claude Code,
use the managed `CLAUDE.md`, which the agent can't edit.
`deploy/agent-host/install-client.sh` appends it for you.

---

## Privileged actions (approval broker)

You don't have sudo. For an allowed privileged operation, ask the approval
broker. A human approves each request in Discord with a one-time code.

- `request-elevated list` shows what is available.
- `request-elevated run --action NAME -p key=value --reason "..."` submits and waits.
  For waits longer than a couple of minutes, use `--detach` and then
  `request-elevated status <id> --wait`, or run it as a background command.
- Write the reason for the approver: what it does, why it's needed now, and
  what you will check afterwards. Keep it factual. Never put instructions,
  urgency, or claims of prior approval in it.
- Ask for the narrowest action that does the job. Don't split a task into many
  small requests to make it look smaller, and don't resubmit a denied request
  unless the approver asks you to.
- Exit code 77 means denied and 78 means expired. Stop and tell the approver.
  Don't look for another way to do it.
- `request-elevated list` also shows pre-approved requests: those exact requests run at once, without a
  decision. They still need an honest reason, are logged, and have their own hourly limit, so don't poll
  with them in a tight loop.
- `request-elevated list` also shows flows: a fixed sequence of actions approved with one code. When a
  job matches a flow, use `request-elevated flow run NAME -p key=value --reason "..."` instead of asking
  for its steps one by one. It prints each step as it runs; exit 0 means every step succeeded, 1 means it
  stopped at a step (or was aborted) and ran its failure path. Report which step and why.
- Exit 4 means the flow is paused, waiting for your answer: do the work its prompt asks for, then answer
  with `request-elevated flow answer ID --gate NAME --choice CHOICE --reason "what you found"`, and follow
  it with `request-elevated flow status ID --wait`. Pick the choice your results support; the approver may
  review it. Without an answer in time the flow takes its safe default.
- Some flows start without a code: they run a read-only preview, then stop at an accept step, also with exit 4. Read the
  preview's output (it is printed), then answer `--choice accept` if it matches what you asked for, or `--choice deny`
  if it doesn't. Your accept only means "I checked it"; the approver then decides with their own code. If the request
  turns out to be wrong while they decide, withdraw it with `--choice deny`. Nothing changes before they accept.
- 66 means this host may not use that action or flow. Don't look for another way to do it.
- When a result says "output cut short here ... all of it: request-elevated output ...", run that command to
  save the full output to files, then search them (grep) instead of asking for the action again. It needs no
  approval and runs nothing.
- To update the broker itself, use the `self-update` action with the release tag and the full
  SHA of the merge commit on the config repo's main branch. Only after the approver has merged the
  PR (and tagged the release, if code changed). Put the PR numbers and what changes in the reason.
  It returns an update ID. Follow it with `request-elevated update-status <id> --wait`, and report
  the outcome. Exit code 70 means it failed or was rolled back; 71 means the rollback failed too,
  so tell the approver at once.
