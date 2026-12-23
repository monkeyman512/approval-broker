"""Discord delivery: post each request with Approve/Deny buttons.

Approve opens a form asking for a TOTP code. Deny needs no code, since
refusing is always safe. Replies to the approver are ephemeral.

A flow is one message: every step and the failure path, approved with one code,
then edited as the steps run. Abort needs no code, but asks for confirmation in a
reply only the approver sees (Discord buttons can't be press-and-hold).

A flow with an accept step asks in a NEW message when it's the approver's turn (an edit
sends no notification); the flow goes on in that message.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging

import discord

from .broker import (STEP_FAILED, STEP_OK, STEP_PAUSED, STEP_RUNNING, STEP_SKIPPED, STEP_UNCHANGED, TERMINAL, Broker,
                     DecisionError, FlowRun, Request, Status)
from .flows import StepPlan

log = logging.getLogger(__name__)

COLORS = {
    Status.PENDING: discord.Color.orange(),
    Status.APPROVED: discord.Color.blue(),
    Status.RUNNING: discord.Color.blue(),
    Status.SUCCEEDED: discord.Color.green(),
    Status.FAILED: discord.Color.red(),
    Status.DENIED: discord.Color.dark_grey(),
    Status.EXPIRED: discord.Color.dark_grey(),
    Status.ERROR: discord.Color.red(),
    Status.ABORTED: discord.Color.dark_red(),
}
ABORT_CONFIRM_SECONDS = 30
STEP_MARK = {STEP_RUNNING: "⏳", STEP_OK: "✓", STEP_UNCHANGED: "=", STEP_FAILED: "✗", STEP_SKIPPED: "–", STEP_PAUSED: "⏸"}
REVERT_MARK = {"inverse": "↺", "none": "•", "transient": "•", "irreversible": "⚠", "own": "⚠"}


def code_block(text: str, limit: int) -> str:
    """Render untrusted text literally: no markdown, links or mentions."""
    text = text.replace("```", "``​`")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return f"```\n{text}\n```"


EMBED_LIMIT = 5900  # Discord refuses an embed over 6000 characters in total


def fit_embed(embed: discord.Embed) -> discord.Embed:
    """Shorten the step list (the description) if the whole message would be too long for Discord."""
    over = len(embed) - EMBED_LIMIT
    if over > 0 and embed.description:
        body = embed.description.removeprefix("```\n").removesuffix("\n```")
        keep = max(200, len(body) - over - 40)
        embed.description = f"```\n{body[:keep].rstrip()}\n… (shortened for Discord)\n```"
    return embed


def render_embed(req: Request) -> discord.Embed:
    plan = req.plan
    embed = discord.Embed(
        title=f"Elevated command request {req.id}",
        description=code_block(plan.display, 3900),
        color=COLORS[req.status],
        timestamp=dt.datetime.fromtimestamp(req.created_at, dt.timezone.utc),
    )
    embed.add_field(name="Status", value=req.status.value.upper(), inline=True)
    if plan.kind == "action":
        embed.add_field(name="Action", value=f"`{plan.action}`", inline=True)
    else:
        embed.add_field(name="Action", value="⚠️ free-form command", inline=True)
    if req.preapproved_by:
        embed.add_field(name="Pre-approved", value=f"rule `{req.preapproved_by}` (no code was needed)", inline=True)
    embed.add_field(name="Runs as", value=f"`{plan.run_as or 'broker user'}`", inline=True)
    embed.add_field(name="Working dir", value=f"`{plan.cwd}`", inline=True)
    embed.add_field(name="Timeout", value=f"{plan.timeout_seconds}s", inline=True)
    embed.add_field(name="Fingerprint", value=f"`{plan.fingerprint}`", inline=True)
    if req.status is Status.PENDING:
        embed.add_field(name="Expires", value=f"<t:{int(req.expires_at)}:R>", inline=True)
    embed.add_field(name="From", value=f"`{req.client}`", inline=True)
    embed.add_field(name="Reason (written by the agent, not verified)", value=code_block(req.reason, 1000), inline=False)
    if req.result:
        r = req.result
        summary = f"exit code `{r.exit_code}` in {r.duration_s}s"
        if r.truncated:
            summary += " (output truncated)"
        embed.add_field(name="Result", value=summary, inline=False)
    if req.note and req.status is not Status.PENDING:
        embed.add_field(name="Note", value=code_block(req.note, 1000), inline=False)
    if req.preapproved_by:
        embed.title = f"Pre-approved request {req.id}"
        embed.set_footer(text="Ran without a decision: it matches a pre-approved rule in the reviewed config.")
    else:
        embed.set_footer(text="Approve asks for a TOTP code. Deny needs no code.")
    return embed


def _step_line(n: int, step: StepPlan, steps_by_id: dict[str, int], status: str = "", state: dict | None = None) -> str:
    mark = STEP_MARK.get(status, " ")
    kind = "⏸" if step.gate is not None else REVERT_MARK.get(step.revert.kind, " ")
    line = f"{mark} {n:>2} {kind} {step.summary()}"
    if step.when_step:
        line += f"   (only if step {steps_by_id[step.when_step]} exits {'/'.join(map(str, step.when_exit))})"
    elif step.when_gate:
        line += f"   (only if step {steps_by_id[step.when_gate]} is {'/'.join(step.when_choice)})"
    if state and state.get("choice"):
        line += f"   → {state['choice']} ({state.get('chosen_by')})"
    for h in step.on_failure:
        line += f"\n        ↳ if it fails: {h.summary()}"
    return line


def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"


def _groups(steps) -> list[tuple[str, list[StepPlan]]]:
    """Consecutive steps on the same target form a group (a machine). A step without a target (a gate, a
    general check) belongs to the group before it."""
    groups: list[tuple[str, list[StepPlan]]] = []
    for s in steps:
        if groups and (s.target == groups[-1][0] or not s.target):
            groups[-1][1].append(s)
        else:
            groups.append((s.target, [s]))
    return groups


def _short(step: StepPlan, target: str) -> str:
    if step.gate is not None:
        return step.summary()
    return " ".join([step.action] + [f"{k}={v}" for k, v in step.params.items() if not (target and v == target)])


def _group_step_lines(run: FlowRun, steps: list[StepPlan], target: str, live: bool) -> list[str]:
    lines = []
    numbers = {s.id: i for i, s in enumerate(steps, 1)}
    stopped = live and run.status in (Status.FAILED, Status.ABORTED, Status.ERROR)
    ran = {f["id"]: f for f in run.failure_steps}
    for i, s in enumerate(steps, 1):
        state = run.steps[s.id]
        st = state["status"] if live else ""
        if stopped and st == "waiting":
            st = STEP_SKIPPED  # it won't run now
        kind = "⏸" if s.gate is not None else REVERT_MARK.get(s.revert.kind, " ")
        mark = (STEP_MARK.get(st, "○" if st == "waiting" else " ") if live else " ")
        line = f"{mark} {i} {kind} {_short(s, target)}"
        if s.when_step in numbers:
            line += f"   (only if step {numbers[s.when_step]} exits {'/'.join(map(str, s.when_exit))})"
        elif s.when_gate in numbers:
            line += f"   (only if step {numbers[s.when_gate]} is {'/'.join(s.when_choice)})"
        if live and st == STEP_FAILED and state["result"] is not None:
            line += f"   (exit {state['result'].exit_code})"
        if state.get("choice"):
            line += f"   → {state['choice']} ({state.get('chosen_by')})"
        lines.append(line)
        for h in s.on_failure:
            if h.id in ran:
                lines.append(f"      ↳ {STEP_MARK.get(ran[h.id]['status'], ' ')} because it failed: {_short(h, target)}")
    handled = [(i, _short(s.on_failure[0], target)) for i, s in enumerate(steps, 1) if len(s.on_failure) == 1]
    with_handlers = [s for s in steps if s.on_failure]
    if handled and len(handled) == len(with_handlers) and len({h for _, h in handled}) == 1:
        first, last = handled[0][0], handled[-1][0]
        lines.append(f"If step {first}{f'-{last}' if last != first else ''} fails: {handled[0][1]}")
    else:
        for i, s in enumerate(steps, 1):
            for h in s.on_failure:
                lines.append(f"If step {i} fails: {_short(h, target)}")
    return lines


def _span(states: list[dict]) -> float | None:
    starts = [x["started_at"] for x in states if x.get("started_at") is not None]
    ends = [x["ended_at"] for x in states if x.get("ended_at") is not None]
    return max(ends) - min(starts) if starts and ends else None


def _group_status(run: FlowRun, steps: list[StepPlan], target: str = "") -> tuple[str, str, bool]:
    """(mark, text, show its steps) for one machine's line."""
    states = [run.steps[s.id] for s in steps]
    sts = [x["status"] for x in states]
    ran = {f["id"]: f for f in run.failure_steps}
    if STEP_FAILED in sts:
        n = sts.index(STEP_FAILED) + 1
        failed = steps[n - 1]
        took = _span(states)
        text = f"failed at step {n} ({_short(failed, '').split()[0]})" + (f" after {fmt_duration(took)}" if took is not None else "")
        done = [ran[h.id] for h in failed.on_failure if h.id in ran]
        if done:
            text += "; then ran " + ", ".join(f"{_short(h, '').split()[0]} {STEP_MARK.get(ran[h.id]['status'], '')}"
                                             for h in failed.on_failure if h.id in ran)
        return "✗", text, True
    if any(x in (STEP_RUNNING, STEP_PAUSED) for x in sts):
        n = next(i for i, x in enumerate(sts, 1) if x in (STEP_RUNNING, STEP_PAUSED))
        return ("⏸" if sts[n - 1] == STEP_PAUSED else "⏳"), f"processing: step {n} of {len(steps)}", True
    if all(x == "waiting" for x in sts):
        if run.status in TERMINAL:
            return "–", "not run (the flow stopped)", False
        return "○", "pending", False
    if "waiting" in sts:  # started, between steps
        n = sts.index("waiting") + 1
        return "⏳", f"processing: step {n} of {len(steps)}", True
    took = _span(states)
    text = "done" + (f" in {fmt_duration(took)}" if took is not None else "")
    extra = [_short(s, target) for s, x in zip(steps, sts) if (s.when_step or s.when_gate) and x == STEP_OK]
    if extra:
        text += "; also ran: " + ", ".join(extra)
    return "✓", text, False


def _grouped_lines(run: FlowRun, groups: list[tuple[str, list[StepPlan]]], asking: bool = False) -> list[str]:
    lines: list[str] = []
    if run.status is Status.PENDING or asking:
        shapes = {tuple(_short(s, t) for s in ss) + tuple(f"{_short(h, t)}" for s in ss for h in s.on_failure)
                  for t, ss in groups}
        if len(shapes) == 1:
            lines.append(f"For each machine, in order: {', '.join(t for t, _ in groups)}")
            lines += _group_step_lines(run, groups[0][1], groups[0][0], live=False)
            lines.append("A machine whose step fails runs that step's failure steps; the flow stops there.")
        else:
            for t, ss in groups:
                lines.append(f"{t}:")
                lines += _group_step_lines(run, ss, t, live=False)
        return lines
    width = max(len(t) for t, _ in groups)
    lines.append("Machines")
    detail = None
    for t, ss in groups:
        mark, text, show = _group_status(run, ss, t)
        lines.append(f"{mark} {t:<{width}}  {text}")
        if show:
            detail = (t, ss)
    if detail is not None:
        lines += ["", f"{'Now' if run.status not in TERMINAL else 'Where it stopped'}: {detail[0]}"]
        lines += _group_step_lines(run, detail[1], detail[0], live=True)
    return lines


def _accept_fields(embed: discord.Embed, run: FlowRun) -> None:
    """The open accept step, before the other fields: what the broker shows, what the requester says, who still
    decides. (On the approver's turn the output is at the very top, in the description.)"""
    g = run.gate
    if g.get("show") and g["phase"] != "review":
        embed.add_field(name=f"Output of step {g['show']['step']} (from the broker, not the agent)", inline=False,
                        value=code_block(g["show"]["text"], 1000))
    a = g.get("answer")
    if a:
        embed.add_field(name=f"The requester chose `{a['choice']}` (written by the agent, not verified)", inline=False,
                        value=code_block(a["reason"], 700))
    lines = []
    for e in g["accept"]:
        what = "required" if e["required"] else "optional"
        if e["answer"]:
            lines.append(f"{'✓' if e['answer'] == 'accept' else '✗'} `{e['entity']}` ({what}): {e['answer']}, {e['by']}")
        elif (e["kind"] == "human") != (g["phase"] == "review"):
            lines.append(f"○ `{e['entity']}` ({what}): asked later")
        else:
            end = int(g["review_deadline"] if e["kind"] == "human" else g["deadline"])
            silence = "it stops" if e["required"] else "it goes ahead"
            lines.append(f"⏸ `{e['entity']}` ({what}): waiting. Without an answer <t:{end}:R>, {silence}.")
    embed.add_field(name=g["prompt"][:250] or "Who must accept", value="\n".join(lines), inline=False)


def render_flow_embed(run: FlowRun) -> discord.Embed:
    plan = run.plan
    asking = run.asking and run.gate["phase"] == "review"  # the approver decides now, as on a request
    steps = plan.steps
    if asking:  # what accepting covers: everything after the accept step (the rest has run and changed nothing)
        steps = steps[steps.index(plan.accept_step) + 1:]
    groups = _groups(steps)
    grouped = len([t for t, _ in groups if t]) >= 2
    numbers = {s.id: i for i, s in enumerate(plan.steps, 1)}
    if grouped:
        lines = _grouped_lines(run, groups, asking)
    else:
        lines = [_step_line(numbers[s.id], s, numbers, run.steps[s.id]["status"] if run.status is not Status.PENDING else "",
                            run.steps[s.id]) for s in steps]
    if plan.revert_on_failure:
        reverts = [f"{s.id}: {s.revert_plan.display if s.revert_plan else s.revert.kind}" for s in plan.steps
                   if s.revert.kind not in ("none", "transient")]
        lines.append("on failure: undo the completed steps, newest first" + (" (" + "; ".join(reverts) + ")" if reverts else ""))
    elif plan.on_failure:
        lines.append("on failure: " + "; ".join(s.summary() for s in plan.on_failure))
    elif not grouped:  # with machines, each step's own failure steps are shown with it
        lines.append("on failure: stop")
    handler_ids = {h.id for st in plan.steps for h in st.on_failure}
    for f in run.failure_steps:
        if grouped and f["id"] in handler_ids:
            continue  # shown under its machine
        lines.append(f"{STEP_MARK.get(f['status'], ' ')}    {f['summary']}" + (f" - {f['note']}" if f.get("note") else ""))
    lines.append("↺ revertible  • read-only or transient  ⚠ irreversible  ⏸ pause for an answer")
    body = code_block("\n".join(lines), 3900)
    if asking and run.gate.get("show"):  # what was found comes first; what accepting runs, below it
        body = (f"**Output of step {run.gate['show']['step']}** (from the broker, not the agent)\n"
                f"{code_block(run.gate['show']['text'], 1200)}\n**Accepting runs this**\n{code_block(chr(10).join(lines), 2500)}")
    title = "Accept flow" if asking else {Status.PENDING: "Flow request"}.get(run.status, "Flow")
    if run.preapproved_by:
        title = "Pre-approved flow"
    embed = discord.Embed(
        title=f"{title} {run.id}: {plan.flow}",
        description=body,
        color=COLORS[Status.PENDING if asking else run.status],
        timestamp=dt.datetime.fromtimestamp(run.created_at, dt.timezone.utc),
    )
    if run.asking:
        _accept_fields(embed, run)
    embed.add_field(name="Status", value=("WAITING FOR YOU" if asking else run.status.value.upper()) + (" (abort requested)" if run.abort_requested_by and run.status not in (Status.ABORTED,) else ""), inline=True)
    if plan.params:
        embed.add_field(name="Params", value=code_block(" ".join(f"{k}={v}" for k, v in plan.params.items()), 500), inline=True)
    embed.add_field(name="Locks", value=", ".join(f"`{t}`" for t in plan.targets) or "none", inline=True)
    embed.add_field(name="Time limit", value=f"{plan.timeout_seconds // 60} min", inline=True)
    if run.started_at is not None and run.finished_at is not None:
        embed.add_field(name="Took", value=f"{fmt_duration(run.finished_at - run.started_at)} in total", inline=True)
    elif run.started_at is not None:
        embed.add_field(name="Started", value=f"<t:{int(run.started_at)}:R>", inline=True)
    embed.add_field(name="Fingerprint", value=f"`{plan.fingerprint}`", inline=True)
    if run.status is Status.PENDING:
        embed.add_field(name="Expires", value=f"<t:{int(run.expires_at)}:R>", inline=True)
    embed.add_field(name="From", value=f"`{run.caller or run.client}`", inline=True)
    g = run.gate
    if g is not None and not run.asking:
        if g.get("show"):
            embed.add_field(name=f"Output of step {g['show']['step']} (from the broker, not the agent)", inline=False,
                            value=code_block(g["show"]["text"], 1000))
        if g["phase"] == "waiting":
            embed.add_field(name=f"⏸ Paused at {g['id']}: waiting for the agent's answer", inline=False,
                            value=code_block(g["prompt"] or "(no prompt)", 600)
                            + f"Choices: {', '.join(f'`{c}`' for c in g['choices'])}. Without an answer "
                            f"<t:{int(g['deadline'])}:R>: `{g['on_timeout']}`. You can choose with the buttons.")
        elif g["phase"] == "review":
            a = g.get("answer") or {}
            when = (f"It goes ahead <t:{int(g['review_deadline'])}:R> unless you deny it."
                    if g.get("review_mode") == "block-allow" else
                    f"It needs your Allow <t:{int(g['review_deadline'])}:R>; otherwise `{g['on_timeout']}`.")
            embed.add_field(name=f"⏸ {g['id']}: the agent chose `{a.get('choice')}` (written by the agent, not verified)",
                            value=code_block(a.get("reason", ""), 700) + when, inline=False)
    if plan.irreversible_ok:
        embed.add_field(name="⚠ Irreversible without a restore point, because", value=code_block(plan.irreversible_ok, 500), inline=False)
    embed.add_field(name="Reason (written by the agent, not verified)", value=code_block(run.reason, 1000), inline=False)
    if run.note and run.status is not Status.PENDING:
        embed.add_field(name="Note", value=code_block(run.note, 1000), inline=False)
    if run.preapproved_by:
        embed.set_footer(text=f"Ran without a decision: pre-approved rule {run.preapproved_by} (read-only steps only).")
    elif run.status is Status.PENDING:
        embed.set_footer(text="One code approves every step above, including the failure path. Deny needs no code.")
    elif run.status in TERMINAL:
        embed.set_footer(text=f"Finished: {run.status.value}. Nothing more will run for this flow.")
    elif asking:
        embed.set_footer(text="Nothing has been changed yet. Accepting covers every step above, including the failure path. "
                              "Deny needs no code.")
    elif not run.may_change:
        embed.set_footer(text="Only read-only steps run until this flow is accepted. You'll get a new message if it needs you.")
    else:
        embed.set_footer(text="Abort lets the running step finish, then runs the failure path. It asks to confirm.")
    return fit_embed(embed)


class TotpModal(discord.ui.Modal):
    code = discord.ui.TextInput(label="TOTP code", min_length=6, max_length=6, placeholder="123456")

    def __init__(self, broker: Broker, request_id: str, flow: bool = False, accept: str = "") -> None:
        """accept: the flow's accept step this code is for ("" = approving the start)."""
        super().__init__(title=f"{'Accept' if accept else 'Approve'} {'flow' if flow else 'request'} {request_id}"[:45], timeout=300)
        self.broker = broker
        self.request_id = request_id
        self.flow = flow
        self.accept = accept

    async def on_submit(self, interaction: discord.Interaction) -> None:
        try:
            code = str(self.code.value)
            if self.accept:
                msg = self.broker.accept_flow(self.request_id, self.accept, interaction.user.id, code)
            else:
                approve = self.broker.approve_flow if self.flow else self.broker.approve
                msg = approve(self.request_id, interaction.user.id, code)
        except DecisionError as e:
            msg = str(e)
        await interaction.response.send_message(msg, ephemeral=True)


class DecisionView(discord.ui.View):
    def __init__(self, broker: Broker, request_id: str) -> None:
        super().__init__(timeout=None)
        self.broker = broker
        self.request_id = request_id
        approve = discord.ui.Button(label="Approve", style=discord.ButtonStyle.success, custom_id=f"ab:approve:{request_id}")
        deny = discord.ui.Button(label="Deny", style=discord.ButtonStyle.danger, custom_id=f"ab:deny:{request_id}")
        approve.callback = self._approve
        deny.callback = self._deny
        self.add_item(approve)
        self.add_item(deny)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id in self.broker.cfg.approver_user_ids:
            return True
        self.broker.audit.write("unauthorized_click", request_id=self.request_id, user_id=interaction.user.id)
        await interaction.response.send_message("You are not an approver for this broker.", ephemeral=True)
        return False

    async def _approve(self, interaction: discord.Interaction) -> None:
        if self.broker.guard.locked():
            await interaction.response.send_message("Approvals are locked out after repeated bad codes.", ephemeral=True)
            return
        await interaction.response.send_modal(TotpModal(self.broker, self.request_id))

    async def _deny(self, interaction: discord.Interaction) -> None:
        try:
            msg = self.broker.deny(self.request_id, interaction.user.id)
        except DecisionError as e:
            msg = str(e)
        await interaction.response.send_message(msg, ephemeral=True)


class _ApproverView(discord.ui.View):
    def __init__(self, broker: Broker, item_id: str, timeout: float | None = None) -> None:
        super().__init__(timeout=timeout)
        self.broker = broker
        self.item_id = item_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id in self.broker.cfg.approver_user_ids:
            return True
        self.broker.audit.write("unauthorized_click", flow_id=self.item_id, user_id=interaction.user.id)
        await interaction.response.send_message("You are not an approver for this broker.", ephemeral=True)
        return False


class FlowDecisionView(_ApproverView):
    def __init__(self, broker: Broker, flow_id: str) -> None:
        super().__init__(broker, flow_id)
        approve = discord.ui.Button(label="Approve flow", style=discord.ButtonStyle.success, custom_id=f"ab:flow-approve:{flow_id}")
        deny = discord.ui.Button(label="Deny", style=discord.ButtonStyle.danger, custom_id=f"ab:flow-deny:{flow_id}")
        approve.callback = self._approve
        deny.callback = self._deny
        self.add_item(approve)
        self.add_item(deny)

    async def _approve(self, interaction: discord.Interaction) -> None:
        if self.broker.guard.locked():
            await interaction.response.send_message("Approvals are locked out after repeated bad codes.", ephemeral=True)
            return
        await interaction.response.send_modal(TotpModal(self.broker, self.item_id, flow=True))

    async def _deny(self, interaction: discord.Interaction) -> None:
        try:
            msg = self.broker.deny_flow(self.item_id, interaction.user.id)
        except DecisionError as e:
            msg = str(e)
        await interaction.response.send_message(msg, ephemeral=True)


class FlowRunningView(_ApproverView):
    def __init__(self, broker: Broker, flow_id: str) -> None:
        super().__init__(broker, flow_id)
        run = broker.flows.get(flow_id)
        g = run.gate if run is not None else None
        if g is not None and g.get("accept"):
            if g["phase"] == "review":
                accept = discord.ui.Button(label="Accept with code" if g["takes_code"] else "Accept",
                                           style=discord.ButtonStyle.success, custom_id=f"ab:accept:{flow_id}")
                deny = discord.ui.Button(label="Deny", style=discord.ButtonStyle.danger, custom_id=f"ab:accept-deny:{flow_id}")
                accept.callback = self._accept(g["id"], g["takes_code"])
                deny.callback = self._deny_accept(g["id"])
                self.add_item(accept)
                self.add_item(deny)
                return  # nothing has been changed: Deny is the way to stop it
        elif g is not None and g["phase"] == "waiting":
            for choice in g["choices"]:
                b = discord.ui.Button(label=f"Choose {choice}"[:80], style=discord.ButtonStyle.primary,
                                      custom_id=f"ab:gate:{flow_id}:{g['id']}:{choice}"[:100])
                b.callback = self._chooser(g["id"], choice)
                self.add_item(b)
        elif g is not None and g["phase"] == "review":
            allow = discord.ui.Button(label="Allow", style=discord.ButtonStyle.success, custom_id=f"ab:gate-allow:{flow_id}")
            deny = discord.ui.Button(label="Deny…", style=discord.ButtonStyle.danger, custom_id=f"ab:gate-deny:{flow_id}")
            allow.callback = self._allow(g["id"])
            deny.callback = self._deny(g["id"], g["on_timeout"])
            self.add_item(allow)
            self.add_item(deny)
        abort = discord.ui.Button(label="Abort…", style=discord.ButtonStyle.danger, custom_id=f"ab:flow-abort:{flow_id}")
        abort.callback = self._abort
        self.add_item(abort)

    def _accept(self, gate_id: str, takes_code: bool):
        async def callback(interaction: discord.Interaction) -> None:
            if takes_code:
                if self.broker.guard.locked():
                    await interaction.response.send_message("Approvals are locked out after repeated bad codes.", ephemeral=True)
                    return
                await interaction.response.send_modal(TotpModal(self.broker, self.item_id, flow=True, accept=gate_id))
                return
            try:
                msg = self.broker.accept_flow(self.item_id, gate_id, interaction.user.id)
            except DecisionError as e:
                msg = str(e)
            await interaction.response.send_message(msg, ephemeral=True)
        return callback

    def _deny_accept(self, gate_id: str):
        async def callback(interaction: discord.Interaction) -> None:
            try:
                msg = self.broker.deny_accept(self.item_id, gate_id, interaction.user.id)
            except DecisionError as e:
                msg = str(e)
            await interaction.response.send_message(msg, ephemeral=True)
        return callback

    def _chooser(self, gate_id: str, choice: str):
        async def callback(interaction: discord.Interaction) -> None:
            await interaction.response.send_message(
                f"Choose `{choice}` at {gate_id} for flow `{self.item_id}`? Every choice was in the plan you approved.",
                view=ConfirmView(self.broker, self.item_id, f"Choose {choice}",
                                 lambda uid: self.broker.choose_gate(self.item_id, gate_id, choice, uid)), ephemeral=True)
        return callback

    def _allow(self, gate_id: str):
        async def callback(interaction: discord.Interaction) -> None:
            try:
                msg = self.broker.review_gate(self.item_id, gate_id, True, interaction.user.id)
            except DecisionError as e:
                msg = str(e)
            await interaction.response.send_message(msg, ephemeral=True)
        return callback

    def _deny(self, gate_id: str, on_timeout: str):
        async def callback(interaction: discord.Interaction) -> None:
            await interaction.response.send_message(
                f"Deny the agent's answer at {gate_id}? The flow then takes `{on_timeout}`.",
                view=ConfirmView(self.broker, self.item_id, "Deny it",
                                 lambda uid: self.broker.review_gate(self.item_id, gate_id, False, uid)), ephemeral=True)
        return callback

    async def _abort(self, interaction: discord.Interaction) -> None:
        run = self.broker.flows.get(self.item_id)
        then = "the failure path"
        if run is not None and not run.may_change:
            then = "nothing (it has changed nothing)"
        elif run is not None and run.plan.revert_on_failure:
            then = "undo the completed steps, newest first"
        elif run is not None and run.plan.on_failure:
            then = "; ".join(s.summary() for s in run.plan.on_failure)
        await interaction.response.send_message(
            f"Abort flow `{self.item_id}`? The running step finishes first. Then: {then}.\n"
            f"(This confirmation expires in {ABORT_CONFIRM_SECONDS}s.)",
            view=ConfirmView(self.broker, self.item_id, "Confirm abort",
                             lambda uid: self.broker.abort_flow(self.item_id, uid)), ephemeral=True)


class ConfirmView(_ApproverView):
    """The second click (abort, choose, deny). Only the approver who pressed the first button sees it."""

    def __init__(self, broker: Broker, flow_id: str, label: str, do) -> None:
        super().__init__(broker, flow_id, timeout=ABORT_CONFIRM_SECONDS)
        self.do = do
        confirm = discord.ui.Button(label=label[:80], style=discord.ButtonStyle.danger)
        cancel = discord.ui.Button(label="Cancel", style=discord.ButtonStyle.secondary)
        confirm.callback = self._confirm
        cancel.callback = self._cancel
        self.add_item(confirm)
        self.add_item(cancel)

    async def _confirm(self, interaction: discord.Interaction) -> None:
        self.stop()
        try:
            msg = self.do(interaction.user.id)
        except DecisionError as e:
            msg = str(e)
        await interaction.response.edit_message(content=msg, view=None)

    async def _cancel(self, interaction: discord.Interaction) -> None:
        self.stop()
        await interaction.response.edit_message(content="Cancelled; nothing changed.", view=None)


class DiscordNotifier:
    def __init__(self, token: str, channel_id: int) -> None:
        intents = discord.Intents.none()
        intents.guilds = True
        self.client = discord.Client(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.token = token
        self.channel_id = channel_id
        self.broker: Broker | None = None
        self.channel: discord.abc.Messageable | None = None
        self._task: asyncio.Task | None = None
        self._up = False  # the gateway: without it a button press can't reach the broker

        @self.client.event
        async def on_ready() -> None:
            self._up = True

        @self.client.event
        async def on_resumed() -> None:
            self._up = True

        @self.client.event
        async def on_disconnect() -> None:
            self._up = False

    def reachable(self) -> bool:
        """The approver could press a button now. An accept step counts silence as "yes" only while this is true."""
        return self._up and not self.client.is_closed()

    async def start(self, broker: Broker) -> None:
        self.broker = broker
        await self.client.login(self.token)
        self._task = asyncio.create_task(self.client.connect(reconnect=True))
        await asyncio.wait_for(self.client.wait_until_ready(), timeout=60)
        self.channel = await self.client.fetch_channel(self.channel_id)
        log.info("connected to Discord as %s; posting to #%s", self.client.user, getattr(self.channel, "name", self.channel_id))

    async def close(self) -> None:
        await self.client.close()
        if self._task:
            await asyncio.gather(self._task, return_exceptions=True)

    async def post(self, req: Request) -> None:
        assert self.channel is not None and self.broker is not None
        req.notify_ref = await self.channel.send(embed=render_embed(req), view=DecisionView(self.broker, req.id))

    async def announce(self, req: Request) -> None:
        """A pre-approved request that ran: on record in the channel, but sent silently (no notification)."""
        assert self.channel is not None
        await self.channel.send(embed=render_embed(req), silent=True)

    async def update(self, req: Request) -> None:
        msg = req.notify_ref
        if msg is None:
            return
        view = DecisionView(self.broker, req.id) if req.status is Status.PENDING else None
        await msg.edit(embed=render_embed(req), view=view)

    def _flow_view(self, run: FlowRun) -> discord.ui.View | None:
        assert self.broker is not None
        if run.status is Status.PENDING:
            return FlowDecisionView(self.broker, run.id)
        if run.status in (Status.APPROVED, Status.RUNNING) and run.abort_requested_by is None:
            return FlowRunningView(self.broker, run.id)
        return None

    async def post_flow(self, run: FlowRun) -> None:
        assert self.channel is not None
        run.notify_ref = await self.channel.send(embed=render_flow_embed(run), view=self._flow_view(run))

    async def post_flow_quiet(self, run: FlowRun) -> None:
        """A flow that starts without a code: on record at once, without a notification."""
        assert self.channel is not None
        run.notify_ref = await self.channel.send(embed=render_flow_embed(run), view=self._flow_view(run), silent=True)

    async def ask_flow(self, run: FlowRun) -> None:
        """The approver's turn at an accept step: a new message, because an edit notifies nobody. The flow goes on in
        it. Raises when it can't be delivered; the broker tries again."""
        assert self.channel is not None
        if not self.reachable():
            raise RuntimeError("not connected to Discord")
        old, run.notify_ref = run.notify_ref, await self.channel.send(embed=render_flow_embed(run), view=self._flow_view(run))
        if old is not None:
            try:
                await old.edit(embed=discord.Embed(title=f"Flow {run.id}: {run.plan.flow}", color=COLORS[Status.RUNNING],
                                                   description="It goes on in a newer message below."), view=None)
            except discord.DiscordException:
                log.exception("could not close the first message of flow %s", run.id)

    async def update_flow(self, run: FlowRun) -> None:
        msg = run.notify_ref
        if msg is None:
            return
        await msg.edit(embed=render_flow_embed(run), view=self._flow_view(run))

    async def announce_flow(self, run: FlowRun) -> None:
        """A pre-approved (read-only) flow that ran: on record, sent silently."""
        assert self.channel is not None
        await self.channel.send(embed=render_flow_embed(run), silent=True)

    async def notice(self, text: str) -> None:
        assert self.channel is not None
        await self.channel.send(code_block(text, 1900))
