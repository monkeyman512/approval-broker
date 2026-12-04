"""Discord delivery: post each request with Approve/Deny buttons.

Approve opens a form asking for a TOTP code. Deny needs no code, since
refusing is always safe. Replies to the approver are ephemeral.

A flow is one message: every step and the failure path, approved with one code,
then edited as the steps run. Abort needs no code, but asks for confirmation in a
reply only the approver sees (Discord buttons can't be press-and-hold).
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


def render_flow_embed(run: FlowRun) -> discord.Embed:
    plan = run.plan
    numbers = {s.id: i for i, s in enumerate(plan.steps, 1)}
    lines = [_step_line(numbers[s.id], s, numbers, run.steps[s.id]["status"] if run.status is not Status.PENDING else "",
                        run.steps[s.id]) for s in plan.steps]
    if plan.revert_on_failure:
        reverts = [f"{s.id}: {s.revert_plan.display if s.revert_plan else s.revert.kind}" for s in plan.steps
                   if s.revert.kind not in ("none", "transient")]
        lines.append("on failure: undo the completed steps, newest first" + (" (" + "; ".join(reverts) + ")" if reverts else ""))
    elif plan.on_failure:
        lines.append("on failure: " + "; ".join(s.summary() for s in plan.on_failure))
    else:
        lines.append("on failure: stop")
    for f in run.failure_steps:
        lines.append(f"{STEP_MARK.get(f['status'], ' ')}    {f['summary']}" + (f" - {f['note']}" if f.get("note") else ""))
    lines.append("↺ revertible  • read-only or transient  ⚠ irreversible  ⏸ pause for an answer")
    title = {Status.PENDING: "Flow request"}.get(run.status, "Flow")
    if run.preapproved_by:
        title = "Pre-approved flow"
    embed = discord.Embed(
        title=f"{title} {run.id}: {plan.flow}",
        description=code_block("\n".join(lines), 3900),
        color=COLORS[run.status],
        timestamp=dt.datetime.fromtimestamp(run.created_at, dt.timezone.utc),
    )
    embed.add_field(name="Status", value=run.status.value.upper() + (" (abort requested)" if run.abort_requested_by and run.status not in (Status.ABORTED,) else ""), inline=True)
    if plan.params:
        embed.add_field(name="Params", value=code_block(" ".join(f"{k}={v}" for k, v in plan.params.items()), 500), inline=True)
    embed.add_field(name="Locks", value=", ".join(f"`{t}`" for t in plan.targets) or "none", inline=True)
    embed.add_field(name="Time limit", value=f"{plan.timeout_seconds // 60} min", inline=True)
    embed.add_field(name="Fingerprint", value=f"`{plan.fingerprint}`", inline=True)
    if run.status is Status.PENDING:
        embed.add_field(name="Expires", value=f"<t:{int(run.expires_at)}:R>", inline=True)
    embed.add_field(name="From", value=f"`{run.caller or run.client}`", inline=True)
    g = run.gate
    if g is not None:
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
    else:
        embed.set_footer(text="Abort lets the running step finish, then runs the failure path. It asks to confirm.")
    return embed


class TotpModal(discord.ui.Modal):
    code = discord.ui.TextInput(label="TOTP code", min_length=6, max_length=6, placeholder="123456")

    def __init__(self, broker: Broker, request_id: str, flow: bool = False) -> None:
        super().__init__(title=f"Approve {'flow' if flow else 'request'} {request_id}"[:45], timeout=300)
        self.broker = broker
        self.request_id = request_id
        self.flow = flow

    async def on_submit(self, interaction: discord.Interaction) -> None:
        try:
            approve = self.broker.approve_flow if self.flow else self.broker.approve
            msg = approve(self.request_id, interaction.user.id, str(self.code.value))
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
        if g is not None and g["phase"] == "waiting":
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
        if run is not None and run.plan.revert_on_failure:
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
