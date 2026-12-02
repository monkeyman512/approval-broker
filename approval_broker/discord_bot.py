"""Discord delivery: post each request with Approve/Deny buttons.

Approve opens a form asking for a TOTP code. Deny needs no code, since
refusing is always safe. Replies to the approver are ephemeral.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging

import discord

from .broker import Broker, DecisionError, Request, Status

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
}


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


class TotpModal(discord.ui.Modal):
    code = discord.ui.TextInput(label="TOTP code", min_length=6, max_length=6, placeholder="123456")

    def __init__(self, broker: Broker, request_id: str) -> None:
        super().__init__(title=f"Approve request {request_id}"[:45], timeout=300)
        self.broker = broker
        self.request_id = request_id

    async def on_submit(self, interaction: discord.Interaction) -> None:
        try:
            msg = self.broker.approve(self.request_id, interaction.user.id, str(self.code.value))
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
