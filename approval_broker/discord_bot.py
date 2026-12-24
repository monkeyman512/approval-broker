"""Discord delivery: draws the cards from messages.py and passes the approver's answers to the broker.

A message is folded: the title, warnings and buttons are visible, and Summary and Details open with a tap (which happens
on the reader's device only). Once there is nothing left to answer, it shrinks to one line that opens. Color is only
for what needs attention: orange asks for an answer, red is a problem.

Approve opens a form asking for a TOTP code. Deny needs no code, since refusing is always safe. Replies to the approver
are ephemeral. Abort needs no code, but asks for confirmation in a reply only the approver sees (Discord buttons can't
be press-and-hold).

A flow is one message, edited as its steps run. A flow with an accept step asks in a NEW message when it's the
approver's turn (an edit sends no notification); the flow goes on in that message.
"""

from __future__ import annotations

import asyncio
import io
import logging
import re
from collections.abc import Callable

import discord

from .broker import Broker, DecisionError, FlowRun, Request
from .messages import ASKS, PROBLEM, Answer, Block, Card, Field, Literal, Title, When, flow_card, moved_card, request_card

log = logging.getLogger(__name__)

COLORS = {ASKS: discord.Color.orange(), PROBLEM: discord.Color.red()}  # nothing else is colored, on purpose
STYLES = {"yes": discord.ButtonStyle.success, "no": discord.ButtonStyle.danger, "neutral": discord.ButtonStyle.primary}
ABORT_CONFIRM_SECONDS = 30
TEXT_LIMIT = 3800  # Discord allows 4000 characters of text in a message; the rest is room for markup
LABEL_FITS = 32  # Discord cuts a fold's label to one line: about 36 characters on a phone, fewer in a colored box
MIN_LITERAL = 200  # a text that has to be shortened keeps at least this much
LOCKED = "Approvals are locked out after repeated bad codes."


def code_block(text: str, limit: int) -> str:
    """Render untrusted text literally: no markdown, links or mentions."""
    text = text.replace("```", "``\u200b`")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return f"```\n{text}\n```"


def plain(text: str, limit: int = 400) -> str:
    """Untrusted text on one line outside a code block: no markdown, mentions, timestamps or named links."""
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = re.sub(r"([\\*_~|`\[\]])", r"\\\1", text)
    text = re.sub(r"^([#>+-]|\d+\.)", "\u200b\\1", text)  # headings, quotes and lists only count at the start of a line
    return text.replace("<", "<\u200b").replace("@", "@\u200b")


def notification_text(text: str) -> str:
    """For the lock screen: no backslashes, because it may be shown as it is. Mentions still can't work."""
    text = " ".join(text.split())
    return (text if len(text) <= 200 else text[:199] + "…").replace("<", "<\u200b").replace("@", "@\u200b")


class Fold(discord.ui.Item):
    """Discord's Collapsible (component type 24). discord.py doesn't have it as of 2.7.1; replace this with the
    library's own once a release does. Text only: buttons stay outside, where they're always visible."""

    def __init__(self, *items: tuple[str, str, str]) -> None:  # (label, a line below it or "", text)
        super().__init__()
        self.items = items

    @property
    def type(self) -> int:
        return 24

    @property
    def width(self) -> int:
        return 5

    @property
    def _total_count(self) -> int:
        return 1 + len(self.items)

    def _is_v2(self) -> bool:
        return True

    def to_component_dict(self) -> dict:
        def cut(text: str) -> str:  # labels are plain text: Discord applies no markdown to them
            text = " ".join(text.split())
            return text if len(text) <= 100 else text[:99] + "…"
        return {"type": 24, "items": [{"label": cut(label), **({"description": cut(below)} if below else {}),
                                       "components": [{"type": 10, "content": text}]} for label, below, text in self.items]}


def fold_label(title: Title, state: str = "") -> tuple[str, str]:
    """(label, the smaller text below it, which gets two lines). What doesn't fit in the label moves below it."""
    label, below = str(title), ""
    if len(label) > LABEL_FITS and title.where:
        label, below = str(Title(title.name, title.what)), title.where
    if len(label) > LABEL_FITS and title.what:
        label, below = title.name, " · ".join(x for x in (title.what, title.where) if x)
    return label, " · ".join(x for x in (below, state) if x)


def _draw(block: Block, limit: int) -> str:
    if isinstance(block, Field):
        return f"**{plain(block.name)}** {plain(block.value)}"
    if isinstance(block, Literal):
        return f"**{plain(block.name)}**\n{code_block(block.text, limit)}"
    if isinstance(block, When):
        return f"**{plain(block.name)}** <t:{int(block.at)}:f> (<t:{int(block.at)}:R>)"
    return plain(block.text)


class Layout:
    """A card as Discord text, shortened where it has to be (`shortened` says so)."""

    def __init__(self, card: Card) -> None:
        self.card = card
        self.head = "\n".join([f"**{plain(str(card.title), 200)}**"] + ([f"-# {plain(card.state)}"] if card.state else [])
                              + [f"⚠ {plain(w)}" for w in card.warnings])
        blocks = [*card.lead, *(b for s in card.sections for b in s.blocks)]
        limits = {id(b): max(1, len(b.text)) for b in blocks if isinstance(b, Literal)}

        def draw(some) -> str:
            return "\n".join(_draw(b, limits.get(id(b), 0)) for b in some)

        while (over := len(self.head) + sum(len(draw([b])) + 1 for b in blocks) - TEXT_LIMIT) > 0:
            longest = max(limits, key=limits.get, default=None)
            if longest is None or limits[longest] <= MIN_LITERAL:
                break
            second = max((n for k, n in limits.items() if k != longest), default=0)
            limits[longest] = max(MIN_LITERAL, limits[longest] - over, min(second, limits[longest] - 1))
        self.shortened = any(limits[id(b)] < len(b.text) for b in blocks if isinstance(b, Literal))
        self.lead = draw(card.lead)
        self.sections = [(s.name, draw(s.blocks)) for s in card.sections]


class CardView(discord.ui.LayoutView):
    """One message: a card and its buttons."""

    def __init__(self, card: Card, broker: Broker | None = None, item_id: str = "", flow: bool = False) -> None:
        super().__init__(timeout=None)
        self.card, self.broker, self.item_id, self.flow = card, broker, item_id, flow
        layout = Layout(card)
        parts: list[discord.ui.Item] = []
        if card.answers or not card.sections:
            head = layout.head
            if card.answers and layout.shortened:
                head += "\n⚠ Shortened here: Show everything has the full text"
            parts.append(discord.ui.TextDisplay(head))
            if layout.lead:
                parts.append(discord.ui.TextDisplay(layout.lead))
            buttons = [self._button(a) for a in card.answers]
            if card.answers and layout.shortened:
                more = discord.ui.Button(label="Show everything", style=discord.ButtonStyle.secondary,
                                         custom_id=f"ab:show:{item_id}")
                more.callback = self._show
                buttons.append(more)
            parts += [discord.ui.ActionRow(*buttons[i:i + 5]) for i in range(0, len(buttons), 5)]
            if layout.sections:
                parts.append(Fold(*((name, "", text) for name, text in layout.sections)))
        else:  # nothing to answer: one line that opens
            text = "\n".join([*(f"⚠ {plain(w)}" for w in card.warnings), *([layout.lead] if layout.lead else []),
                              *(text for _, text in layout.sections)])
            parts.append(Fold((*fold_label(card.title, card.state), text)))
        color = COLORS.get(card.attention)
        if color is None and not card.answers:
            for p in parts:
                self.add_item(p)
        else:
            self.add_item(discord.ui.Container(*parts, accent_colour=color))

    @property
    def buttons(self) -> list[discord.ui.Button]:
        return [i for i in self.walk_children() if isinstance(i, discord.ui.Button)]

    def _button(self, a: Answer) -> discord.ui.Button:
        do = {"approve": self._approve, "deny": self._deny, "accept": self._accept, "deny-accept": self._deny_accept,
              "choose": self._choose, "allow": self._allow, "deny-answer": self._deny_answer, "abort": self._abort}[a.id]
        name = f"flow-{a.id}" if self.flow and a.id in ("approve", "deny", "abort") else a.id
        button = discord.ui.Button(label=a.label[:80], style=STYLES[a.tone],
                                   custom_id=":".join(x for x in ("ab", name, self.item_id, a.gate, a.choice) if x)[:100])

        async def callback(interaction: discord.Interaction) -> None:
            await do(interaction, a)
        button.callback = callback
        return button

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        return await _is_approver(self.broker, interaction, self.item_id, self.flow)

    async def _say(self, interaction: discord.Interaction, do: Callable[[], str]) -> None:
        try:
            msg = do()
        except DecisionError as e:
            msg = str(e)
        await interaction.response.send_message(msg, ephemeral=True)

    async def _ask_code(self, interaction: discord.Interaction, do: Callable[[int, str], str], verb: str) -> None:
        if self.broker.guard.locked():
            await interaction.response.send_message(LOCKED, ephemeral=True)
            return
        await interaction.response.send_modal(TotpModal(do, f"{verb} {self.card.title}"))

    async def _approve(self, interaction: discord.Interaction, a: Answer) -> None:
        approve = self.broker.approve_flow if self.flow else self.broker.approve
        await self._ask_code(interaction, lambda uid, code: approve(self.item_id, uid, code), "Approve")

    async def _deny(self, interaction: discord.Interaction, a: Answer) -> None:
        deny = self.broker.deny_flow if self.flow else self.broker.deny
        await self._say(interaction, lambda: deny(self.item_id, interaction.user.id))

    async def _accept(self, interaction: discord.Interaction, a: Answer) -> None:
        if a.takes_code:
            await self._ask_code(interaction, lambda uid, code: self.broker.accept_flow(self.item_id, a.gate, uid, code), "Accept")
        else:
            await self._say(interaction, lambda: self.broker.accept_flow(self.item_id, a.gate, interaction.user.id))

    async def _deny_accept(self, interaction: discord.Interaction, a: Answer) -> None:
        await self._say(interaction, lambda: self.broker.deny_accept(self.item_id, a.gate, interaction.user.id))

    async def _choose(self, interaction: discord.Interaction, a: Answer) -> None:
        await interaction.response.send_message(
            f"Choose `{a.choice}` at {a.gate} for flow `{self.item_id}`? Every choice was in the plan you approved.",
            view=ConfirmView(self.broker, self.item_id, f"Choose {a.choice}",
                             lambda uid: self.broker.choose_gate(self.item_id, a.gate, a.choice, uid)), ephemeral=True)

    async def _allow(self, interaction: discord.Interaction, a: Answer) -> None:
        await self._say(interaction, lambda: self.broker.review_gate(self.item_id, a.gate, True, interaction.user.id))

    async def _deny_answer(self, interaction: discord.Interaction, a: Answer) -> None:
        await interaction.response.send_message(
            f"Deny the agent's answer at {a.gate}? The flow then takes `{a.choice}`.",
            view=ConfirmView(self.broker, self.item_id, "Deny it",
                             lambda uid: self.broker.review_gate(self.item_id, a.gate, False, uid)), ephemeral=True)

    async def _abort(self, interaction: discord.Interaction, a: Answer) -> None:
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

    async def _show(self, interaction: discord.Interaction) -> None:
        """What didn't fit in the message, in full, as a file only the approver sees."""
        file = discord.File(io.BytesIO(self.card.text().encode()), filename=f"{self.item_id}.txt")
        await interaction.response.send_message("The full text, as it is now:", file=file, ephemeral=True)


async def _is_approver(broker: Broker, interaction: discord.Interaction, item_id: str, flow: bool) -> bool:
    if interaction.user.id in broker.cfg.approver_user_ids:
        return True
    broker.audit.write("unauthorized_click", **{"flow_id" if flow else "request_id": item_id}, user_id=interaction.user.id)
    await interaction.response.send_message("You are not an approver for this broker.", ephemeral=True)
    return False


class TotpModal(discord.ui.Modal):
    code = discord.ui.TextInput(label="TOTP code", min_length=6, max_length=6, placeholder="123456")

    def __init__(self, do: Callable[[int, str], str], title: str) -> None:
        """do(user ID, code) -> the reply. title: what the code is for."""
        super().__init__(title=title if len(title) <= 45 else title[:44] + "…", timeout=300)
        self.do = do

    async def on_submit(self, interaction: discord.Interaction) -> None:
        try:
            msg = self.do(interaction.user.id, str(self.code.value))
        except DecisionError as e:
            msg = str(e)
        await interaction.response.send_message(msg, ephemeral=True)


class ConfirmView(discord.ui.View):
    """The second click (abort, choose, deny). Only the approver who pressed the first button sees it."""

    def __init__(self, broker: Broker, flow_id: str, label: str, do: Callable[[int], str]) -> None:
        super().__init__(timeout=ABORT_CONFIRM_SECONDS)
        self.broker, self.item_id, self.do = broker, flow_id, do
        confirm = discord.ui.Button(label=label[:80], style=discord.ButtonStyle.danger)
        cancel = discord.ui.Button(label="Cancel", style=discord.ButtonStyle.secondary)
        confirm.callback = self._confirm
        cancel.callback = self._cancel
        self.add_item(confirm)
        self.add_item(cancel)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        return await _is_approver(self.broker, interaction, self.item_id, True)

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

    async def _send(self, view: CardView, **kw) -> discord.Message:
        assert self.channel is not None
        return await self.channel.send(view=view, **kw)

    async def _send_notifying(self, view: discord.ui.LayoutView, text: str) -> discord.Message:
        """A message the approver should notice. Discord sends notifications without any text for messages like ours
        (discord-api-docs issue 7854), so it goes out as plain text, and becomes the card right after. Once Discord
        has fixed that, _send is enough."""
        assert self.channel is not None
        msg = await self.channel.send(content=notification_text(text))
        try:
            await msg.edit(content=None, view=view)
        except Exception:  # without its buttons it's no use, and the caller has to know that nobody can answer
            try:
                await msg.delete()
            except discord.DiscordException:
                log.exception("could not delete a message that has no buttons")
            raise
        return msg

    def _request_view(self, req: Request) -> CardView:
        assert self.broker is not None
        return CardView(request_card(req, self.broker.cfg.actions.get(req.plan.action)), self.broker, req.id)

    def _flow_view(self, run: FlowRun) -> CardView:
        return CardView(flow_card(run), self.broker, run.id, flow=True)

    async def post(self, req: Request) -> None:
        view = self._request_view(req)
        req.notify_ref = await self._send_notifying(view, str(view.card.title))

    async def announce(self, req: Request) -> None:
        """A pre-approved request that ran: on record in the channel, but sent silently (no notification)."""
        await self._send(self._request_view(req), silent=True)

    async def update(self, req: Request) -> None:
        if req.notify_ref is not None:
            await req.notify_ref.edit(view=self._request_view(req))

    async def post_flow(self, run: FlowRun) -> None:
        view = self._flow_view(run)
        run.notify_ref = await self._send_notifying(view, str(view.card.title))

    async def post_flow_quiet(self, run: FlowRun) -> None:
        """A flow that starts without a code: on record at once, without a notification."""
        run.notify_ref = await self._send(self._flow_view(run), silent=True)

    async def ask_flow(self, run: FlowRun) -> None:
        """The approver's turn at an accept step: a new message, because an edit notifies nobody. The flow goes on in
        it. Raises when it can't be delivered; the broker tries again."""
        if not self.reachable():
            raise RuntimeError("not connected to Discord")
        view = self._flow_view(run)
        old, run.notify_ref = run.notify_ref, await self._send_notifying(view, str(view.card.title))
        if old is not None:
            try:
                await old.edit(view=CardView(moved_card(run)))
            except discord.DiscordException:
                log.exception("could not close the first message of flow %s", run.id)

    async def update_flow(self, run: FlowRun) -> None:
        if run.notify_ref is not None:
            await run.notify_ref.edit(view=self._flow_view(run))

    async def announce_flow(self, run: FlowRun) -> None:
        """A pre-approved (read-only) flow that ran: on record, sent silently."""
        await self._send(self._flow_view(run), silent=True)

    async def notice(self, text: str) -> None:
        """Something the approver should know that belongs to no message, such as a flow a restart interrupted."""
        view = discord.ui.LayoutView(timeout=None)
        view.add_item(discord.ui.Container(discord.ui.TextDisplay(code_block(text, 1900)), accent_colour=COLORS[PROBLEM]))
        await self._send_notifying(view, text)
