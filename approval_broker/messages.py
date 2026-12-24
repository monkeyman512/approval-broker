"""What a message says, whatever platform shows it (docs/design.md, requirement R1).

A card is short on purpose: a title, warnings, the possible answers, and two sections that a platform can fold away:
Summary (who asks, what and why) and Details (exact commands, limits, fingerprint). Anything the approver must not
miss belongs in the title or the warnings, which are always visible. No platform's markup, limits or IDs belong here.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

from .broker import (STEP_FAILED, STEP_OK, STEP_PAUSED, STEP_RUNNING, STEP_SKIPPED, STEP_UNCHANGED, TERMINAL, FlowRun,
                     Request, Status)
from .config import PLACEHOLDER_RE, ActionSpec
from .flows import StepPlan

# What a card asks of the approver. Color (or whatever a platform has for it) is only for the first two.
ASKS, PROBLEM, CALM = "asks", "problem", ""

STEP_MARK = {STEP_RUNNING: "⏳", STEP_OK: "✓", STEP_UNCHANGED: "=", STEP_FAILED: "✗", STEP_SKIPPED: "–", STEP_PAUSED: "⏸"}
REVERT_MARK = {"inverse": "↺", "none": "•", "transient": "•", "irreversible": "⚠", "own": "⚠"}
LEGEND = "↺ revertible  • read-only or transient  ⚠ irreversible  ⏸ pause for an answer"
WARNING_LINES = 3  # lines marked ⚠ in a shown output that are repeated where they're always visible


@dataclass(frozen=True)
class Field:
    """One line: a name and a short value."""

    name: str
    value: str


@dataclass(frozen=True)
class Literal:
    """Commands, output, or words the broker didn't write: shown exactly as they are, never as markup."""

    name: str
    text: str


@dataclass(frozen=True)
class When:
    """A point in time, shown in the reader's time zone with how far away it is."""

    name: str
    at: float


@dataclass(frozen=True)
class Note:
    """A sentence from the broker itself."""

    text: str


Block = Field | Literal | When | Note


@dataclass(frozen=True)
class Section:
    name: str
    blocks: tuple[Block, ...]


@dataclass(frozen=True)
class Answer:
    """Something the approver can do. The platform module maps id to the broker call and asks for the code or a
    confirmation where it's needed."""

    id: str  # approve, deny, accept, deny-accept, choose, allow, deny-answer, abort
    label: str
    tone: str  # yes, no, neutral
    gate: str = ""
    choice: str = ""  # choose: which one; deny-answer: what the flow takes instead
    takes_code: bool = False


@dataclass(frozen=True)
class Title:
    """"service-restart: nginx · web-01". In parts, so that a platform with little room can put them on two lines."""

    name: str  # the action or flow
    what: str = ""  # its parameters
    where: str = ""  # the machine or machines

    def __str__(self) -> str:
        tail = " · ".join(x for x in (self.what, self.where) if x)
        return f"{self.name}: {tail}" if tail else self.name


@dataclass(frozen=True)
class Card:
    title: Title
    attention: str = CALM
    state: str = ""  # what it's doing or how it ended; empty when the answers or the lack of them say it already
    warnings: tuple[str, ...] = ()
    lead: tuple[Block, ...] = ()  # always visible, below the warnings
    sections: tuple[Section, ...] = ()
    answers: tuple[Answer, ...] = ()

    def text(self) -> str:
        """All of it as plain text, nothing shortened."""
        out = [str(self.title)] + ([self.state] if self.state else []) + [f"⚠ {w}" for w in self.warnings]
        out += [_block_text(b) for b in self.lead]
        for s in self.sections:
            out += ["", f"=== {s.name} ==="] + [_block_text(b) for b in s.blocks]
        return "\n".join(out) + "\n"


def _block_text(b: Block) -> str:
    if isinstance(b, Field):
        return f"{b.name}: {b.value}"
    if isinstance(b, Literal):
        return f"{b.name}\n" + "\n".join("    " + line for line in b.text.split("\n"))
    if isinstance(b, When):
        return f"{b.name}: {dt.datetime.fromtimestamp(b.at, dt.timezone.utc):%Y-%m-%d %H:%M:%S} UTC"
    return b.text


def _short_value(value: str) -> str:
    value = " ".join(value.split())
    if re.fullmatch(r"[0-9a-f]{20,}", value):
        return value[:8]  # a commit or a checksum: Details has all of it
    return value if len(value) <= 40 else value[:39] + "…"


def headline(name: str, params: dict[str, str], targets: tuple[str, ...] = ()) -> Title:
    where = ", ".join(targets) if len(targets) <= 2 else f"{len(targets)} machines"
    return Title(name, ", ".join(_short_value(v) for v in params.values() if v not in targets), where)


def _worded(word: str, note: str) -> str:
    note = " ".join(note.split())
    return word if not note else note if note.lower().startswith(word) else f"{word}: {note}"


def request_card(req: Request, spec: ActionSpec | None) -> Card:
    """spec: the action's entry in the config (None for a free-form command)."""
    plan, pending = req.plan, req.status is Status.PENDING
    target = PLACEHOLDER_RE.sub(lambda m: plan.params.get(m.group(1), ""), spec.target) if spec else ""
    title = headline(plan.action, plan.params, (target,) if target else ()) if plan.kind == "action" else Title("free-form command")
    code = req.result.exit_code if req.result else None
    state = {
        Status.PENDING: "", Status.APPROVED: "running", Status.RUNNING: "running",
        Status.SUCCEEDED: "" if req.preapproved_by else "done",
        Status.FAILED: "failed" + (f" with exit code {code}" if code is not None else ""),
    }.get(req.status)
    if state is None:
        state = _worded(req.status.value, req.note)
    warnings, lead = [], []
    if plan.kind != "action":
        warnings.append("Free-form command: nobody reviewed it in advance")
        lead.append(Literal("Command", plan.display))
    elif pending and spec is not None and spec.revert.resolve(plan.params).kind == "irreversible":
        warnings.append("Can't be undone automatically")
    summary: list[Block] = [Field("From", req.caller or req.client)]
    if spec is not None and spec.description:
        summary.append(Field("What", spec.description))
    summary.append(Literal("Justification given:", req.reason))
    if pending:
        summary.append(When("Expires at", req.expires_at))
    elif req.note:
        summary.append(Literal("Note", req.note))
    details: list[Block] = [] if lead else [Literal("Command", plan.display)]
    if req.result:
        r = req.result
        details.append(Field("Result", f"exit code {r.exit_code} in {r.duration_s}s" + (" (output cut)" if r.truncated else "")))
    details += [Field("Runs as", plan.run_as or "the broker's own user"), Field("Working dir", plan.cwd),
                Field("Time limit", fmt_duration(plan.timeout_seconds))]
    if req.preapproved_by:
        details.append(Field("Pre-approved by rule", req.preapproved_by))
    details += [Field("Fingerprint", plan.fingerprint), Field("Request", req.id)]
    answers = (Answer("approve", "Approve", "yes", takes_code=True), Answer("deny", "Deny", "no")) if pending else ()
    return Card(title, ASKS if pending else PROBLEM if req.status in (Status.FAILED, Status.ERROR) else CALM, state,
                tuple(warnings), tuple(lead), (Section("Summary", tuple(summary)), Section("Details", tuple(details))), answers)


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
    named = {t: t or "first" for t, _ in groups}  # steps before the first machine, such as a preview
    width = max(len(n) for n in named.values())
    lines.append("Machines")
    detail = None
    for t, ss in groups:
        mark, text, show = _group_status(run, ss, t)
        lines.append(f"{mark} {named[t]:<{width}}  {text}")
        if show:
            detail = (t, ss)
    if detail is not None:
        lines += ["", f"{'Now' if run.status not in TERMINAL else 'Where it stopped'}: {named[detail[0]]}"]
        lines += _group_step_lines(run, detail[1], detail[0], live=True)
    return lines


def _marked_lines(text: str) -> list[str]:
    """The lines an output marks with ⚠ (not its legend), so that a folded message still shows them."""
    lines = [" ".join(x.split()) for x in text.split("\n") if "⚠" in x and not x.lstrip().startswith("⚠ =")]
    shown = [x.lstrip("⚠ ") if x.startswith("⚠") else x for x in lines[:WARNING_LINES]]
    return [x if len(x) <= 140 else x[:139] + "…" for x in shown] + (
        [f"{len(lines) - len(shown)} more marked lines are in Summary"] if len(lines) > len(shown) else [])


def _asks(run: FlowRun) -> bool:
    if run.status is Status.PENDING:
        return True
    return run.gate is not None and run.gate["phase"] == "review" and run.abort_requested_by is None


def _flow_answers(run: FlowRun) -> tuple[Answer, ...]:
    if run.status is Status.PENDING:
        return Answer("approve", "Approve", "yes", takes_code=True), Answer("deny", "Deny", "no")
    if run.status in TERMINAL or run.abort_requested_by is not None:
        return ()
    g, out = run.gate, []
    if run.asking and g["phase"] == "review":  # nothing has been changed: Deny is the way to stop it
        code = bool(g["takes_code"])
        return (Answer("accept", "Accept with code" if code else "Accept", "yes", g["id"], takes_code=code),
                Answer("deny-accept", "Deny", "no", g["id"]))
    if g is not None and not run.asking and g["phase"] == "waiting":
        out = [Answer("choose", f"Choose {c}", "neutral", g["id"], c) for c in g["choices"]]
    elif g is not None and not run.asking and g["phase"] == "review":
        out = [Answer("allow", "Allow", "yes", g["id"]), Answer("deny-answer", "Deny…", "no", g["id"], g["on_timeout"])]
    return *out, Answer("abort", "Abort…", "no")


def _flow_state(run: FlowRun, groups: list[tuple[str, list[StepPlan]]], grouped: bool) -> str:
    if run.status is Status.PENDING:
        return ""
    if run.status is Status.SUCCEEDED:
        return "" if run.preapproved_by and not run.note else _worded("done", run.note)
    if run.status is Status.FAILED:
        return f"failed at {run.failed_step}" if run.failed_step else _worded("failed", run.note)
    if run.status in TERMINAL:
        return _worded(run.status.value, run.note)
    if run.abort_requested_by is not None:
        return "stopping when the running step ends"
    g = run.gate
    if g is not None and g["phase"] == "review":
        if run.asking:
            return ""
        chose = f"the agent chose {(g.get('answer') or {}).get('choice')}"
        return f"{chose}; it goes ahead unless you deny it" if g.get("review_mode") == "block-allow" else f"{chose}; it needs your Allow"
    if g is not None:
        return "waiting for the requester to accept" if run.asking else f"paused at {g['id']} for the agent's answer"
    ids = [s.id for s in run.plan.steps]
    if run.current not in ids:
        return "running" if not run.failure_steps else "running its failure steps"
    where = f"step {ids.index(run.current) + 1} of {len(ids)}"
    if grouped:
        machines = [t for t, _ in groups if t]
        i, here = next((i, t) for i, (t, ss) in enumerate(groups) if run.current in [s.id for s in ss])
        if here:
            where = f"{here} ({i + 1 - (len(groups) - len(machines))} of {len(machines)})"
    return f"running: {where}" + ("" if run.may_change else ", read-only so far")


def _step_list(run: FlowRun, steps: tuple[StepPlan, ...], groups, grouped: bool, asking: bool) -> str:
    plan = run.plan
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
    lines.append(LEGEND)
    return "\n".join(lines)


def _gate_blocks(run: FlowRun) -> list[Block]:
    """The open pause or accept step: what the broker shows, what the agent says, until when."""
    g, out = run.gate, []
    if g is None:
        return out
    if g.get("show"):
        out.append(Literal(f"Output of step {g['show']['step']}:", g["show"]["text"]))
    a = g.get("answer")
    if run.asking:
        if a:
            out.append(Literal("Requester's note:", a["reason"]))
        e = next((e for e in g["accept"] if not e["answer"]), None)
        if e is not None:
            human = e["kind"] == "human"
            what = "Expires at" if e["required"] else "Goes ahead without an answer at"
            out.append(When(what if human else f"{e['entity']} answers by", g["review_deadline" if human else "deadline"]))
        return out
    if g["phase"] == "waiting":
        out += [Literal("Question:", g["prompt"] or "(no prompt)"),
                When(f"Without an answer it takes {g['on_timeout']} at", g["deadline"])]
    elif g["phase"] == "review":
        a = a or {}
        out += [Literal(f"The agent chose {a.get('choice')}, because:", a.get("reason", "")),
                When("Goes ahead at" if g.get("review_mode") == "block-allow" else f"Takes {g['on_timeout']} instead at",
                     g["review_deadline"])]
    return out


def flow_card(run: FlowRun) -> Card:
    plan, pending = run.plan, run.status is Status.PENDING
    asking = run.asking and run.gate["phase"] == "review"  # the approver decides now, as on a request
    steps = plan.steps
    if asking:  # what accepting covers: everything after the accept step (the rest has run and changed nothing)
        steps = steps[steps.index(plan.accept_step) + 1:]
    groups = _groups(steps)
    grouped = len([t for t, _ in groups if t]) >= 2
    step_list = _step_list(run, steps, groups, grouped, asking)

    warnings = []
    if plan.irreversible_ok and _asks(run):
        warnings.append(f"Can't be undone: {plan.irreversible_ok}")
    if run.gate is not None and run.gate.get("show") and _asks(run):
        warnings += _marked_lines(run.gate["show"]["text"])
    broken = [f["id"] for f in run.failure_steps if f["status"] == STEP_FAILED]
    if broken:
        warnings.append(f"Failure steps that failed too: {', '.join(broken)}")

    summary: list[Block] = [Field("From", run.caller or run.client)]
    if plan.description:
        summary.append(Field("What", plan.description))
    if pending or asking:
        read_only = all(s.revert.kind == "none" for s in [*steps, *plan.on_failure, *(h for s in steps for h in s.on_failure)])
        summary.append(Field("Changes", ", ".join(plan.targets) or ("nothing (read-only)" if read_only else "see the steps in Details")))
    summary.append(Literal("Justification given:", run.reason))
    summary += _gate_blocks(run)
    if pending:
        summary.append(When("Expires at", run.expires_at))
    elif not asking:
        summary.append(Literal("Steps", step_list))
    if run.note and not pending:
        summary.append(Literal("Note", run.note))

    details: list[Block] = []
    if pending or asking:
        details.append(Literal("Accepting runs this:" if asking else "Approving runs this:", step_list))
        details.append(Note(("Nothing has been changed yet. " if asking else "") + "One code covers every step above, including the failure path."
                            if pending or run.gate["takes_code"] else "It covers every step above, including the failure path."))
    elif not run.may_change and run.status not in TERMINAL:
        details.append(Note("Only read-only steps run until this flow is accepted. A new message asks for it."))
    if run.asking:
        details += [Field(f"{e['entity']} ({'required' if e['required'] else 'optional'})",
                          f"{e['answer']}, {e['by']}" if e["answer"] else "no answer yet") for e in run.gate["accept"]]
    if plan.params:
        details.append(Literal("Parameters", "\n".join(f"{k}={v}" for k, v in plan.params.items())))
    if run.started_at is not None:
        details.append(Field("Took", fmt_duration(run.finished_at - run.started_at)) if run.finished_at is not None
                       else When("Started at", run.started_at))
    details += [Field("Locks", ", ".join(plan.targets) or "none"), Field("Time limit", fmt_duration(plan.timeout_seconds))]
    if run.preapproved_by:
        details.append(Field("Pre-approved by rule", f"{run.preapproved_by} (read-only steps only)"))
    details += [Field("Fingerprint", plan.fingerprint), Field("Flow", run.id)]

    attention = ASKS if _asks(run) else PROBLEM if broken or run.status in (Status.FAILED, Status.ERROR) else CALM
    return Card(headline(plan.flow, plan.params, plan.targets), attention, _flow_state(run, groups, grouped), tuple(warnings), (),
                (Section("Summary", tuple(summary)), Section("Details", tuple(details))), _flow_answers(run))


def moved_card(run: FlowRun) -> Card:
    """The first message of a flow whose accept step was asked in a new one."""
    return Card(headline(run.plan.flow, run.plan.params, run.plan.targets), state="it goes on in a newer message below")
