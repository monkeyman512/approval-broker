# Design requirements and open ideas

Read this before changing how the broker talks to people. [Requirements](#requirements) apply to every change.
[Ideas not decided](#ideas-not-decided) are only suggestions: don't build one until it has been decided.

## Requirements

### R1. Support for several messaging platforms

**The architecture must allow other platforms besides Discord, and several at the same time.** Only Discord is
implemented, and no other platform is planned yet. New code must not make adding one harder.

For any change, this means:

1. **The core doesn't know the platform.** Only a platform's own module may import its library or use its message
   format, limits, IDs or markup. The core decides what may happen; the platform module shows it and passes on answers.
2. **What a message says is separate from how it looks.** The core side decides what the approver must see: the summary,
   the warnings, the details and the possible answers. The platform module only lays it out.
3. **An approver is a person, not an account on one platform.** A person can have an account on each platform. The audit
   log names the person, the platform and the account.
4. **The first answer counts, wherever it's given.** The other platforms then show the request as decided.
5. **One platform failing doesn't stop the others.** A request that reached nobody who can approve it still fails, and
   silence still never counts as a yes for a message that wasn't delivered.
6. **The security rules are the same everywhere.** One TOTP guard covers all platforms: a code works once, and the lockout
   counts wrong codes from all of them.

A platform that takes approvals must have:

- a private way to enter the code, which other people in the channel can't read
- a sender identity that the platform itself verifies
- an outbound-only connection, so the broker needs no port open to the internet

A platform without these can still be used for notifications only.

**Where things go:** `messages.py` decides what a message says. It turns a request or a flow into a `Card`: title, warnings,
sections, possible answers, and whether it needs attention. `discord_bot.py` draws cards and passes the answers to the
broker. Another platform is another module that does the same with the same cards.

#### Where the code doesn't meet R1 yet

As of v0.10.0. Fix a row when you change that part anyway, or when a second platform is chosen.

| Part | Today |
|---|---|
| `broker.py` | Meets most of it: it talks to a `Notifier` interface and refuses a second answer. But approvers are integer Discord user IDs, and each request remembers one message on one platform |
| `config.py` | `[discord]` and `discord_token` are required. Approvers can only be listed as Discord IDs |
| `cli.py` | Starts exactly one platform, always Discord. The broker doesn't start without it |
| `selfupdate.py` | Posts its report to Discord directly, and its health check looks for "connected to Discord" in the log |

## Ideas not decided

### I1. A separate history channel

**Status:** suggested 2026-12-23, **not decided**. The approver finds it worth considering, but doesn't want separate channels
for now.

**Problem:** requests that need an answer get buried under pre-approved ones, which are often the majority.

**Idea:** pre-approved requests go to a second channel that can be muted. The main channel keeps only requests that needed
an answer. The full history is kept, in two places instead of one.

| For | Against |
|---|---|
| A waiting request stays easy to find, however many pre-approved ones run | Two places to look when following what happened |
| The history can be muted separately | One more channel to set up and give the bot access to |

**Look at it again** if requests still get buried with the compact messages of v0.10.0. If it's built, it should be optional, and
fit R1: "history" is a kind of destination, not a Discord channel.
