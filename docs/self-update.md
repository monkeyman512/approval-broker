# Self-update

The agent can ask the broker to update itself to a new release and config. The approver approves
the request in Discord, as with any other action. The broker then builds the new version next to
the running one, switches to it, health-checks it, and **switches back automatically** if it
isn't healthy. The approver (in Discord) and the agent (through the API) both get a report of the
outcome and of what changed.

```
agent: PR -> approver merges (and tags a release if the code changed)
agent: request-elevated run --action self-update -p tag=vX.Y.Z -p config=<merge-commit-sha>
approver: approves in Discord with a TOTP code
broker (as the broker user): writes /var/lib/approval-broker/update-request.json, returns the update ID
systemd: approval-broker-update.path sees the file and starts approval-broker-update.service (root)
updater: check -> build -> preflight -> switch -> restart -> health check -> (roll back) -> report
agent: request-elevated update-status <id> --wait     approver: result posted in the channel
```

## Layout: one directory per release

```
/opt/approval-broker/
    releases/v0.2.1-3f9c0e1a2b4d/    app/ (code at the tag), venv/, config/ (config repo at the commit), RELEASE.json
    releases/v0.2.0-8a60fbd1c2e3/
    current  -> releases/v0.2.1-3f9c0e1a2b4d
    previous -> releases/v0.2.0-8a60fbd1c2e3
```

The service runs `current/venv/bin/approval-broker serve --config current/config/config.toml`.
A switch backs up the installed unit files and sudoers file, repoints the two symlinks (each
`rename()` is atomic), installs the release's unit files (and `config/sudoers`, if present), and
restarts the service. Rolling back restores the backup and the old symlinks. Secrets
(`/etc/approval-broker/secrets.toml`, `discord.toml`) and state (`/var/lib/approval-broker`) are
shared by all releases. Old releases are removed after a successful update, except the newest
`keep_releases`, `current` and `previous`.

## What makes a release healthy

All of these, within `health_timeout_seconds`:

1. `approval-broker.service` is active.
2. `GET /v1/actions` on the local port answers, and lists **exactly** the new config's actions.
   This proves the new code is running with the new config.
3. The service log since the restart says `connected to Discord`.
4. Five seconds later, the service is still active with the same PID.

When rolling **back**, the release being restored was healthy before, so (3) is reported instead of
required. If Discord itself is down, the result is `rolled_back` with "Discord NOT connected" in the
health detail, rather than `rollback_failed`.

Before switching, the preflight also runs:

- `check-config` on the new config, resolving executables under `current/` against the new release
- the release's own unit tests, as the broker user (`run_tests`), then the config repo's `tests/`
  if it has one (for example, tests of helper scripts the config's actions run), run from
  `config/` with the release's Python
- `visudo -c` on a new sudoers file

## Guards

| Guard | Why |
|---|---|
| The ref must be a `vX.Y.Z` tag, and not older than the deployed one | Protect tags so only the approver can create them. A self-update can't be used to downgrade into an old bug. |
| The config commit must be on `config_branch`, and a descendant of the deployed one | Self-updates only move forward. Going back is `rollback`, done by hand. |
| Optional: the config commit, and **every first-parent commit since the deployed one**, must be the merge commit of a PR merged by `require_merged_by` (GitHub API) | Use it when the config repo's branch can't be protected (private repos on GitHub Free). Checking only the requested commit isn't enough there: a commit pushed straight to the branch would come along with the next real merge. At most 200 commits per update. |
| A self-update that would change sudoers is refused (`allow_sudoers_change = false`) | Changes to root's rules get installed by hand, over SSH. |
| Policy comes from the **running** config's `[update]` table, not the one being installed | A change that loosens these settings applies only from the next update, after it has itself been reviewed and deployed. |
| The request file is read with `O_NOFOLLOW`. It must be a regular file owned by the broker user, at most 4 KB, with exact keys. Its content is never echoed. | It's written by a less-privileged user and read by root. |
| One install or update at a time (`flock`). A queued request blocks a second one. | |
| A self-update can't be approved while another approved action is running or a flow has started (approved, running or paused at a gate). While an update is queued or running, the broker refuses to approve anything else; the requests stay pending, to approve once it has finished. Just before switching, the updater also refuses if the broker has a flow in its journal (`<state_dir>/flows`). | The switch restarts the broker, and a restart ends whatever it is running: a flow paused at a gate is lost, and its failure path does not run. A flow waiting at its accept step doesn't hold up an update: it has changed nothing, and is reported and asked for again. |

The approval message shows the exact tag and the full config SHA. Compare them with the release
and the merged PR before approving.

## Failure handling

| What fails | Result | State afterwards |
|---|---|---|
| A guard, or a commit that can't be found | `rejected` | nothing changed |
| Building or preflight | `failed` | nothing changed; the half-built release is deleted |
| Health check after the switch | `rolled_back` | the previous release is restored and health-checked |
| The rollback's own health check too | `rollback_failed` | the approver is mentioned in Discord; fix it over SSH |
| The updater is killed during a switch | (next run) `rolled_back` | `journal.json` exists during a switch. The next `run`, `install` or `rollback` undoes the interrupted switch first, and so does `approval-broker-update recover`. |

Results are written to `/var/lib/approval-broker-update/results/<id>.json`, which is readable by the
broker user and served at `GET /v1/updates/<id>` and `GET /v1/updates/latest`. Each result has:

- the status and the phase that failed
- the from and to releases
- public and config commit subjects
- actions added, removed and changed
- flags for sudoers, `[raw]`, `[policy]`, `[update]` and unit-file changes
- the health detail and the step log

The same summary is posted to the Discord channel through the REST API, so it arrives even while
the broker itself is down.

## Commands (on the broker host, as root)

```sh
approval-broker-update status            # current, previous, releases, latest result
approval-broker-update rollback          # swap current and previous; health-checked, undone if unhealthy
approval-broker-update recover           # undo an interrupted switch
approval-broker-update install --public-repo URL --ref vX.Y.Z --config-repo DIR --config-commit SHA
```

`install` is what `deploy/install.sh` runs. It has the same build, health check and rollback as a
self-update, without the forward-only guards, and it may change sudoers. Installing over a v0.1
host moves the old single-directory install to `/opt/approval-broker-legacy` first, and restores it
if the new release fails.

The updater uses only the standard library, so `python3 -I approval_broker/selfupdate.py` runs
from a plain checkout.

## Limits

- The updater that runs an update is the **current** release's updater. A bug in a new release's
  updater shows up in the next update. Recover from that by hand with `install` or `rollback`.
- Package changes on the host (apt) are not part of a release. Do them with `install.sh`.
- The agent host's client (`request-elevated`) is installed separately on that host. A release
  doesn't update it.
