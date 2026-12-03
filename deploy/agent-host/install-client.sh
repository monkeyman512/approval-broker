#!/bin/bash
# Set up a Claude Code host to use the broker. Run as root on the agent host,
# from a copy of the repo that the agent's user cannot write (e.g. under /root):
#
#   install-client.sh --url http://<broker-hostname>:8787 --agent-user <user> [--token-file <file>]
#
# It installs the client, then edits Claude Code's managed settings:
#   - sandbox.network.allowedDomains += <broker-hostname>
#   - env.APPROVAL_BROKER_URL = <url>
#   - env.APPROVAL_BROKER_TOKEN = this host's caller token, with --token-file
#     (the file holds the token `approval-broker gen-caller-token` printed)
# and appends the usage rules to the managed CLAUDE.md. Each file is backed up
# first. If configuration management owns these files, make the change there too.
#
# The Bash sandbox can bypass its proxy for private address ranges, so give the
# broker a hostname rather than an IP address.
set -euo pipefail

usage() { sed -n '2,16p' "$0" >&2; exit 2; }
URL=""; AGENT_USER=""; TOKEN_FILE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL="${2:?}"; shift 2 ;;
        --agent-user) AGENT_USER="${2:?}"; shift 2 ;;
        --token-file) TOKEN_FILE="${2:?}"; shift 2 ;;   # this host's caller token (v0.4 [callers])
        *) usage ;;
    esac
done
TOKEN=""
if [ -n "$TOKEN_FILE" ]; then
    TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
    [ -n "$TOKEN" ] || { echo "$TOKEN_FILE is empty" >&2; exit 1; }
fi
[ -n "$URL" ] && [ -n "$AGENT_USER" ] || usage
HOST="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or "")' "$URL")"
[ -n "$HOST" ] || { echo "cannot parse a hostname from $URL" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")/../.." && pwd)"
SETTINGS=/etc/claude-code/managed-settings.json
CLAUDE_MD=/etc/claude-code/CLAUDE.md
MARK="<!-- approval-broker -->"
STAMP="$(date +%Y%m%d-%H%M%S)"

[ "$(id -u)" -eq 0 ] || { echo "run as root on the agent host" >&2; exit 1; }
id "$AGENT_USER" >/dev/null 2>&1 || { echo "no such user: $AGENT_USER" >&2; exit 1; }
if [ "$(stat -c %U "$HERE")" = "$AGENT_USER" ] || runuser -u "$AGENT_USER" -- test -w "$HERE/deploy"; then
    echo "refusing: $HERE is writable by $AGENT_USER; use a copy the agent can't change" >&2
    exit 1
fi
[ -f "$SETTINGS" ] || echo '{}' > "$SETTINGS"
[ -f "$CLAUDE_MD" ] || touch "$CLAUDE_MD"

echo "== Client"
install -m 0755 -o root -g root "$HERE/client/request-elevated" /usr/local/bin/request-elevated

echo "== Managed settings ($SETTINGS, backup .$STAMP)"
cp -p "$SETTINGS" "$SETTINGS.$STAMP"
APPROVAL_BROKER_TOKEN_VALUE="$TOKEN" python3 - "$SETTINGS" "$HOST" "$URL" <<'EOF'
import json, os, sys
path, host, url = sys.argv[1:]
token = os.environ.get("APPROVAL_BROKER_TOKEN_VALUE", "")
with open(path) as f:
    data = json.load(f)
domains = data.setdefault("sandbox", {}).setdefault("network", {}).setdefault("allowedDomains", [])
if host not in domains:
    domains.append(host)
data.setdefault("env", {})["APPROVAL_BROKER_URL"] = url
if token:
    data["env"]["APPROVAL_BROKER_TOKEN"] = token  # identifies this host to the broker; it can only ask
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
st = os.stat(path)
os.chmod(tmp, st.st_mode & 0o777)
os.chown(tmp, st.st_uid, st.st_gid)
os.replace(tmp, path)
print("   allowedDomains:", domains)
print("   APPROVAL_BROKER_URL:", url)
if token:
    print("   APPROVAL_BROKER_TOKEN: set (from the token file)")
EOF

echo "== Managed CLAUDE.md (backup .$STAMP)"
# The section sits between MARK and its end marker, so a newer release can replace it.
# v0.1 wrote only MARK, with the section at the end of the file.
cp -p "$CLAUDE_MD" "$CLAUDE_MD.$STAMP"
SECTION="$(sed -n '/^## Privileged actions/,$p' "$HERE/docs/claude-usage.md")" \
python3 - "$CLAUDE_MD" "$MARK" <<'PY'
import difflib, os, sys
path, mark = sys.argv[1:]
end = mark.replace("<!-- ", "<!-- /")
section = f"{mark}\n{os.environ['SECTION'].rstrip()}\n{end}\n"
text = open(path).read()
if end in text and mark in text:
    new = text[:text.index(mark)] + section.rstrip("\n") + text[text.index(end) + len(end):]
elif mark in text:
    rest = text[text.index(mark):]
    if sum(1 for line in rest.splitlines() if line.startswith("## ")) > 1:
        sys.exit("   the old section isn't the last thing in the file; update it by hand")
    new = text[:text.index(mark)] + section
else:
    new = text.rstrip("\n") + "\n\n" + section
if new == text:
    print("   usage section is up to date")
else:
    sys.stdout.writelines(difflib.unified_diff(text.splitlines(True), new.splitlines(True), "before", "after", n=1))
    st = os.stat(path)
    with open(path + ".tmp", "w") as f:
        f.write(new)
    os.chmod(path + ".tmp", st.st_mode & 0o777)
    os.chown(path + ".tmp", st.st_uid, st.st_gid)
    os.replace(path + ".tmp", path)
    print("   usage section written")
PY

echo
echo "Done. Start a new Claude Code session so it picks up the new settings."
