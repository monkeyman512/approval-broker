#!/bin/bash
# Prepare the broker host and install a release. Run as root on the broker host (Debian 13+):
#
#   install.sh <repo-url> <ref> --config FILE [--sudoers FILE]
#   install.sh <repo-url> <ref> --config-repo DIR --config-commit SHA
#   install.sh <repo-url> <ref>                      (later installs: keep the current config)
#
# <ref> is a release tag or a full commit SHA. The code is fetched from the
# repo at that ref, so what runs is what was reviewed and merged, whatever is
# in the directory this script came from. Protect release tags in the repo so
# only the approver can create them, or pin a commit SHA you reviewed.
#
# Each install is a new release in /opt/approval-broker/releases/<ref>-<config>/ with
# its own code, venv and config. /opt/approval-broker/current points at the running one
# and /opt/approval-broker/previous at the one before. If the new release fails its health
# check, the previous one is switched back in. (A v0.1 install is moved aside first and
# restored if the first versioned install fails.)
#
# --config         your config.toml (see deploy/config.example.toml)
# --sudoers        a sudoers file for actions that use run_as (see deploy/sudoers.example)
# --config-repo    a git clone holding config.toml (and optionally sudoers) at its root;
#                  --config-commit must be on its main branch. Needed for self-updates.
set -euo pipefail

usage() { sed -n '2,22p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
REPO="$1"; REF="$2"; shift 2
CONFIG=""; SUDOERS=""; CONFIG_REPO=""; CONFIG_COMMIT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --config) CONFIG="${2:?}"; shift 2 ;;
        --sudoers) SUDOERS="${2:?}"; shift 2 ;;
        --config-repo) CONFIG_REPO="${2:?}"; shift 2 ;;
        --config-commit) CONFIG_COMMIT="${2:?}"; shift 2 ;;
        *) usage ;;
    esac
done
[ -z "$CONFIG_REPO" ] || [ -z "$CONFIG$SUDOERS" ] || { echo "use --config-repo or --config/--sudoers, not both" >&2; exit 2; }

APP=/opt/approval-broker
ETC=/etc/approval-broker
USER_NAME=approval-broker

[ "$(id -u)" -eq 0 ] || { echo "run as root on the broker host" >&2; exit 1; }
if [ -z "$CONFIG$CONFIG_REPO" ] && [ ! -e "$APP/current" ] && [ ! -f "$ETC/config.toml" ]; then
    echo "first install: pass --config FILE or --config-repo DIR" >&2; exit 1
fi
[ -z "$CONFIG" ] || [ -f "$CONFIG" ] || { echo "no such file: $CONFIG" >&2; exit 1; }
[ -z "$SUDOERS" ] || [ -f "$SUDOERS" ] || { echo "no such file: $SUDOERS" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "== apt over HTTPS"
# Switch before the first update when a CA bundle is present (Debian images
# usually ship one), so the host never needs HTTP egress. Otherwise the first
# update uses the image's HTTP sources and installs ca-certificates first.
to_https() {
    local f
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] || continue
        sed -i -E \
            -e 's#http://security\.debian\.org(/debian-security)?#https://deb.debian.org/debian-security#g' \
            -e 's#http://deb\.debian\.org#https://deb.debian.org#g' "$f"
    done
}
if [ -s /etc/ssl/certs/ca-certificates.crt ]; then
    to_https
    apt-get update -q
else
    apt-get update -q
    apt-get -y -q install --no-install-recommends ca-certificates
    to_https
    apt-get update -q
fi

echo "== Packages"
apt-get -y -q full-upgrade
apt-get -y -q install --no-install-recommends \
    ca-certificates git python3 python3-venv qrencode sudo unattended-upgrades
apt-get -y -q autoremove --purge

if [ -x /usr/sbin/sshd ]; then
    echo "== SSH: keys only"
    install -m 0644 /dev/stdin /etc/ssh/sshd_config.d/10-approval-broker.conf <<'CONF'
# Written by approval-broker install.sh. Administer the broker with SSH keys only.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
CONF
    # sshd -t needs its privilege-separation directory. ssh.service creates it at start, so it's
    # missing when ssh is socket-activated or the service was restarted since boot.
    install -d -m 0755 /run/sshd
    sshd -t
    systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service 2>/dev/null || true
fi

python3 - <<'EOF'
import sys
if sys.version_info < (3, 13):
    sys.exit(f"Python {sys.version.split()[0]} is too old; the pinned dependencies need 3.13+ (Debian 13)")
EOF
[ -z "$SUDOERS" ] || visudo -c -q -f "$SUDOERS"

echo "== Service user"
if ! id "$USER_NAME" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/approval-broker --no-create-home \
        --shell /usr/sbin/nologin "$USER_NAME"
fi

echo "== Directories"
install -d -m 0755 -o root -g root "$ETC" /var/lib/approval-broker-update
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" /var/lib/approval-broker

echo "== Updater at $REF"
# Run the installer from the ref being installed, not from wherever this script came from.
SRC="$(mktemp -d /root/.approval-broker-src.XXXXXX)"
trap 'rm -rf "$SRC"' EXIT
git clone --quiet "$REPO" "$SRC/app"
if [[ "$REF" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then CHECKOUT="refs/tags/$REF"; else CHECKOUT="$REF"; fi
git -C "$SRC/app" -c advice.detachedHead=false checkout --quiet "$CHECKOUT"

ARGS=(install --public-repo "$REPO" --ref "$REF")
if [ -n "$CONFIG_REPO" ]; then
    ARGS+=(--config-repo "$CONFIG_REPO" --config-commit "$CONFIG_COMMIT")
elif [ -n "$CONFIG" ]; then
    ARGS+=(--config-file "$CONFIG")
    [ -z "$SUDOERS" ] || ARGS+=(--sudoers "$SUDOERS")
elif [ ! -e "$APP/current" ] && [ -f "$ETC/config.toml" ]; then
    # Upgrading a v0.1 install without new config: carry its config (and sudoers) over.
    ARGS+=(--config-file "$ETC/config.toml")
    [ -f /etc/sudoers.d/approval-broker ] && ARGS+=(--sudoers /etc/sudoers.d/approval-broker)
fi
python3 -I "$SRC/app/approval_broker/selfupdate.py" "${ARGS[@]}"
