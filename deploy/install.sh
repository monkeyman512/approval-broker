#!/bin/bash
# Install or upgrade the broker. Run as root on the broker host (Debian 13+):
#
#   install.sh <repo-url> <ref> [--config FILE] [--sudoers FILE]
#
# <ref> is a release tag or a full commit SHA. The code is fetched from the
# repo at that ref, so what runs is what was reviewed and merged, whatever is
# in the directory this script came from. Protect release tags in the repo so
# only the approver can create them, or pin a commit SHA you reviewed.
#
# --config   your config.toml (see deploy/config.example.toml). Required on the
#            first install; later installs keep the existing one if omitted.
# --sudoers  a sudoers file for actions that use run_as (see deploy/sudoers.example).
#            If omitted, any existing broker sudoers file is left as it is.
set -euo pipefail

usage() { sed -n '2,14p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
REPO="$1"; REF="$2"; shift 2
CONFIG=""; SUDOERS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --config) CONFIG="${2:?}"; shift 2 ;;
        --sudoers) SUDOERS="${2:?}"; shift 2 ;;
        *) usage ;;
    esac
done

APP=/opt/approval-broker
ETC=/etc/approval-broker
USER_NAME=approval-broker

[ "$(id -u)" -eq 0 ] || { echo "run as root on the broker host" >&2; exit 1; }
if [ -z "$CONFIG" ] && [ ! -f "$ETC/config.toml" ]; then
    echo "first install: pass --config FILE" >&2; exit 1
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

echo "== Code at $REF"
NEW="$APP.new"
rm -rf "$NEW"
git clone --quiet "$REPO" "$NEW"
git -C "$NEW" -c advice.detachedHead=false checkout --quiet "$REF"
COMMIT="$(git -C "$NEW" rev-parse HEAD)"
echo "   commit $COMMIT"

echo "== Switch to the new version"
systemctl stop approval-broker.service 2>/dev/null || true
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$NEW" "$APP"
rollback() {
    echo "!! install failed; restoring the previous version" >&2
    rm -rf "$APP"
    if [ -d "$APP.old" ]; then
        mv "$APP.old" "$APP"
        [ -f "$ETC/secrets.toml" ] && systemctl start approval-broker.service
    fi
    exit 1
}
# Build the venv in its final location (venvs hard-code their path).
python3 -m venv "$APP/venv" || rollback
"$APP/venv/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check \
    -c "$APP/deploy/constraints.txt" "$APP" || rollback
echo "$REF $COMMIT" > "$APP/DEPLOYED"
chown -R root:root "$APP"
chmod -R go-w "$APP"

echo "== Config"
install -d -m 0755 -o root -g root "$ETC"
[ -z "$CONFIG" ] || install -m 0644 -o root -g root "$CONFIG" "$ETC/config.toml"
[ -z "$SUDOERS" ] || install -m 0440 -o root -g root "$SUDOERS" /etc/sudoers.d/approval-broker

install -m 0644 -o root -g root "$APP/deploy/approval-broker.service" /etc/systemd/system/approval-broker.service
systemctl daemon-reload
systemctl enable approval-broker.service >/dev/null 2>&1

echo "== Check"
runuser -u "$USER_NAME" -- "$APP/venv/bin/approval-broker" check-config --config "$ETC/config.toml" \
    || echo "   (if this is about discord_file: setup-secrets.sh creates it)"

if [ -f "$ETC/secrets.toml" ]; then
    systemctl restart approval-broker.service
    sleep 3
    systemctl --no-pager --lines=15 status approval-broker.service || true
else
    echo
    echo "Installed $REF ($COMMIT). Next: $APP/deploy/setup-secrets.sh"
fi
