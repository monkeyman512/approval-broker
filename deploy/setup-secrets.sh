#!/bin/bash
# Enter the broker's secrets and Discord IDs, then start it. The approver runs
# this as root on the broker host (over SSH or at the console). The agent never sees these values.
#
# The IDs go to /etc/approval-broker/discord.toml, so config.toml must contain
#   discord_file = "/etc/approval-broker/discord.toml"
#
#   setup-secrets.sh            first setup, or replace everything
#   setup-secrets.sh --token    replace only the Discord bot token
set -euo pipefail

APP=/opt/approval-broker
ETC=/etc/approval-broker
USER_NAME=approval-broker
if [ -e "$APP/current" ]; then   # v0.2+ versioned layout
    PY="$APP/current/venv/bin/python"; CONFIG="$APP/current/config/config.toml"
else                             # v0.1
    PY="$APP/venv/bin/python"; CONFIG="$ETC/config.toml"
fi
[ "$(id -u)" -eq 0 ] || { echo "run as root on the broker host" >&2; exit 1; }
[ -x "$PY" ] || { echo "run install.sh first" >&2; exit 1; }
if ! grep -qE '^discord_file *= *"/etc/approval-broker/discord.toml"' "$CONFIG"; then
    echo "config.toml must set: discord_file = \"/etc/approval-broker/discord.toml\"" >&2
    exit 1
fi
umask 077

read_token() {
    local token
    read -rsp "Discord bot token (input hidden): " token; echo >&2
    [[ "$token" =~ ^[A-Za-z0-9._-]{50,100}$ ]] || { echo "that doesn't look like a bot token" >&2; exit 1; }
    printf '%s' "$token"
}

write_secrets() {  # token, totp secret
    local tmp
    tmp="$(mktemp "$ETC/.secrets.XXXXXX")"
    printf 'discord_token = "%s"\ntotp_secret = "%s"\napi_token = ""\n' "$1" "$2" > "$tmp"
    chown "$USER_NAME:$USER_NAME" "$tmp"
    chmod 0600 "$tmp"
    mv "$tmp" "$ETC/secrets.toml"
}

restart() {
    systemctl restart approval-broker.service
    echo "Waiting for the bot to connect..."
    sleep 6
    systemctl --no-pager --lines=0 status approval-broker.service | head -n 3 || true
    journalctl -u approval-broker.service -n 8 --no-pager -o cat
}

if [ "${1:-}" = "--token" ]; then
    [ -f "$ETC/secrets.toml" ] || { echo "no secrets yet; run without --token" >&2; exit 1; }
    TOKEN="$(read_token)"
    TOTP="$("$PY" -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["totp_secret"])' "$ETC/secrets.toml")"
    write_secrets "$TOKEN" "$TOTP"
    restart
    exit 0
fi

echo "== Discord IDs (Discord: Settings > Advanced > Developer Mode, then right-click > Copy ID)"
read -rp "Approval channel ID: " CHANNEL
read -rp "Your Discord user ID: " USERID
[[ "$CHANNEL" =~ ^[0-9]{15,22}$ && "$USERID" =~ ^[0-9]{15,22}$ ]] || { echo "IDs are 15-22 digit numbers" >&2; exit 1; }

echo
echo "== Discord bot token"
TOKEN="$(read_token)"

echo
echo "== TOTP"
TOTP="$("$PY" -c 'from approval_broker.totp import generate_secret; print(generate_secret())')"
URI="$("$PY" -c 'import sys; from approval_broker.totp import provisioning_uri; print(provisioning_uri(sys.argv[1], "approval-broker"))' "$TOTP")"
echo "Scan this with your authenticator app:"
qrencode -t ansiutf8 "$URI"
echo "Or enter this secret manually: $TOTP"
echo
for attempt in 1 2 3; do
    read -rp "Code now shown in the app: " CODE
    if TOTP_SECRET="$TOTP" CODE="$CODE" "$PY" - <<'EOF'
import os, sys, time
from approval_broker.totp import decode_secret, totp
key, code, now = decode_secret(os.environ["TOTP_SECRET"]), os.environ["CODE"].strip(), time.time()
sys.exit(0 if any(totp(key, now + d * 30) == code for d in (-1, 0, 1)) else 1)
EOF
    then
        echo "Code matches."
        break
    fi
    echo "No match (check the phone's clock)."
    [ "$attempt" -eq 3 ] && { echo "Giving up; nothing was written." >&2; exit 1; }
done

echo
echo "== Writing $ETC/discord.toml and $ETC/secrets.toml"
install -d -m 0755 "$ETC"
printf 'channel_id = %s\napprover_user_ids = [%s]\n' "$CHANNEL" "$USERID" > "$ETC/discord.toml"
chmod 0644 "$ETC/discord.toml"
write_secrets "$TOKEN" "$TOTP"
# A new TOTP secret invalidates the old replay/lockout state.
rm -f /var/lib/approval-broker/totp_state.json
unset TOKEN TOTP URI

restart
echo
echo "If the log shows 'connected to Discord', setup is done."
echo "Run 'clear' so the QR code and secret are not left in your scrollback."
