import tempfile
import textwrap
from pathlib import Path

from approval_broker.config import load_config

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"

BASE = """
state_dir = "{state}"
[server]
listen_host = "127.0.0.1"
listen_port = 8787
[discord]
channel_id = 42
approver_user_ids = [1001]
[policy]
request_ttl_seconds = 600
max_pending = 2
max_requests_per_hour = 5
totp_max_failures = 3
totp_lockout_seconds = 900
output_limit_bytes = 1024
untrusted_paths = ["/home/agent", "{untrusted}"]
{policy}
[raw]
enabled = {raw}
cwd = "/"
timeout_seconds = 5
[actions.echo]
description = "Echo a word"
argv = ["echo", "hello", "{{word}}"]
timeout_seconds = 5
revert = "none"
[actions.echo.params.word]
pattern = "^[a-z]+$"
[actions.sleep]
description = "Sleep"
argv = ["sleep", "{{seconds}}"]
timeout_seconds = 1
revert = "none"
[actions.sleep.params.seconds]
pattern = "^[0-9]+$"
"""


def make_config(raw: bool = True, extra: str = "", policy: str = ""):
    tmp = Path(tempfile.mkdtemp(prefix="ab-test-"))
    untrusted = tmp / "untrusted"
    untrusted.mkdir()
    path = tmp / "config.toml"
    path.write_text(textwrap.dedent(BASE).format(state=tmp / "state", untrusted=untrusted, raw=str(raw).lower(), policy=policy) + extra)
    return load_config(path, load_secrets_file=False), tmp
