"""Append-only JSON-lines audit log, owned by the broker user."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path: Path | None) -> None:
        self._path = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            os.close(fd)

    def write(self, event: str, **fields) -> None:
        if not self._path:
            return
        record = {"ts": time.time(), "event": event, **fields}
        line = json.dumps(record, default=str, sort_keys=True) + "\n"
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)
