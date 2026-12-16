"""Output spool: the full output of a request or flow step, kept on disk for a while.

The requester gets the first `output_limit_bytes` of each stream inline, as before. When a command wrote more, the
whole of each stream (up to `output_spool_bytes`) stays here, so the requester can fetch the rest later without
running anything again. Only the caller that asked can read it back. Old entries are deleted after
`output_spool_days`, and the oldest first once the spool is over `output_spool_total_bytes`.

Layout: <state_dir>/output/<key>/{meta.json, stdout, stderr}, folders 0700 and files 0600, owned by the broker user.
Keys: a request ID, "<flow ID>.s.<step ID>" for a flow step, "<flow ID>.f.<step ID>" for a failure-path step.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import time
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

KEY_RE = re.compile(r"^[0-9a-f]{12}(\.[sf]\.[a-z0-9][a-z0-9_-]{0,95})?$")
STREAMS = ("stdout", "stderr")
PRUNE_INTERVAL_SECONDS = 3600


class NotFound(Exception):
    """No such spooled output, or not the caller's (the two are not told apart)."""


def key_for(owner_id: str, step: str = "", failure: bool = False) -> str:
    return f"{owner_id}.{'f' if failure else 's'}.{step}" if step else owner_id


class Spool:
    def __init__(self, root: Path, limit: int, days: int, total: int, clock: Callable[[], float] = time.time) -> None:
        self.root, self.limit, self.days, self.total, self.clock = root, limit, days, total, clock
        self._last_prune = 0.0

    @property
    def enabled(self) -> bool:
        return self.limit > 0

    def _dir(self, key: str) -> Path:
        if not KEY_RE.fullmatch(key):
            raise NotFound(key)
        return self.root / key

    def open(self, key: str, caller: str) -> Path | None:
        """A new, empty folder for one command's streams; None when spooling is off or the folder can't be made
        (the command then runs as before, with its inline output only)."""
        if not self.enabled:
            return None
        try:
            folder = self._dir(key)
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            folder.mkdir(mode=0o700)
            fd = os.open(folder / "meta.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"key": key, "caller": caller, "created": self.clock()}, f)
            return folder
        except (OSError, NotFound) as e:
            log.warning("output spool: can't keep the output of %s: %s", key, e)
            return None

    def settle(self, key: str, kept: bool) -> None:
        """After the command: keep the folder only if there is more than the inline part."""
        if kept:
            return
        try:
            shutil.rmtree(self._dir(key), ignore_errors=True)
        except NotFound:
            pass

    def read(self, key: str, stream: str, caller: str, offset: int, length: int) -> tuple[bytes, int]:
        """(up to `length` bytes from `offset`, the stream's size). NotFound for anything not the caller's."""
        if stream not in STREAMS or offset < 0 or length < 0:
            raise NotFound(key)
        folder = self._dir(key)
        try:
            meta = json.loads((folder / "meta.json").read_text())
        except (OSError, ValueError) as e:
            raise NotFound(key) from e
        if not isinstance(meta, dict) or meta.get("caller", "") != caller:
            raise NotFound(key)
        try:
            fd = os.open(folder / stream, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return b"", 0
        except OSError as e:
            raise NotFound(key) from e
        with os.fdopen(fd, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            f.seek(offset)
            return f.read(length), size

    def prune(self, force: bool = False) -> int:
        """Delete entries older than `days`, then the oldest until the spool fits in `total`. At most once an
        hour unless forced. Returns how many entries were deleted."""
        now = self.clock()
        if not force and now - self._last_prune < PRUNE_INTERVAL_SECONDS:
            return 0
        self._last_prune = now
        try:
            entries = []
            for folder in self.root.iterdir():
                if folder.is_symlink() or not folder.is_dir():
                    continue
                st = folder.stat()
                size = sum(p.stat().st_size for p in folder.iterdir() if p.is_file() and not p.is_symlink())
                entries.append((st.st_mtime, size, folder))
        except FileNotFoundError:
            return 0
        except OSError as e:
            log.warning("output spool: can't list %s: %s", self.root, e)
            return 0
        entries.sort()
        removed = 0
        used = sum(size for _, size, _ in entries)
        for mtime, size, folder in entries:
            if now - mtime > self.days * 86400 or used > self.total:
                shutil.rmtree(folder, ignore_errors=True)
                used -= size
                removed += 1
        return removed
