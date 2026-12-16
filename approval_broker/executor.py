"""Run an approved command: no shell, clean environment, bounded time and output.

The requester gets up to `output_limit` bytes of each stream inline. With a spool folder, each stream is also written
there in full (up to `spool_limit` bytes), so the rest can be fetched later without running anything again."""

from __future__ import annotations

import asyncio
import hashlib
import os
import signal
import time
from dataclasses import dataclass
from pathlib import Path

from .commands import SAFE_PATH, CommandPlan


@dataclass
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    duration_s: float
    error: str = ""
    stdout_bytes: int = 0  # what the command wrote, in full (the inline text may be shorter)
    stderr_bytes: int = 0
    spooled: bool = False  # the full streams are in the broker's output spool (fetch them by ID)
    spool_error: str = ""  # the spooled copy is incomplete (a full disk): the command's result is unaffected


def clean_env() -> dict[str, str]:
    return {
        "PATH": SAFE_PATH,
        "LANG": "C.UTF-8",
        "HOME": os.environ.get("HOME", "/"),
        "USER": os.environ.get("USER", ""),
    }


class _Sink:
    """One stream's spool file: the first `limit` bytes, with their sha256. Never raises: a full or broken disk
    only loses the spooled copy (noted), never the command's result."""

    def __init__(self, path: Path | None, limit: int) -> None:
        self.path, self.limit, self.kept, self.error = path, limit, 0, ""
        self.sha = hashlib.sha256()
        self.fd: int | None = None
        if path is not None:
            try:
                self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except OSError as e:
                self.error = f"spool: {e.strerror}"

    def write(self, chunk: bytes) -> None:
        if self.fd is None or self.kept >= self.limit:
            return
        part = chunk[: self.limit - self.kept]
        try:
            view = memoryview(part)
            while view:
                view = view[os.write(self.fd, view):]
        except OSError as e:
            self.error = f"spool: {e.strerror}"
            self.close()
            return
        self.sha.update(part)
        self.kept += len(part)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


async def _read_capped(stream: asyncio.StreamReader, limit: int, sink: _Sink | None = None) -> tuple[bytes, bool, int]:
    """(the first `limit` bytes, whether there was more, every byte's count); the whole stream goes to `sink`."""
    buf = bytearray()
    truncated = False
    total = 0
    while chunk := await stream.read(65536):
        total += len(chunk)
        if sink is not None:
            sink.write(chunk)
        room = limit - len(buf)
        if room > 0:
            buf += chunk[:room]
        if len(chunk) > room:
            truncated = True
    return bytes(buf), truncated, total


async def run(plan: CommandPlan, output_limit: int, spool: Path | None = None, spool_limit: int = 0) -> ExecResult:
    """Run the plan. With `spool` (an existing, private folder), stdout and stderr are also saved there in full,
    up to `spool_limit` bytes each, as files `stdout` and `stderr`."""
    start = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *plan.exec_argv,
            cwd=plan.cwd,
            env=clean_env(),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as e:
        return ExecResult(None, "", "", False, 0.0, f"failed to start: {e}")

    sinks = [_Sink(spool / name if spool is not None else None, spool_limit) for name in ("stdout", "stderr")]
    readers = asyncio.gather(
        _read_capped(proc.stdout, output_limit, sinks[0]),
        _read_capped(proc.stderr, output_limit, sinks[1]),
    )
    error = ""
    try:
        (out, out_t, out_n), (err, err_t, err_n) = await asyncio.wait_for(
            asyncio.shield(readers), timeout=plan.timeout_seconds
        )
        await proc.wait()
    except asyncio.TimeoutError:
        error = f"timed out after {plan.timeout_seconds}s; process group killed"
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await proc.wait()
        try:
            (out, out_t, out_n), (err, err_t, err_n) = await asyncio.wait_for(readers, timeout=5)
        except asyncio.TimeoutError:
            # A descendant left the process group and still holds the pipes.
            error += "; output unavailable (a child process kept the pipes open)"
            (out, out_t, out_n), (err, err_t, err_n) = (b"", False, 0), (b"", False, 0)
    for sink in sinks:
        sink.close()
    spool_errors = sorted({s.error for s in sinks if s.error})
    return ExecResult(
        exit_code=proc.returncode,
        stdout=out.decode("utf-8", "replace"),
        stderr=err.decode("utf-8", "replace"),
        truncated=out_t or err_t,
        duration_s=round(time.monotonic() - start, 3),
        error=error,
        stdout_bytes=out_n,
        stderr_bytes=err_n,
        spooled=spool is not None and (out_t or err_t),
        spool_error=", ".join(spool_errors),
    )
