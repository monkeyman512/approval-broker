"""Run an approved command: no shell, clean environment, bounded time and output."""

from __future__ import annotations

import asyncio
import os
import signal
import time
from dataclasses import dataclass

from .commands import SAFE_PATH, CommandPlan


@dataclass
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    duration_s: float
    error: str = ""


def clean_env() -> dict[str, str]:
    return {
        "PATH": SAFE_PATH,
        "LANG": "C.UTF-8",
        "HOME": os.environ.get("HOME", "/"),
        "USER": os.environ.get("USER", ""),
    }


async def _read_capped(stream: asyncio.StreamReader, limit: int) -> tuple[bytes, bool]:
    buf = bytearray()
    truncated = False
    while chunk := await stream.read(65536):
        room = limit - len(buf)
        if room > 0:
            buf += chunk[:room]
        if len(chunk) > room:
            truncated = True
    return bytes(buf), truncated


async def run(plan: CommandPlan, output_limit: int) -> ExecResult:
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

    readers = asyncio.gather(
        _read_capped(proc.stdout, output_limit),
        _read_capped(proc.stderr, output_limit),
    )
    error = ""
    try:
        (out, out_t), (err, err_t) = await asyncio.wait_for(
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
            (out, out_t), (err, err_t) = await asyncio.wait_for(readers, timeout=5)
        except asyncio.TimeoutError:
            # A descendant left the process group and still holds the pipes.
            error += "; output unavailable (a child process kept the pipes open)"
            (out, out_t), (err, err_t) = (b"", False), (b"", False)
    return ExecResult(
        exit_code=proc.returncode,
        stdout=out.decode("utf-8", "replace"),
        stderr=err.decode("utf-8", "replace"),
        truncated=out_t or err_t,
        duration_s=round(time.monotonic() - start, 3),
        error=error,
    )
