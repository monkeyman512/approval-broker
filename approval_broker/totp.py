"""RFC 6238 TOTP verification with replay protection and failure lockout.

Implemented with the standard library only, so the component that guards
approvals has no third-party dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6


def generate_secret() -> str:
    """Return a new random base32 secret (160 bits, as RFC 4226 recommends)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def decode_secret(secret_b32: str) -> bytes:
    cleaned = secret_b32.replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    key = base64.b32decode(cleaned, casefold=True)
    if len(key) < 16:
        raise ValueError("TOTP secret is too short (need at least 128 bits)")
    return key


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest: str = "sha1") -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp(key: bytes, at: float, digits: int = DIGITS, digest: str = "sha1") -> str:
    return hotp(key, int(at) // STEP_SECONDS, digits, digest)


def provisioning_uri(secret_b32: str, label: str, issuer: str = "approval-broker") -> str:
    return (
        f"otpauth://totp/{quote(issuer)}:{quote(label)}"
        f"?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )


@dataclass
class VerifyResult:
    ok: bool
    reason: str = ""


class TotpGuard:
    """Verifies codes, refuses reuse, and locks out after repeated failures.

    State (last accepted time step, failure count, lockout) is persisted so a
    restart neither re-opens a replay window nor resets the lockout.
    """

    def __init__(
        self,
        secret_b32: str,
        state_path: Path | None,
        max_failures: int = 5,
        lockout_seconds: int = 900,
        window: int = 1,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = decode_secret(secret_b32)
        self._state_path = state_path
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._window = window
        self._clock = clock
        self.last_counter = -1
        self.failures = 0
        self.locked_until = 0.0
        self._load()

    def _load(self) -> None:
        if not self._state_path or not self._state_path.exists():
            return
        data = json.loads(self._state_path.read_text())
        self.last_counter = int(data.get("last_counter", -1))
        self.failures = int(data.get("failures", 0))
        self.locked_until = float(data.get("locked_until", 0.0))

    def _save(self) -> None:
        if not self._state_path:
            return
        tmp = self._state_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(
                {
                    "last_counter": self.last_counter,
                    "failures": self.failures,
                    "locked_until": self.locked_until,
                },
                f,
            )
        os.replace(tmp, self._state_path)

    def locked(self) -> bool:
        return self._clock() < self.locked_until

    def verify(self, code: str) -> VerifyResult:
        now = self._clock()
        if now < self.locked_until:
            return VerifyResult(False, f"locked out for {int(self.locked_until - now)}s after repeated bad codes")
        code = code.strip().replace(" ", "")
        matched = None
        if code.isdigit() and len(code) == DIGITS:
            current = int(now) // STEP_SECONDS
            for counter in range(current - self._window, current + self._window + 1):
                if hmac.compare_digest(hotp(self._key, counter), code):
                    matched = counter
                    break
        if matched is not None and matched <= self.last_counter:
            # Same (or older) code as one already used: treat as a failure.
            matched = None
            reason = "code already used; wait for the next one"
        else:
            reason = "invalid code"
        if matched is None:
            self.failures += 1
            if self.failures >= self._max_failures:
                self.locked_until = now + self._lockout_seconds
                self.failures = 0
                reason += f"; too many failures, locked for {self._lockout_seconds}s"
            self._save()
            return VerifyResult(False, reason)
        self.last_counter = matched
        self.failures = 0
        self._save()
        return VerifyResult(True)
