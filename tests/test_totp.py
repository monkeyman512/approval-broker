import tempfile
import unittest
from pathlib import Path

from approval_broker.totp import TotpGuard, decode_secret, generate_secret, hotp, totp

from .helpers import SECRET

KEY = b"12345678901234567890"


class TotpTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, expected in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                            (1234567890, "89005924"), (2000000000, "69279037")]:
            self.assertEqual(totp(KEY, t, digits=8), expected)

    def test_rfc4226_vectors(self):
        self.assertEqual([hotp(KEY, i) for i in range(3)], ["755224", "287082", "359152"])

    def test_secret_round_trip(self):
        self.assertEqual(decode_secret(SECRET), KEY)
        self.assertEqual(len(decode_secret(generate_secret())), 20)
        with self.assertRaises(ValueError):
            decode_secret("GEZDGNBV")

    def _guard(self, now, **kw):
        state = Path(tempfile.mkdtemp()) / "state.json"
        clock = [now]
        return TotpGuard(SECRET, state, clock=lambda: clock[0], **kw), clock, state

    def test_accepts_current_and_adjacent_steps(self):
        g, clock, _ = self._guard(1_000_000)
        self.assertTrue(g.verify(totp(KEY, 1_000_000 - 30)).ok)
        self.assertTrue(g.verify(totp(KEY, 1_000_000 + 30)).ok)
        self.assertFalse(g.verify(totp(KEY, 1_000_000 + 90)).ok)

    def test_replay_rejected_and_persisted(self):
        g, clock, state = self._guard(1_000_000)
        code = totp(KEY, 1_000_000)
        self.assertTrue(g.verify(code).ok)
        r = g.verify(code)
        self.assertFalse(r.ok)
        self.assertIn("already used", r.reason)
        g2 = TotpGuard(SECRET, state, clock=lambda: clock[0])
        self.assertFalse(g2.verify(code).ok)
        # An older code in the window is also refused once a newer one is used.
        self.assertFalse(g2.verify(totp(KEY, 1_000_000 - 30)).ok)

    def test_lockout(self):
        g, clock, state = self._guard(1_000_000, max_failures=3, lockout_seconds=600)
        for _ in range(3):
            self.assertFalse(g.verify("000000").ok)
        self.assertTrue(g.locked())
        r = g.verify(totp(KEY, clock[0]))
        self.assertFalse(r.ok)
        self.assertIn("locked", r.reason)
        # Lockout survives a restart.
        self.assertTrue(TotpGuard(SECRET, state, clock=lambda: clock[0]).locked())
        clock[0] += 601
        self.assertTrue(g.verify(totp(KEY, clock[0])).ok)

    def test_malformed_codes(self):
        g, _, _ = self._guard(1_000_000)
        for bad in ["", "12345", "1234567", "abcdef"]:
            self.assertFalse(g.verify(bad).ok)


if __name__ == "__main__":
    unittest.main()
