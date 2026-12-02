import os
import tempfile
import unittest

from authora_helper.state import PIN_LOCK_MS, PinLocked, State, Throttled


class Clock:
    t = 1_000_000

    def __call__(self):
        return self.t


class StateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "state.json")
        self.clock = Clock()
        self.s = State(self.path, now=self.clock)

    def test_three_attempts_then_locked_then_allowed(self):
        self.assertEqual([self.s.reserve_pin_attempt() for _ in range(3)], [1, 2, 3])
        with self.assertRaises(PinLocked) as cm:
            self.s.reserve_pin_attempt()
        self.assertEqual(cm.exception.wait_ms, PIN_LOCK_MS)
        self.clock.t += PIN_LOCK_MS + 1
        self.assertEqual(self.s.reserve_pin_attempt(), 4)

    def test_future_lock_is_ignored(self):
        open(self.path, "w").write('{"pinFailures": 3, "pinLockedAt": %d}' % (self.clock.t + 3_600_000))
        self.assertEqual(self.s.pin_status()["lockedMs"], 0)

    def test_corrupt_state_gives_defaults(self):
        open(self.path, "w").write("{x")
        self.assertEqual(self.s.pin_status(), {"lockedMs": 0, "failures": 0})
        self.assertEqual(self.s.settings(), {"autoLockMinutes": 15, "clipboardClearSeconds": 30})

    def test_reset_and_release(self):
        self.s.reserve_pin_attempt(); self.s.reserve_pin_attempt(); self.s.reserve_pin_attempt()
        self.s.release_pin_attempt()
        self.assertEqual(self.s.pin_status(), {"lockedMs": 0, "failures": 2})
        self.s.reset_pin()
        self.assertEqual(self.s.pin_status()["failures"], 0)

    def test_password_throttle(self):
        for _ in range(3):
            self.s.check_password_throttle(); self.s.password_failed()
        with self.assertRaises(Throttled) as cm:
            self.s.check_password_throttle()
        self.assertEqual(cm.exception.wait_ms, 5000)
        self.clock.t += 5001
        self.s.check_password_throttle()
        self.s.password_ok()
        self.s.check_password_throttle()

    def _fail_passwords(self, n):
        for _ in range(n):
            self.clock.t += self.s.password_wait_ms() + 1
            self.s.check_password_throttle()
            self.s.password_failed()

    def test_password_failures_survive_a_restart(self):
        self._fail_passwords(5)
        restarted = State(self.path, now=self.clock)
        self.assertGreater(restarted.password_wait_ms(), 0)
        self.assertEqual(restarted.password_wait_ms(), self.s.password_wait_ms())

    def test_password_locked_for_an_hour_after_20_failures(self):
        from authora_helper.state import PW_HARD_LOCK_MS, PW_MAX_WAIT_MS
        self._fail_passwords(19)
        self.assertEqual(self.s.password_wait_ms(), PW_MAX_WAIT_MS)
        self._fail_passwords(1)
        self.assertEqual(self.s.password_wait_ms(), PW_HARD_LOCK_MS)
        self.assertEqual(PW_HARD_LOCK_MS, 3_600_000)
        self.clock.t += PW_HARD_LOCK_MS - 1000
        with self.assertRaises(Throttled):
            self.s.check_password_throttle()
        self.clock.t += 1001
        self.s.check_password_throttle()
        self.s.password_ok()
        self.assertEqual(self.s.password_wait_ms(), 0)

    def test_settings(self):
        self.s.set_setting("autoLockMinutes", 5)
        self.assertEqual(State(self.path, now=self.clock).settings()["autoLockMinutes"], 5)
        with self.assertRaises(ValueError):
            self.s.set_setting("autoLockMinutes", 7)

    def test_file_is_private(self):
        self.s.reserve_pin_attempt()
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
