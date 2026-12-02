"""Persistent attempt counters and settings (state.json). Every update is a locked read-modify-write."""
import fcntl
import json
import os
import time
from contextlib import contextmanager

PIN_LOCK_MS = 60_000
PIN_FAILS_PER_LOCK = 3
PIN_MAX_FAILS = 9
PW_FREE = 3
PW_MAX_WAIT_MS = 300_000
PW_HARD_LOCK_AFTER = 20        # consecutive wrong master passwords...
PW_HARD_LOCK_MS = 3_600_000    # ...lock password attempts for an hour (after each further failure too)
SETTINGS = {"autoLockMinutes": (1, 5, 15, 30, 60, 0), "clipboardClearSeconds": (15, 30, 60, 0)}
DEFAULTS = {"autoLockMinutes": 15, "clipboardClearSeconds": 30}


class PinLocked(Exception):
    def __init__(self, wait_ms: int):
        super().__init__(f"PIN locked. Try again in {-(-wait_ms // 1000)}s")
        self.wait_ms = wait_ms


class Throttled(Exception):
    def __init__(self, wait_ms: int):
        super().__init__(f"Too many attempts. Try again in {-(-wait_ms // 1000)}s")
        self.wait_ms = wait_ms


def _now_ms() -> int:
    return int(time.time() * 1000)


def _remaining(at: int, dur: int, now: int) -> int:
    """Time left in a window that started at `at`. A start in the future (clock moved back) counts as over."""
    since = now - at
    return dur - since if at > 0 and 0 <= since < dur else 0


class State:
    def __init__(self, path: str, now=_now_ms):
        self.path = path
        self.now = now

    # ---- storage ----
    def _read(self) -> dict:
        try:
            with open(self.path) as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    @contextmanager
    def _update(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        with open(self.path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            d = self._read()
            yield d
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(d, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)

    @staticmethod
    def _int(d, k) -> int:
        v = d.get(k, 0)
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0

    # ---- settings ----
    def settings(self) -> dict:
        d = self._read().get("settings")
        d = d if isinstance(d, dict) else {}
        return {k: d[k] if d.get(k) in allowed else DEFAULTS[k] for k, allowed in SETTINGS.items()}

    def set_setting(self, key: str, value) -> None:
        if key not in SETTINGS or value not in SETTINGS[key] or isinstance(value, bool):
            raise ValueError("bad setting")
        with self._update() as d:
            s = d.get("settings") if isinstance(d.get("settings"), dict) else {}
            s[key] = value
            d["settings"] = s

    # ---- PIN attempts ----
    def _pin_locked_ms(self, d) -> int:
        return _remaining(self._int(d, "pinLockedAt"), PIN_LOCK_MS, self.now())

    def pin_status(self) -> dict:
        d = self._read()
        return {"lockedMs": self._pin_locked_ms(d), "failures": self._int(d, "pinFailures")}

    def reserve_pin_attempt(self) -> int:
        """Count an attempt *before* the PIN is checked; every 3rd starts a 1-minute lock."""
        with self._update() as d:
            wait = self._pin_locked_ms(d)
            if wait > 0:
                raise PinLocked(wait)
            n = self._int(d, "pinFailures") + 1
            d["pinFailures"] = n
            d["pinLockedAt"] = self.now() if n % PIN_FAILS_PER_LOCK == 0 and n < PIN_MAX_FAILS else 0
            return n

    def release_pin_attempt(self) -> None:
        with self._update() as d:
            n = max(0, self._int(d, "pinFailures") - 1)
            d["pinFailures"] = n
            if n % PIN_FAILS_PER_LOCK:
                d["pinLockedAt"] = 0

    def reset_pin(self) -> None:
        with self._update() as d:
            d["pinFailures"] = 0
            d["pinLockedAt"] = 0

    # ---- master password throttle: 3 free, then 5 s doubling to 5 min; 1 hour from the 20th failure on.
    # Counted in state.json, so restarting the helper (or logging out) never resets it. ----
    def _pw_wait(self, d) -> int:
        n = self._int(d, "pwFailures")
        if n < PW_FREE:
            return 0
        dur = PW_HARD_LOCK_MS if n >= PW_HARD_LOCK_AFTER else min(5000 * 2 ** min(n - PW_FREE, 16), PW_MAX_WAIT_MS)
        return _remaining(self._int(d, "pwFailedAt"), dur, self.now())

    def password_wait_ms(self) -> int:
        return self._pw_wait(self._read())

    def check_password_throttle(self) -> None:
        wait = self.password_wait_ms()
        if wait > 0:
            raise Throttled(wait)

    def password_failed(self) -> None:
        with self._update() as d:
            d["pwFailures"] = self._int(d, "pwFailures") + 1
            d["pwFailedAt"] = self.now()

    def password_ok(self) -> None:
        with self._update() as d:
            d["pwFailures"] = 0
            d["pwFailedAt"] = 0
