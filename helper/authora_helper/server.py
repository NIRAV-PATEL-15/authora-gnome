"""JSON-lines server on stdin/stdout. One request per line, answered in order:
  -> {"id": 1, "op": "status"}
  <- {"id": 1, "ok": true, "result": {...}}  |  {"id": 1, "ok": false, "error": {"code": ..., "message": ...}}
stdout carries protocol lines only. Nothing secret is ever logged."""
import base64
import binascii
import json
import os
import stat
import sys
import time

from .crypto import FAST_KDF, WrongPasswordError
from .importers import BadBackup, UnsupportedEncrypted, dedupe, import_any
from .keyring import KeyringError, MemoryPepperStore, SecretPepperStore
from .otp import code_period, generate_code, is_counter_based, new_entry, remaining_seconds, validate_secret
from .qr import QrDecoderMissing, decode_png
from .state import PinLocked, State, Throttled
from .vault import PinUnavailable, Vault, VaultDamaged, VaultLocked, WrongPin

SECRET_FIELDS = {"password", "pin", "old", "new", "entry", "text", "pngBase64"}
MAX_FILE = 2_000_000
MAX_ENTRIES = 1000  # keeps every `list` reply and the shell's account list a sane size


RULE_ERRORS = {
    "password_rules": ("password_rules", "Password doesn't meet the rules"),
    "password_common": ("password_rules", "That password is too common"),
    "password_pin": ("password_rules", "Your master password can't contain your PIN"),
    "pin_format": ("pin_format", "PIN must be 6 digits"),
    "weak_pin": ("weak_pin", "Too easy to guess"),
    "exists": ("bad_request", "A vault already exists"),
}


class Fail(Exception):
    def __init__(self, code, message, **extra):
        super().__init__(message)
        self.code, self.extra = code, extra


def _str(args, key, required=True, max_len=4096):
    v = args.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or len(v) > max_len:
        raise Fail("bad_request", f"'{key}' must be a string")
    return v


def _read_backup(path) -> bytes:
    """A regular file of at most MAX_FILE bytes. Non-blocking open and an fstat check, so a FIFO, a device
    or a symlink to /dev/zero is refused instead of hanging the helper or filling its memory."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise Fail("bad_request", "Couldn't open that file") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Fail("bad_request", "That isn't a regular file")
        chunks, size = [], 0
        while size <= MAX_FILE:
            chunk = os.read(fd, MAX_FILE + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    finally:
        os.close(fd)
    if size > MAX_FILE:
        raise Fail("bad_request", "That file is too large to be a backup")
    return b"".join(chunks)


def now_ms():
    return int(time.time() * 1000)


class Server:
    def __init__(self, vault: Vault):
        self.v = vault

    # ---- views ----
    def _entry_view(self, e, now):
        try:
            code = generate_code(e, now)
        except ValueError:
            code = ""
        cb = is_counter_based(e.type)
        return {"id": e.id, "issuer": e.issuer, "account": e.account, "type": e.type, "digits": e.digits,
                "period": code_period(e), "counterBased": cb, "pinned": e.pinned, "code": code,
                "remaining": None if cb else remaining_seconds(code_period(e), now)}

    def _add(self, entries, failed=0):
        existing = self.v.entries()
        added, dup = dedupe(existing, entries)
        if len(existing) + len(added) > MAX_ENTRIES:
            raise Fail("too_many", f"A vault can hold at most {MAX_ENTRIES} accounts")
        if added:
            self.v.add(*added)
        return {"added": len(added), "duplicates": dup, "failed": failed}

    # ---- ops ----
    def op_status(self, a):
        exists = self.v.exists()
        st = self.v.state.pin_status()
        return {"state": "setup" if not exists else "unlocked" if self.v.is_unlocked else "locked",
                "pin": {"available": exists and self.v.has_pin(), "configured": exists and self.v.has_pin_slot(),
                        **st},
                "passwordWaitMs": self.v.state.password_wait_ms()}

    def op_setup(self, a):
        self.v.setup(_str(a, "password", max_len=1024), _str(a, "pin", max_len=16))
        return {}

    def op_unlockPin(self, a):
        self.v.unlock_pin(_str(a, "pin", max_len=16))
        return {}

    def op_unlockPassword(self, a):
        self.v.unlock_password(_str(a, "password", max_len=1024))
        return {"pinAvailable": self.v.has_pin()}  # False: offer to set a (new) PIN

    def op_lock(self, a):
        self.v.lock()
        return {}

    def op_list(self, a):
        now = now_ms()
        return {"entries": [self._entry_view(e, now) for e in self.v.entries()], "now": now}

    def _find(self, eid):
        for e in self.v.entries():
            if e.id == eid:
                return e
        raise KeyError(eid)

    def op_copy(self, a):
        e = self._find(_str(a, "entryId", max_len=64))
        return {"code": generate_code(e, now_ms())}

    def op_addManual(self, a):
        p = a.get("entry")
        if not isinstance(p, dict):
            raise Fail("bad_request", "'entry' must be an object")
        e = new_entry(**{k: p.get(k) for k in ("issuer", "account", "secret", "type", "algorithm", "digits", "period", "counter")})
        try:
            validate_secret(e)
        except ValueError:
            raise Fail("bad_request", "That secret key isn't valid") from None
        return self._add([e])

    @staticmethod
    def _import(text, password, what):
        """import_any with fixed, readable errors: a malformed file never surfaces Python exception text."""
        try:
            return import_any(text, password)
        except BadBackup as e:
            raise Fail("bad_request", str(e)) from None
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError, KeyError):
            raise Fail("bad_request", f"That {what} isn't something Authora can read") from None

    def _add_text(self, text):
        r = self._import(text, None, "text")
        if r.needs_password:
            raise Fail("needs_password", "This backup is encrypted")
        if not r.entries and not r.failed:
            raise Fail("bad_request", "No accounts found in that text")
        return self._add(r.entries, r.failed)

    def op_addUri(self, a):
        return self._add_text(_str(a, "text", max_len=MAX_FILE))

    def op_addQr(self, a):
        try:
            png = base64.b64decode(_str(a, "pngBase64", max_len=20_000_000), validate=True)
        except binascii.Error:
            raise Fail("bad_request", "Bad image data") from None
        self.v.entries()  # must be unlocked before doing any work
        try:
            text = decode_png(png)
        except QrDecoderMissing as e:
            raise Fail("qr_unavailable", str(e)) from None
        if not text:
            raise Fail("no_qr", "No QR code found in that image")
        return self._add_text(text)

    def op_update(self, a):
        self.v.update(_str(a, "entryId", max_len=64), _str(a, "issuer", max_len=128), _str(a, "account", max_len=256))
        return {}

    def op_delete(self, a):
        self.v.delete(_str(a, "entryId", max_len=64))
        return {}

    def op_next(self, a):
        self.v.next_counter(_str(a, "entryId", max_len=64))
        return {}

    def op_setPin(self, a):
        self.v.set_pin(_str(a, "pin", max_len=16))
        return {}

    def op_changePassword(self, a):
        self.v.change_password(_str(a, "old", max_len=1024), _str(a, "new", max_len=1024))
        return {}

    def op_export(self, a):
        path = _str(a, "path")
        if os.path.isdir(path):
            raise Fail("bad_request", "That's a folder. Choose a file name to save the backup as.")
        data = self.v.export_backup(_str(a, "password", max_len=1024))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(data + "\n")
            os.chmod(path, 0o600)
        except OSError:
            raise Fail("bad_request", "Couldn't save the backup there. Choose a folder you can write to.") from None
        return {"path": path}

    def op_import(self, a):
        path = _str(a, "path")
        password = _str(a, "password", required=False, max_len=1024)
        self.v.entries()
        r = self._import(_read_backup(path).decode("utf-8", errors="replace"), password, "file")
        if r.needs_password:
            raise Fail("needs_password", "This backup is encrypted")
        if not r.entries and not r.failed:
            raise Fail("bad_request", "No accounts found in that file")
        return self._add(r.entries, r.failed)

    def op_getSettings(self, a):
        return self.v.state.settings()

    def op_setSetting(self, a):
        try:
            self.v.state.set_setting(_str(a, "key", max_len=64), a.get("value"))
        except ValueError:
            raise Fail("bad_request", "Unsupported setting") from None
        return self.v.state.settings()

    # ---- dispatch ----
    def handle(self, line: str) -> dict:
        try:
            req = json.loads(line)
        except (ValueError, RecursionError):
            return {"id": None, "ok": False, "error": {"code": "bad_request", "message": "Not JSON"}}
        rid = req.get("id") if isinstance(req, dict) else None
        if not isinstance(req, dict) or not isinstance(rid, int) or not isinstance(req.get("op"), str):
            return {"id": rid, "ok": False, "error": {"code": "bad_request", "message": "Need an integer id and an op"}}
        fn = getattr(self, "op_" + req["op"], None)
        if fn is None:
            return {"id": rid, "ok": False, "error": {"code": "unknown_op", "message": f"Unknown op {req['op']}"}}
        try:
            return {"id": rid, "ok": True, "result": fn(req)}
        except Exception as e:  # noqa: BLE001 — every failure becomes an error reply
            return {"id": rid, "ok": False, "error": self._error(e, req)}

    @staticmethod
    def _error(e, req) -> dict:
        if isinstance(e, Fail):
            return {"code": e.code, "message": str(e), **e.extra}
        if isinstance(e, WrongPin):
            return {"code": "wrong_pin", "message": str(e), "triesBeforeLock": e.tries_before_lock,
                    "failures": e.failures, "erased": e.erased}
        if isinstance(e, PinLocked):
            return {"code": "pin_locked", "message": str(e), "waitMs": e.wait_ms}
        if isinstance(e, Throttled):
            return {"code": "throttled", "message": str(e), "waitMs": e.wait_ms}
        if isinstance(e, PinUnavailable):
            return {"code": "pin_unavailable", "message": str(e)}
        if isinstance(e, WrongPasswordError):
            return {"code": "wrong_password", "message": "Wrong password"}
        if isinstance(e, VaultDamaged):
            return {"code": "vault_damaged", "message": str(e)}
        if isinstance(e, VaultLocked):
            return {"code": "locked", "message": str(e)}
        if isinstance(e, UnsupportedEncrypted):
            return {"code": "unsupported_encrypted", "message": str(e)}
        if isinstance(e, KeyringError):
            return {"code": "keyring", "message": str(e)}
        if isinstance(e, KeyError):
            return {"code": "not_found", "message": "Account not found"}
        if isinstance(e, ValueError) and str(e) in RULE_ERRORS:
            return dict(zip(("code", "message"), RULE_ERRORS[str(e)]))
        if isinstance(e, OSError) and SECRET_FIELDS & set(req):
            return {"code": "io", "message": "Couldn't read or write Authora's data files. "
                                             "Check free disk space and the permissions of ~/.local/share/authora-gnome."}
        if isinstance(e, (ValueError, OSError)) and not (SECRET_FIELDS & set(req)):
            return {"code": "bad_request", "message": str(e)}
        sys.stderr.write(f"authora-helper: {type(e).__name__} in {req.get('op')}\n")
        return {"code": "internal", "message": "Something went wrong"}


class DataDirError(Exception):
    """The data directory isn't safe to keep the vault in."""


def _private_dir(path: str) -> None:
    """Create the data directory 0700, or check an existing one: a real directory (not a symlink) owned by us,
    tightened to 0700 if group/other can reach it."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise DataDirError(f"Refusing to use {path}: it must be a real directory (not a symlink) owned by you")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(path, 0o700)


def build_vault() -> Vault:
    data = os.environ.get("AUTHORA_DATA_DIR") or os.path.join(
        os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "authora-gnome")
    _private_dir(data)
    # Test knobs only count when AUTHORA_TESTING=1 is set too, so a stray variable in the session
    # can't quietly weaken a real vault (fast KDF) or keep the PIN key out of the keyring.
    testing = os.environ.get("AUTHORA_TESTING") == "1"
    pepper = MemoryPepperStore() if testing and os.environ.get("AUTHORA_MEMORY_KEYRING") == "1" else SecretPepperStore()
    cost = FAST_KDF if testing and os.environ.get("AUTHORA_FAST_KDF") == "1" else None
    return Vault(data, pepper, State(os.path.join(data, "state.json")), cost=cost)


class Refusing:
    """Stands in for the server when the vault can't be opened safely: every request gets the reason."""

    def __init__(self, error: Exception):
        self.error = {"code": "data_dir", "message": str(error)}

    def handle(self, line: str) -> dict:
        try:
            req = json.loads(line)
        except (ValueError, RecursionError):
            req = None
        rid = req.get("id") if isinstance(req, dict) and isinstance(req.get("id"), int) else None
        return {"id": rid, "ok": False, "error": self.error}


def main():
    os.umask(0o077)
    try:
        server = Server(build_vault())
    except DataDirError as e:
        sys.stderr.write(f"authora-helper: {e}\n")
        server = Refusing(e)
    for raw in sys.stdin.buffer:
        line = raw.decode("utf-8", errors="replace")
        if not line.strip():
            continue
        try:
            reply = server.handle(line)
        except Exception:  # noqa: BLE001 — never die on one bad request
            reply = {"id": None, "ok": False, "error": {"code": "internal", "message": "Something went wrong"}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
