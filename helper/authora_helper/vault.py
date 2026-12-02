"""The vault: entries encrypted with a random DEK; the DEK is wrapped twice —
by the master password and by (PIN ‖ pepper).

The 32-byte PIN pepper is never stored on disk in the clear: it lives inside the encrypted data (only the DEK reveals
it) and, for the current login session only, in the keyring's in-memory session collection. After a reboot or logout
the PIN can't be used until the master password has been entered once, so a stolen disk can only be attacked through
the master password."""
import base64
import binascii
import json
import os
import sys
import time

from .keyring import KeyringError
from .crypto import (DEFAULT_KDF, WrongPasswordError, decrypt, derive_key, encrypt, is_box, is_kdf, new_kdf,
                     password_bytes, seal)
from .otp import Entry
from .rules import is_pin_format, is_weak_pin, password_problems
from .state import PIN_FAILS_PER_LOCK, PIN_MAX_FAILS, State


class VaultLocked(Exception):
    def __init__(self):
        super().__init__("Vault is locked")


class VaultDamaged(Exception):
    def __init__(self):
        super().__init__("Your vault file is damaged and its backup copy couldn't be read either. "
                         "Restore vault.json from a backup, or import an exported backup into a new vault.")


class PinUnavailable(Exception):
    def __init__(self):
        super().__init__("PIN unlock is unavailable. Use your master password.")


class WrongPin(Exception):
    def __init__(self, tries_before_lock: int, failures: int, erased: bool):
        super().__init__("Too many wrong PINs. PIN erased. Unlock with your master password." if erased else "Wrong PIN")
        self.tries_before_lock = tries_before_lock
        self.failures = failures
        self.erased = erased


def _pepper(v):
    try:
        b = base64.b64decode(v, validate=True) if isinstance(v, str) else b""
    except (binascii.Error, ValueError):
        return None
    return b if len(b) == 32 else None


def _now_ms():
    return int(time.time() * 1000)


class Vault:
    def __init__(self, directory: str, pepper, state: State, cost=None, now=_now_ms):
        self.dir = directory
        self.path = os.path.join(directory, "vault.json")
        self.bak = self.path + ".bak"
        self.pepper = pepper
        self.state = state
        self.cost = cost or DEFAULT_KDF
        self.now = now
        self._dek = None
        self._entries = None
        self._pin_pepper = None

    # ---------- file ----------
    def exists(self) -> bool:
        return os.path.exists(self.path) or os.path.exists(self.bak)

    @property
    def is_unlocked(self) -> bool:
        return self._dek is not None

    @staticmethod
    def _valid(doc) -> bool:
        if not (isinstance(doc, dict) and doc.get("v") == 1 and is_box(doc.get("data"))):
            return False
        m, p = doc.get("master"), doc.get("pin")
        return (isinstance(m, dict) and is_kdf(m.get("kdf")) and is_box(m)
                and (p is None or (isinstance(p, dict) and is_kdf(p.get("kdf")) and is_box(p))))

    def _parse(self, path):
        with open(path) as f:
            doc = json.load(f)
        if not self._valid(doc):
            raise ValueError("Vault file is not recognised")
        return doc

    def _read(self) -> dict:
        try:
            return self._parse(self.path)
        except (OSError, ValueError):
            pass
        try:
            return self._parse(self.bak)
        except (OSError, ValueError):
            raise VaultDamaged() from None

    def _write(self, doc: dict):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(self.path):
            try:
                self._parse(self.path)
                os.replace(self.path, self.bak)  # keep the previous good version
            except (OSError, ValueError):
                pass
        os.replace(tmp, self.path)
        try:
            dfd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    # ---------- slots ----------
    def _wrap(self, secret: bytes, dek: bytes) -> dict:
        kdf = new_kdf(self.cost)
        return {"kdf": kdf, **encrypt(dek, derive_key(secret, kdf))}

    @staticmethod
    def _unwrap(slot: dict, secret: bytes) -> bytes:
        return decrypt(slot, derive_key(secret, slot["kdf"]))

    def _publish_pepper(self, pepper: bytes, strict=False) -> None:
        """Hand the pepper to the session keyring so the PIN works for the rest of this login session."""
        try:
            self.pepper.set(pepper)
        except KeyringError:
            if strict:
                raise
            sys.stderr.write("authora-helper: session keyring unavailable; PIN unlock off for this session\n")

    @staticmethod
    def _check_password(password, pin=None):
        problems = password_problems(password, pin)
        if "pin" in problems:
            raise ValueError("password_pin")
        if problems == ["common"]:
            raise ValueError("password_common")
        if problems:
            raise ValueError("password_rules")

    @staticmethod
    def _check_pin(pin):
        if not is_pin_format(pin):
            raise ValueError("pin_format")
        if is_weak_pin(pin):
            raise ValueError("weak_pin")

    # ---------- lifecycle ----------
    def setup(self, password: str, pin: str) -> None:
        if self.exists():
            raise ValueError("exists")
        self._check_pin(pin)
        self._check_password(password, pin)
        dek, pepper = os.urandom(32), os.urandom(32)
        doc = {"v": 1, "master": self._wrap(password_bytes(password), dek), "pin": self._wrap(pin.encode() + pepper, dek)}
        self._dek, self._entries, self._pin_pepper = dek, [], pepper
        doc["data"] = self._seal_data()
        self._write(doc)
        self.state.reset_pin()
        self._publish_pepper(pepper)  # after the vault is on disk

    def has_pin_slot(self) -> bool:
        """A PIN is set up (it may still need one master-password unlock this login session)."""
        try:
            return self._read().get("pin") is not None
        except (OSError, ValueError, VaultDamaged):
            return False

    def has_pin(self) -> bool:
        try:
            doc = self._read()
        except (OSError, ValueError, VaultDamaged):
            return False
        return doc.get("pin") is not None and self.pepper.get() is not None

    def _open(self, doc: dict, dek: bytes):
        data = json.loads(decrypt(doc["data"], dek))
        self._entries = [Entry.from_dict(e) for e in data.get("entries", []) if isinstance(e, dict)]
        self._created = data.get("createdAt")
        self._pin_pepper = _pepper(data.get("pinPepper"))
        self._dek = dek

    def _open_any(self, doc: dict, dek: bytes):
        """Open the data with a DEK from a slot that unwrapped fine. If this file's data is damaged, use the
        previous version in vault.json.bak (same DEK) rather than reporting a wrong password or PIN."""
        for source in (lambda: doc, lambda: self._parse(self.bak)):
            try:
                self._open(source(), dek)
                return
            except (OSError, WrongPasswordError, ValueError, TypeError, AttributeError):
                self.lock()
        raise VaultDamaged()

    def unlock_pin(self, pin: str) -> None:
        if self.state.pin_status()["failures"] >= PIN_MAX_FAILS:
            # The limit was reached but the erase didn't complete (e.g. a failed write): finish it now and
            # never test another PIN, so a failing erase can't turn the limit into unlimited guesses.
            try:
                self.erase_pin()
            except Exception:  # noqa: BLE001 — the PIN stays unusable either way
                pass
            raise PinUnavailable()
        doc = self._read()
        pepper = self.pepper.get()
        if doc.get("pin") is None or pepper is None:
            raise PinUnavailable()
        failures = self.state.reserve_pin_attempt()  # counted before checking; raises PinLocked
        try:
            dek = self._unwrap(doc["pin"], str(pin).encode() + pepper)
        except WrongPasswordError:
            if failures >= PIN_MAX_FAILS:
                self.erase_pin()
                raise WrongPin(0, failures, True) from None
            raise WrongPin((PIN_FAILS_PER_LOCK - failures % PIN_FAILS_PER_LOCK) % PIN_FAILS_PER_LOCK, failures,
                           False) from None
        except Exception:
            self.state.release_pin_attempt()
            raise
        try:
            self._open_any(doc, dek)
        except VaultDamaged:
            self.state.release_pin_attempt()  # the PIN was right: not a failed attempt
            raise
        self.state.reset_pin()

    def unlock_password(self, password: str) -> None:
        self.state.check_password_throttle()
        doc = self._read()
        try:
            dek = self._unwrap(doc["master"], password_bytes(password))
        except WrongPasswordError:
            self.state.password_failed()
            raise
        self._open_any(doc, dek)
        self.state.password_ok()
        self.state.reset_pin()
        if doc.get("pin") is not None and self._pin_pepper is None:
            # A vault from before: its pepper was only in the persistent login keyring, which is no longer used.
            # That slot can't be opened safely any more; drop it (the UI then offers a new PIN).
            self.erase_pin()
        elif doc.get("pin") is None and self._pin_pepper is not None:
            self._pin_pepper = None  # the slot was erased while locked: forget the stale pepper too
            self._save(twice=True)
        elif self._pin_pepper is not None:
            self._publish_pepper(self._pin_pepper)

    def lock(self) -> None:
        self._dek = None
        self._entries = None
        self._pin_pepper = None

    def erase_pin(self) -> None:
        if os.path.exists(self.path) or os.path.exists(self.bak):
            doc = self._read()
            changed = doc.get("pin") is not None
            doc["pin"] = None
            if self._dek is not None and self._pin_pepper is not None:
                self._pin_pepper = None
                doc["data"] = self._seal_data()
                changed = True
            if changed:
                self._write(doc)
                self._write(doc)  # second write rotates the PIN slot out of vault.json.bak
        self.pepper.delete()
        self.state.reset_pin()

    # ---------- data ----------
    def _need(self):
        if self._dek is None:
            raise VaultLocked()

    def _seal_data(self) -> dict:
        body = {"entries": [e.to_dict() for e in self._entries], "createdAt": getattr(self, "_created", None) or self.now()}
        if self._pin_pepper is not None:
            body["pinPepper"] = base64.b64encode(self._pin_pepper).decode()
        return encrypt(json.dumps(body, separators=(",", ":")).encode(), self._dek)

    def _save(self, twice=False):
        doc = self._read()
        doc["data"] = self._seal_data()
        self._write(doc)
        if twice:
            self._write(doc)

    def entries(self) -> list:
        self._need()
        return list(self._entries)

    def _find(self, eid: str) -> Entry:
        for e in self._entries:
            if e.id == eid:
                return e
        raise KeyError(eid)

    def add(self, *entries: Entry) -> None:
        self._need()
        self._entries.extend(entries)
        self._save()

    def update(self, eid: str, issuer: str, account: str) -> None:
        self._need()
        e = self._find(eid)
        e.issuer, e.account = str(issuer).strip()[:128], str(account).strip()[:256]
        self._save()

    def delete(self, eid: str) -> None:
        self._need()
        self._find(eid)
        self._entries = [e for e in self._entries if e.id != eid]
        self._save()

    def next_counter(self, eid: str) -> None:
        self._need()
        self._find(eid).counter += 1
        self._save()

    # ---------- secrets ----------
    def set_pin(self, pin: str) -> None:
        self._need()
        self._check_pin(pin)
        pepper = os.urandom(32)
        doc = self._read()
        doc["pin"] = self._wrap(pin.encode() + pepper, self._dek)
        previous, self._pin_pepper = self._pin_pepper, pepper
        try:
            doc["data"] = self._seal_data()
            self._write(doc)
            self._write(doc)  # rotate the old slot out of vault.json.bak
        except Exception:
            self._pin_pepper = previous
            raise
        self.state.reset_pin()
        self._publish_pepper(pepper, strict=True)  # only once the vault holds the new slot

    def _verify_master(self, password: str) -> None:
        """Check the master password with the same throttle and counters as a password unlock."""
        self.state.check_password_throttle()
        try:
            self._unwrap(self._read()["master"], password_bytes(password))
        except WrongPasswordError:
            self.state.password_failed()
            raise
        self.state.password_ok()

    def change_password(self, old: str, new: str) -> None:
        self._need()
        self._verify_master(old)
        self._check_password(new)
        doc = self._read()
        doc["master"] = self._wrap(password_bytes(new), self._dek)
        self._write(doc)
        self._write(doc)  # second write rotates the old-password copy out of vault.json.bak

    def export_backup(self, password: str) -> str:
        """An Authora (VS Code) backup envelope of the entries, encrypted with the master password."""
        self._need()
        self._verify_master(password)
        return json.dumps(seal({"entries": [e.to_dict() for e in self._entries]}, password, self.cost), indent=2)
