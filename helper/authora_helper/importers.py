"""Import from Authora backups, otpauth lines, andOTP / 2FAS / Aegis / Chrome-Authenticator plain JSON.
A port of Authora's importers.ts without the CryptoJS (encrypted third-party) formats."""
import json
from dataclasses import dataclass, field

from .crypto import WrongPasswordError, is_envelope, looks_like_envelope, open_envelope
from .migration import parse_migration
from .otp import OTP_TYPES, Entry, new_entry, validate_secret
from .uri import parse_otpauth, split_label

UNSUPPORTED = ("Encrypted backups from this app aren't supported. "
               "Import them into Authora for VS Code and export from there")


class UnsupportedEncrypted(Exception):
    def __init__(self):
        super().__init__(UNSUPPORTED)


class BadBackup(ValueError):
    """A file-level problem. Its message is fixed text, safe to show (never a Python exception's text)."""


# What a malformed record can raise while being read; it then counts as one failed account.
RECORD_ERRORS = (ValueError, TypeError, AttributeError, OverflowError)


@dataclass
class ImportResult:
    entries: list = field(default_factory=list)
    failed: int = 0
    needs_password: bool = False
    format: str = ""


def _alg(s):
    v = str(s or "").upper().replace("-", "")
    return v if v in ("SHA1", "SHA256", "SHA512") else None


def _type(s):
    v = str(s or "").lower()
    return v if v in OTP_TYPES else None


def _entry(p: dict):
    try:
        e = new_entry(**{**p, "id": None})  # never trust ids from a file
        validate_secret(e)
        return e
    except RECORD_ERRORS:
        return None


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _collect(records, fmt, to_part=lambda v: v) -> ImportResult:
    """One entry per record. A record that isn't an object, or that can't be read, counts as failed
    and never aborts the rest of the import."""
    r = ImportResult(format=fmt)
    for v in records:
        e = None
        if isinstance(v, dict):
            try:
                e = _entry(to_part(v))
            except RECORD_ERRORS:
                e = None
        if e:
            r.entries.append(e)
        else:
            r.failed += 1
    return r


def _from_lines(text: str) -> ImportResult:
    r = ImportResult(format="otpauth")
    for raw in text.splitlines():
        line = raw.strip()
        try:
            if line.lower().startswith("otpauth-migration:"):
                r.entries.extend(parse_migration(line))
            elif line.lower().startswith("otpauth:"):
                r.entries.append(parse_otpauth(line))
        except RECORD_ERRORS:
            r.failed += 1
    return r


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _from_andotp(arr) -> ImportResult:
    def part(v):
        issuer, account = split_label(str(v.get("label") or ""))
        return dict(type=_type(v.get("type")) or "totp", secret=v.get("secret"), issuer=v.get("issuer") or issuer,
                    account=account, algorithm=_alg(v.get("algorithm")), digits=v.get("digits"),
                    period=v.get("period"), counter=v.get("counter"))
    return _collect(arr, "andOTP", part)


def _from_2fas(o) -> ImportResult:
    if not isinstance(o.get("services"), list) or (not o["services"] and o.get("servicesEncrypted")):
        raise UnsupportedEncrypted()

    def part(s):
        otp = _dict(s.get("otp"))
        return dict(type=_type(otp.get("tokenType")) or "totp", secret=s.get("secret"),
                    issuer=otp.get("issuer") or s.get("name"), account=otp.get("account") or otp.get("label") or "",
                    algorithm=_alg(otp.get("algorithm")), digits=otp.get("digits"), period=otp.get("period"),
                    counter=otp.get("counter"))
    return _collect(o["services"], "2FAS", part)


def _from_aegis(o) -> ImportResult:
    if isinstance(o.get("db"), str):
        raise UnsupportedEncrypted()

    def part(v):
        info = _dict(v.get("info"))
        return dict(type=_type(v.get("type")) or "totp", secret=info.get("secret"), issuer=v.get("issuer"),
                    account=v.get("name"), algorithm=_alg(info.get("algo")), digits=info.get("digits"),
                    period=info.get("period"), counter=info.get("counter"))
    return _collect(_list(_dict(o["db"]).get("entries")), "Aegis", part)


def _index(v) -> int:
    try:
        return int(str(v.get("index") or 0))
    except RECORD_ERRORS:
        return 0


def _from_chrome(o) -> ImportResult:
    items = [v for k, v in o.items() if k != "key" and isinstance(v, dict) and v.get("secret")]
    if not items:
        raise BadBackup("That isn't a backup Authora can read")
    if any(v.get("encrypted") for v in items):
        raise UnsupportedEncrypted()

    def part(v):
        secret, t = str(v["secret"]), _type(v.get("type"))
        for pre, pt in (("blz-", "battle"), ("bliz-", "battle"), ("stm-", "steam")):
            if secret.startswith(pre):
                secret, t = secret[len(pre):], pt
        return dict(type=t, secret=secret, issuer=v.get("issuer"), account=v.get("account"),
                    algorithm=_alg(v.get("algorithm")), digits=v.get("digits"), period=v.get("period"),
                    counter=v.get("counter"), pinned=v.get("pinned"))
    return _collect(sorted(items, key=_index), "chrome", part)


def import_any(text: str, password) -> ImportResult:
    """Detect the format and import. Raises WrongPasswordError, UnsupportedEncrypted or BadBackup
    (and, for data malformed beyond a single record, ValueError/TypeError/RecursionError...)."""
    trimmed = text.strip()
    try:
        data = json.loads(trimmed)
    except ValueError:
        return _from_lines(trimmed)
    if looks_like_envelope(data) and not is_envelope(data):
        raise BadBackup("This backup has invalid or unsafe encryption settings and was not opened")
    if is_envelope(data):
        if not password:
            return ImportResult(needs_password=True, format="authora")
        body = open_envelope(data, password)  # WrongPasswordError on a bad password
        return _collect(_list(_dict(body).get("entries")), "authora")
    if isinstance(data, list):
        return _from_andotp(data)
    if isinstance(data, dict):
        if "services" in data or "servicesEncrypted" in data:
            return _from_2fas(data)
        if "db" in data:
            return _from_aegis(data)
        return _from_chrome(data)
    raise BadBackup("That isn't a backup Authora can read")


def _fingerprint(e: Entry) -> str:
    return "|".join((e.type, e.secret.replace("=", "").replace(" ", "").upper(), e.issuer.lower(), e.account.lower()))


def dedupe(existing, incoming):
    seen = {_fingerprint(e) for e in existing}
    added, dup = [], 0
    for e in incoming:
        f = _fingerprint(e)
        if f in seen:
            dup += 1
            continue
        seen.add(f)
        added.append(e)
    return added, dup


__all__ = ["BadBackup", "ImportResult", "UnsupportedEncrypted", "WrongPasswordError", "dedupe", "import_any"]
