"""Google Authenticator otpauth-migration:// decoding — a port of Authora's migration.ts."""
import base64
import re
from urllib.parse import parse_qs

from .b32 import b32encode
from .otp import Entry, new_entry
from .uri import split_label

_ALG = {0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512"}


MAX_PAYLOAD = 64 * 1024  # a real export QR holds a few hundred bytes


def _varint(buf: bytes, pos: int):
    """A protobuf varint: at most 10 bytes (64 bits), so a run of 0xFF can't build a huge integer."""
    result, shift = 0, 0
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated varint")
        if shift > 63:
            raise ValueError("Varint too long")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _fields(buf: bytes):
    pos, out = 0, []
    while pos < len(buf):
        tag, pos = _varint(buf, pos)
        no, wire = tag // 8, tag & 7
        if wire == 0:
            v, pos = _varint(buf, pos)
            out.append((no, v))
        elif wire == 2:
            ln, pos = _varint(buf, pos)
            if pos + ln > len(buf):
                raise ValueError("Truncated field")
            out.append((no, buf[pos:pos + ln]))
            pos += ln
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        else:
            raise ValueError(f"Unsupported wire type {wire}")
    return out


def parse_migration(uri: str) -> list[Entry]:
    m = re.match(r"^otpauth-migration://[^?]*\?(.*)$", uri.strip(), re.I)
    if not m:
        raise ValueError("Not an otpauth-migration URI")
    data = (parse_qs(m.group(1)).get("data") or [""])[0]
    if not data:
        raise ValueError("Migration URI has no data")
    if len(data) > MAX_PAYLOAD * 2:
        raise ValueError("Migration data too large")
    payload = base64.b64decode(data.replace(" ", "+") + "===")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Migration data too large")
    entries = []
    for no, value in _fields(payload):
        if no != 1 or not isinstance(value, bytes):
            continue
        secret, name, issuer, alg, digits, typ, counter = b"", "", "", 0, 0, 2, 0
        for g, v in _fields(value):
            if g == 1 and isinstance(v, bytes):
                secret = v
            elif g == 2 and isinstance(v, bytes):
                name = v.decode("utf-8", "replace")
            elif g == 3 and isinstance(v, bytes):
                issuer = v.decode("utf-8", "replace")
            elif g == 4:
                alg = v
            elif g == 5:
                digits = v
            elif g == 6:
                typ = v
            elif g == 7:
                counter = v
        if alg == 4:  # MD5 unsupported
            continue
        label_issuer, account = split_label(name)
        entries.append(new_entry(
            type="hotp" if typ == 1 else "totp",
            secret=b32encode(secret).replace("=", ""),
            issuer=issuer or label_issuer or "",
            account=account,
            algorithm=_ALG.get(alg, "SHA1"),
            digits=8 if digits == 2 else 6,
            counter=counter,
        ))
    return entries
