"""OTP entries and code generation — a port of Authora's otp.ts (TOTP, HOTP, Battle.net, Steam, hex, hhex)."""
import hashlib
import hmac
import math
import struct
import uuid
from dataclasses import asdict, dataclass, field

from .b32 import b32decode

OTP_TYPES = ("totp", "hotp", "battle", "steam", "hex", "hhex")
ALGORITHMS = ("SHA1", "SHA256", "SHA512")
STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY"


@dataclass
class Entry:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    type: str = "totp"
    issuer: str = ""
    account: str = ""
    secret: str = ""
    period: int = 30
    digits: int = 6
    algorithm: str = "SHA1"
    counter: int = 0
    pinned: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "Entry":
        return new_entry(**{k: d.get(k) for k in Entry.__dataclass_fields__ if k in d})


def is_counter_based(t: str) -> bool:
    return t in ("hotp", "hhex")


def _num(v):
    try:
        n = float(v)
    except (TypeError, ValueError, OverflowError):  # OverflowError: an int too large for a float
        return None
    return n if math.isfinite(n) else None


def new_entry(**p) -> Entry:
    """Fill defaults and normalise a partial entry (same rules as newEntry in otp.ts)."""
    t = p.get("type") if p.get("type") in OTP_TYPES else "totp"
    alg = p.get("algorithm") if p.get("algorithm") in ALGORITHMS else "SHA1"
    d = _num(p.get("digits"))
    digits = math.floor(d) if d is not None and 1 <= d <= 10 else 6
    per = _num(p.get("period"))
    period = math.floor(per) if per is not None and 1 <= per <= 86_400 else 30
    c = _num(p.get("counter"))
    counter = math.floor(c) if c is not None and 0 < c <= 2**53 - 1 else 0

    def text(v, n):
        return ("" if v is None else str(v)).strip()[:n]

    pid = p.get("id")
    return Entry(
        id=pid if isinstance(pid, str) and pid else str(uuid.uuid4()),
        type=t,
        issuer=text(p.get("issuer"), 128),
        account=text(p.get("account"), 256),
        secret="".join(str(p.get("secret") or "").split())[:1024],
        period=period,
        digits=digits,
        algorithm=alg,
        counter=counter,
        pinned=bool(p.get("pinned")),
    )


def _key_bytes(e: Entry) -> bytes:
    if e.type in ("hex", "hhex"):
        h = "".join(e.secret.split())
        if not h or any(ch not in "0123456789abcdefABCDEF" for ch in h):
            raise ValueError("Invalid hex secret")
        if len(h) % 2:
            h += "0"
        return bytes.fromhex(h)
    key = b32decode(e.secret)
    if not key:
        raise ValueError("Empty secret")
    return key


def validate_secret(e: Entry) -> None:
    _key_bytes(e)


def remaining_seconds(period: int, now_ms: int, offset_sec: int = 0) -> int:
    epoch = now_ms // 1000 + offset_sec
    return period - (epoch % period)


def code_period(e: Entry) -> int:
    return e.period if e.type in ("totp", "hex") else 30


def generate_code(e: Entry, now_ms: int, offset_sec: int = 0) -> str:
    key = _key_bytes(e)
    if is_counter_based(e.type):
        counter = e.counter
    else:
        counter = (now_ms // 1000 + round(offset_sec)) // code_period(e)
    alg = e.algorithm if e.type in ("totp", "hotp", "hex", "hhex") else "SHA1"
    mac = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, alg.lower())).digest()
    off = mac[-1] & 0xF
    binary = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    if e.type == "steam":
        out = []
        for _ in range(5):
            out.append(STEAM_CHARS[binary % len(STEAM_CHARS)])
            binary //= len(STEAM_CHARS)
        return "".join(out)
    digits = 8 if e.type == "battle" else e.digits
    return str(binary).rjust(10, "0")[-digits:]
