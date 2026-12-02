"""Argon2id + AES-256-GCM envelopes, byte-compatible with Authora's envelope.ts (VS Code)."""
import base64
import json
import os
import re
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_KDF = {"m": 65536, "t": 3, "p": 1}
FAST_KDF = {"m": 1024, "t": 1, "p": 1}  # tests only
KDF_LIMITS = {"mMin": 1024, "mMax": 262_144, "tMin": 1, "tMax": 10, "pMin": 1, "pMax": 4}


class WrongPasswordError(Exception):
    def __init__(self):
        super().__init__("Wrong password or corrupted data")


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def new_kdf(cost=None) -> dict:
    c = cost or DEFAULT_KDF
    return {"alg": "argon2id", "salt": b64(os.urandom(16)), "m": c["m"], "t": c["t"], "p": c["p"]}


def password_bytes(password: str) -> bytes:
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def derive_key(secret: bytes, kdf: dict) -> bytes:
    return hash_secret_raw(secret, unb64(kdf["salt"]), time_cost=kdf["t"], memory_cost=kdf["m"],
                           parallelism=kdf["p"], hash_len=32, type=Type.ID)


def encrypt(plaintext: bytes, key: bytes) -> dict:
    iv = os.urandom(12)
    return {"iv": b64(iv), "ct": b64(AESGCM(key).encrypt(iv, plaintext, None))}


def decrypt(box: dict, key: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(unb64(box["iv"]), unb64(box["ct"]), None)
    except (InvalidTag, ValueError, KeyError):
        raise WrongPasswordError() from None


def seal_with_key(obj, key: bytes, kdf: dict) -> dict:
    return {"v": 1, "kdf": kdf, **encrypt(json.dumps(obj, separators=(",", ":")).encode(), key)}


def open_with_key(env: dict, key: bytes):
    return json.loads(decrypt(env, key))


def seal(obj, password: str, cost=None) -> dict:
    kdf = new_kdf(cost)
    return seal_with_key(obj, derive_key(password_bytes(password), kdf), kdf)


def _int_in(n, lo, hi):
    return isinstance(n, int) and not isinstance(n, bool) and lo <= n <= hi


def _b64_len(s) -> int:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s):
        return -1
    try:
        return len(unb64(s))
    except ValueError:
        return -1


def is_kdf(k) -> bool:
    L = KDF_LIMITS
    return (isinstance(k, dict) and k.get("alg") == "argon2id"
            and _int_in(k.get("m"), L["mMin"], L["mMax"]) and _int_in(k.get("t"), L["tMin"], L["tMax"])
            and _int_in(k.get("p"), L["pMin"], L["pMax"]) and _b64_len(k.get("salt")) >= 16)


def is_box(x) -> bool:
    return isinstance(x, dict) and _b64_len(x.get("iv")) == 12 and _b64_len(x.get("ct")) >= 16


def is_envelope(x) -> bool:
    """Structure plus sane KDF bounds (a hostile file must not make Argon2 eat the machine)."""
    return isinstance(x, dict) and x.get("v") == 1 and is_kdf(x.get("kdf")) and is_box(x)


def looks_like_envelope(x) -> bool:
    return isinstance(x, dict) and x.get("v") == 1 and isinstance(x.get("kdf"), dict) and isinstance(x.get("iv"), str)


def open_envelope(env, password: str):
    if not is_envelope(env):
        raise ValueError("Unsupported or unsafe encryption parameters")
    return open_with_key(env, derive_key(password_bytes(password), env["kdf"]))
