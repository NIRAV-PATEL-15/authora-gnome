"""otpauth:// parsing and building — a port of Authora's uri.ts."""
import re
from urllib.parse import parse_qsl, quote, unquote, urlencode

from .b32 import b32encode
from .otp import Entry, new_entry, validate_secret


def split_label(label: str):
    i = label.find(":")
    if i < 0:
        return None, label.strip()
    return label[:i].strip(), label[i + 1:].strip()


def parse_otpauth(uri: str) -> Entry:
    m = re.match(r"^otpauth://([a-z]+)/([^?]*)\?(.*)$", uri.strip(), re.I)
    if not m:
        raise ValueError("Not an otpauth:// URI")
    kind = m.group(1).lower()
    if kind not in ("totp", "hotp"):
        raise ValueError(f'Unsupported OTP type "{kind}"')
    label = unquote(m.group(2))
    q = {}
    for k, v in parse_qsl(m.group(3), keep_blank_values=True):
        q.setdefault(k.lower(), v)
    secret = q.get("secret")
    if not secret:
        raise ValueError("URI has no secret")
    label_issuer, account = split_label(label)
    issuer = q["issuer"] if "issuer" in q else (label_issuer or "")
    alg = (q.get("algorithm") or "SHA1").upper()

    def num(k):
        try:
            return int(q.get(k) or 0) or None
        except ValueError:
            return None

    e = new_entry(
        type="steam" if (q.get("encoder") or "").lower() == "steam" else kind,
        issuer=issuer, account=account, secret=secret,
        algorithm=alg if alg in ("SHA1", "SHA256", "SHA512") else None,
        digits=num("digits"), period=num("period"), counter=num("counter") or 0,
    )
    validate_secret(e)
    return e


def to_otpauth(e: Entry) -> str:
    counter_based = e.type in ("hotp", "hhex")
    if e.type in ("hex", "hhex"):
        h = e.secret + ("0" if len(e.secret) % 2 else "")
        secret = b32encode(bytes.fromhex(h)).replace("=", "")
    else:
        secret = e.secret.replace("=", "").upper()
    label = f"{quote(e.issuer, safe='')}:{quote(e.account, safe='')}" if e.issuer else quote(e.account, safe="")
    p = [("secret", secret)]
    if e.issuer:
        p.append(("issuer", e.issuer))
    p.append(("algorithm", "SHA1" if e.type in ("steam", "battle") else e.algorithm))
    p.append(("digits", str(8 if e.type == "battle" else 5 if e.type == "steam" else e.digits)))
    if counter_based:
        p.append(("counter", str(e.counter)))
    else:
        p.append(("period", str(e.period if e.type in ("totp", "hex") else 30)))
    if e.type == "steam":
        p.append(("encoder", "steam"))
    return f"otpauth://{'hotp' if counter_based else 'totp'}/{label}?{urlencode(p, quote_via=quote)}"
