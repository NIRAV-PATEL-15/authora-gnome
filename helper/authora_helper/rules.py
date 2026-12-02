"""Master password and PIN rules (mirrored in the extension for live feedback; enforced here)."""
import re


MIN_PASSWORD = 10

# Base words of the passwords people pick first. A password whose core (ignoring a trailing run of digits and
# symbols, and common letter swaps like 0->o, @->a) is one of these is refused. Mirrored in extension/rules.js.
COMMON_WORDS = frozenset("""
password passwort passwd pass qwerty qwertz azerty qwertyuiop asdf asdfgh asdfghjkl zxcvbn zxcvbnm
welcome letmein iloveyou admin administrator root login master monkey dragon football baseball soccer
sunshine princess shadow superman batman trustno changeme abc abcd abcde abcdef abcdefg abcdefgh
test tester testing guest user hello freedom whatever starwars pokemon computer internet
authora authenticator google ubuntu linux gnome summer winter spring autumn
""".split())
_LEET = str.maketrans("0134578@$", "oieastbas")


def is_common_password(pw: str) -> bool:
    core = re.sub(r"[^a-z]+$", "", pw.lower())           # drop the usual "123!" / "2024!" tail
    core = re.sub(r"^[^a-z@$]+", "", core)                # and a leading run of digits/symbols
    core = re.sub(r"[^a-z]", "", core.translate(_LEET))
    return core in COMMON_WORDS


def password_problems(pw: str, pin: str = None) -> list[str]:
    """Empty list = acceptable. Otherwise the unmet rules, in display order.
    Applies to new master passwords only (setup, change); existing passwords keep unlocking."""
    out = []
    if len(pw) < MIN_PASSWORD:
        out.append("length")
    if not re.search(r"[A-Z]", pw):
        out.append("upper")
    if not re.search(r"[a-z]", pw):
        out.append("lower")
    if not re.search(r"\d", pw):
        out.append("digit")
    if not re.search(r"[^A-Za-z0-9]", pw):
        out.append("symbol")
    if pw and is_common_password(pw):
        out.append("common")
    if pin and pin in pw:
        out.append("pin")
    return out


def is_pin_format(s) -> bool:
    return isinstance(s, str) and re.fullmatch(r"\d{6}", s) is not None


def is_weak_pin(pin: str) -> bool:
    d = [int(c) for c in pin]
    steps = [b - a for a, b in zip(d, d[1:])]
    return (all(s == 0 for s in steps) or all(s == 1 for s in steps) or all(s == -1 for s in steps)
            or pin == pin[:2] * 3 or pin == pin[:3] * 2
            or (pin[0] == pin[1] and pin[2] == pin[3] and pin[4] == pin[5]))
