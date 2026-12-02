"""Master password and PIN rules (mirrored in the extension for live feedback; enforced here)."""
import re


def password_problems(pw: str) -> list[str]:
    """Empty list = acceptable. Otherwise the unmet rules, in display order."""
    out = []
    if len(pw) < 6:
        out.append("length")
    if not re.search(r"[A-Z]", pw):
        out.append("upper")
    if not re.search(r"[a-z]", pw):
        out.append("lower")
    if not re.search(r"\d", pw):
        out.append("digit")
    if not re.search(r"[^A-Za-z0-9]", pw):
        out.append("symbol")
    return out


def is_pin_format(s) -> bool:
    return isinstance(s, str) and re.fullmatch(r"\d{6}", s) is not None


def is_weak_pin(pin: str) -> bool:
    d = [int(c) for c in pin]
    steps = [b - a for a, b in zip(d, d[1:])]
    return (all(s == 0 for s in steps) or all(s == 1 for s in steps) or all(s == -1 for s in steps)
            or pin == pin[:2] * 3 or pin == pin[:3] * 2
            or (pin[0] == pin[1] and pin[2] == pin[3] and pin[4] == pin[5]))
