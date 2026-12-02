"""Base32 (RFC 4648) tolerant of whitespace, case, '-' and missing padding — same as Authora's base32.ts."""
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def b32decode(text: str) -> bytes:
    clean = "".join(ch for ch in text if not ch.isspace() and ch not in "=-").upper()
    bits = value = 0
    out = bytearray()
    for ch in clean:
        idx = ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f'Invalid base32 character "{ch}"')
        value = ((value << 5) | idx) & 0xFFFFFFFF
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 0xFF)
            bits -= 8
    return bytes(out)


def b32encode(data: bytes) -> str:
    bits = value = 0
    out = []
    for byte in data:
        value = ((value << 8) | byte) & 0xFFFFFFFF
        bits += 8
        while bits >= 5:
            out.append(ALPHABET[(value >> (bits - 5)) & 31])
            bits -= 5
    if bits > 0:
        out.append(ALPHABET[(value << (5 - bits)) & 31])
    while len(out) % 8:
        out.append("=")
    return "".join(out)
