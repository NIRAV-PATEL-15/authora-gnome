import base64
import unittest
from urllib.parse import quote

from authora_helper.otp import generate_code
from authora_helper.uri import parse_otpauth, split_label, to_otpauth
from authora_helper.migration import parse_migration


def _varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _field(no, value):
    if isinstance(value, int):
        return _varint(no << 3) + _varint(value)
    return _varint(no << 3 | 2) + _varint(len(value)) + value


class Uri(unittest.TestCase):
    def test_parse(self):
        e = parse_otpauth("otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60")
        self.assertEqual((e.issuer, e.account, e.digits, e.period, e.type), ("GitHub", "me", 8, 60, "totp"))

    def test_steam_encoder(self):
        self.assertEqual(parse_otpauth("otpauth://totp/S:me?secret=JBSWY3DPEHPK3PXP&encoder=steam").type, "steam")

    def test_missing_secret(self):
        with self.assertRaises(ValueError):
            parse_otpauth("otpauth://totp/X:me?issuer=X")

    def test_round_trip(self):
        e = parse_otpauth("otpauth://hotp/Acme%20Co:me%40x.com?secret=JBSWY3DPEHPK3PXP&counter=5&algorithm=SHA256")
        e2 = parse_otpauth(to_otpauth(e))
        self.assertEqual((e2.issuer, e2.account, e2.counter, e2.algorithm, e2.type), ("Acme Co", "me@x.com", 5, "SHA256", "hotp"))
        self.assertEqual(generate_code(e, 0), generate_code(e2, 0))

    def test_split_label(self):
        self.assertEqual(split_label("A: b"), ("A", "b"))
        self.assertEqual(split_label("b"), (None, "b"))

    def test_migration(self):
        otp = _field(1, b"12345678901234567890") + _field(2, b"me") + _field(3, b"Acme") + _field(4, 1) + _field(5, 1) + _field(6, 2)
        payload = _field(1, otp)
        uri = "otpauth-migration://offline?data=" + quote(base64.b64encode(payload).decode())
        [e] = parse_migration(uri)
        self.assertEqual((e.type, e.issuer, e.account, e.digits), ("totp", "Acme", "me", 6))
        self.assertEqual(generate_code(e, 59_000)[-6:], "287082")
