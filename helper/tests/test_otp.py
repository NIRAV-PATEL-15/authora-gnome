import re
import unittest

from authora_helper.b32 import b32decode, b32encode
from authora_helper.otp import generate_code, new_entry, remaining_seconds

SEED20 = b32encode(b"12345678901234567890")
SEED32 = b32encode(b"12345678901234567890123456789012")
SEED64 = b32encode(b"1234567890123456789012345678901234567890123456789012345678901234")


class Base32(unittest.TestCase):
    def test_round_trip_tolerates_spaces_case_padding(self):
        b = "Hello!\xde\xad\xbe\xef".encode("latin1")
        enc = b32encode(b)
        self.assertEqual(b32decode(enc), b)
        self.assertEqual(b32decode(enc.lower().replace("=", "")), b)
        self.assertEqual(b32decode("jbsw y3dp ehpk 3pxp"), b)

    def test_rejects_invalid(self):
        with self.assertRaises(ValueError):
            b32decode("ABC1")


class Totp(unittest.TestCase):
    T = 59_000

    def test_rfc6238_sha1(self):
        self.assertEqual(generate_code(new_entry(secret=SEED20, digits=8), self.T), "94287082")

    def test_rfc6238_sha256(self):
        self.assertEqual(generate_code(new_entry(secret=SEED32, digits=8, algorithm="SHA256"), self.T), "46119246")

    def test_rfc6238_sha512(self):
        self.assertEqual(generate_code(new_entry(secret=SEED64, digits=8, algorithm="SHA512"), self.T), "90693936")

    def test_offset(self):
        self.assertEqual(generate_code(new_entry(secret=SEED20, digits=8), 1111111109_000 - 1_050_000, 1_050), "07081804")

    def test_remaining(self):
        self.assertEqual(remaining_seconds(30, 59_000), 1)
        self.assertEqual(remaining_seconds(30, 60_000), 30)


class Hotp(unittest.TestCase):
    def test_rfc4226(self):
        e = new_entry(type="hotp", secret=SEED20)
        codes = []
        for c in range(3):
            e.counter = c
            codes.append(generate_code(e, 0))
        self.assertEqual(codes, ["755224", "287082", "359152"])

    def test_hhex(self):
        e = new_entry(type="hhex", secret=b"12345678901234567890".hex())
        self.assertEqual(generate_code(e, 0), "755224")


class Special(unittest.TestCase):
    def test_steam(self):
        self.assertRegex(generate_code(new_entry(type="steam", secret=SEED20), 59_000), r"^[23456789BCDFGHJKMNPQRTVWXY]{5}$")

    def test_battle(self):
        self.assertEqual(generate_code(new_entry(type="battle", secret=SEED20), 59_000), "94287082")

    def test_new_entry_defaults_and_clamping(self):
        e = new_entry(type="bogus", digits=99, period=0, algorithm="MD5", issuer="  X  ")
        self.assertEqual((e.type, e.digits, e.period, e.algorithm, e.issuer), ("totp", 6, 30, "SHA1", "X"))
        self.assertTrue(re.match(r"^[0-9a-f-]{36}$", e.id))
