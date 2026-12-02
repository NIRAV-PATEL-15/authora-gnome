import json
import os
import unittest

from authora_helper.crypto import FAST_KDF, WrongPasswordError, is_envelope, open_envelope, seal

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


class Envelope(unittest.TestCase):
    def test_opens_authora_backup_fixture(self):
        env = json.load(open(os.path.join(FIX, "authora-backup.json")))
        self.assertEqual(len(open_envelope(env, "Fixture#1")["entries"]), 6)

    def test_wrong_password(self):
        env = json.load(open(os.path.join(FIX, "authora-backup.json")))
        with self.assertRaises(WrongPasswordError):
            open_envelope(env, "nope")

    def test_seal_open_roundtrip(self):
        env = seal({"a": [1, "é"]}, "Pässword#1", FAST_KDF)
        self.assertTrue(is_envelope(env))
        self.assertEqual(open_envelope(env, "Pässword#1"), {"a": [1, "é"]})

    def test_is_envelope_rejects_huge_m(self):
        env = seal({}, "x", FAST_KDF)
        env["kdf"]["m"] = 10**9
        self.assertFalse(is_envelope(env))
        with self.assertRaises(ValueError):
            open_envelope(env, "x")
