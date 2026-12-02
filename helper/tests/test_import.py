import json
import os
import unittest

from authora_helper.importers import UnsupportedEncrypted, dedupe, import_any
from authora_helper.otp import generate_code, new_entry

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
S = "JBSWY3DPEHPK3PXP"


class Import(unittest.TestCase):
    def test_imports_authora_fixture_all_types(self):
        text = open(os.path.join(FIX, "authora-backup.json")).read()
        self.assertTrue(import_any(text, None).needs_password)
        r = import_any(text, "Fixture#1")
        self.assertEqual((len(r.entries), r.failed, r.format), (6, 0, "authora"))
        want = json.load(open(os.path.join(FIX, "authora-backup.codes.json")))
        got = {f"{e.issuer}/{e.account}": generate_code(e, 59_000) for e in r.entries}
        self.assertEqual(got, want)
        self.assertTrue(all(e.id not in ("e1", "e2", "e3", "e4", "e5", "e6") for e in r.entries), "fresh ids")

    def test_authora_wrong_password(self):
        from authora_helper.crypto import WrongPasswordError
        with self.assertRaises(WrongPasswordError):
            import_any(open(os.path.join(FIX, "authora-backup.json")).read(), "nope")

    def test_otpauth_lines_and_migration(self):
        r = import_any(f"otpauth://totp/A?secret={S}\n\nhello\notpauth://totp/B?secret=@@@\n", None)
        self.assertEqual([e.account for e in r.entries], ["A"])
        self.assertEqual(r.failed, 1)

    def test_andotp(self):
        r = import_any(json.dumps([{"secret": S, "label": "GitHub:me", "type": "TOTP", "digits": 6, "period": 30, "algorithm": "SHA1"}]), None)
        self.assertEqual((r.entries[0].issuer, r.entries[0].account, r.format), ("GitHub", "me", "andOTP"))

    def test_2fas(self):
        r = import_any(json.dumps({"services": [{"name": "GitHub", "secret": S, "otp": {"account": "me", "digits": 6, "period": 30, "tokenType": "TOTP"}}]}), None)
        self.assertEqual((r.entries[0].issuer, r.entries[0].account, r.format), ("GitHub", "me", "2FAS"))

    def test_aegis(self):
        r = import_any(json.dumps({"db": {"entries": [{"type": "totp", "name": "me", "issuer": "GitHub", "info": {"secret": S, "algo": "SHA1", "digits": 6, "period": 30}}]}}), None)
        self.assertEqual((r.entries[0].issuer, r.format), ("GitHub", "Aegis"))

    def test_chrome_plain_with_prefixes(self):
        r = import_any(json.dumps({
            "h1": {"account": "me", "issuer": "GitHub", "secret": S, "type": "totp", "encrypted": False, "index": 0},
            "h2": {"account": "b", "secret": "blz-" + S, "encrypted": False, "index": 1},
            "h3": {"account": "s", "secret": "stm-" + S, "encrypted": False, "index": 2},
        }), None)
        self.assertEqual([(e.account, e.type) for e in r.entries], [("me", "totp"), ("b", "battle"), ("s", "steam")])

    def test_encrypted_formats_unsupported(self):
        for text in (json.dumps({"services": [], "servicesEncrypted": "abc"}),
                     json.dumps({"u1": {"account": "me", "secret": "U2FsdGVk", "encrypted": True}}),
                     json.dumps({"db": "base64stuff", "header": {}})):
            with self.assertRaises(UnsupportedEncrypted) as cm:
                import_any(text, None)
            self.assertIn("Import them into Authora for VS Code", str(cm.exception))

    def test_dedupe(self):
        a = new_entry(issuer="GitHub", account="me", secret=S)
        b = new_entry(issuer="GitHub", account="me", secret=S.lower())
        c = new_entry(issuer="AWS", account="me", secret=S)
        added, dup = dedupe([a], [b, c])
        self.assertEqual(([e.issuer for e in added], dup), (["AWS"], 1))

    def test_unknown_json(self):
        with self.assertRaises(ValueError):
            import_any('{"hello": 1}', None)


class MigrationLimits(unittest.TestCase):
    def test_overlong_varint_fails_fast(self):
        import base64
        import time
        from authora_helper.migration import parse_migration
        uri = "otpauth-migration://offline?data=" + base64.b64encode(b"\xff" * 40_000).decode()
        t = time.perf_counter()
        with self.assertRaises(ValueError):
            parse_migration(uri)
        self.assertLess(time.perf_counter() - t, 0.05)

    def test_oversized_payload_rejected(self):
        import base64
        from authora_helper.migration import parse_migration
        uri = "otpauth-migration://offline?data=" + base64.b64encode(b"\x00" * (64 * 1024 + 1)).decode()
        with self.assertRaisesRegex(ValueError, "too large"):
            parse_migration(uri)


class MalformedRecords(unittest.TestCase):
    """One bad record is counted as failed; the good ones still import."""

    def check(self, text, good=1, failed=1):
        r = import_any(text if isinstance(text, str) else json.dumps(text), None)
        self.assertEqual((len(r.entries), r.failed), (good, failed))
        return r

    # An out-of-range counter is normalised to 0 like any other out-of-range number (as in otp.ts).
    def test_huge_counter_andotp(self):
        r = self.check([{"type": "totp", "secret": S, "label": "Good:me"},
                        {"type": "HOTP", "secret": S, "label": "Big:me", "counter": 10 ** 400}, 5], good=2)
        self.assertEqual(r.entries[1].counter, 0)

    def test_huge_counter_otpauth_line(self):
        r = self.check(f"otpauth://totp/A:b?secret={S}\notpauth://hotp/B:c?secret={S}&counter=" + "9" * 400 +
                       "\notpauth://totp/C?secret=@@@", good=2)
        self.assertEqual(r.entries[1].counter, 0)

    def test_non_dict_2fas_service(self):
        self.check({"services": [{"secret": S, "name": "ok"}, 5, "x", None]}, failed=3)

    def test_non_dict_aegis_entry(self):
        self.check({"db": {"entries": [{"type": "totp", "info": {"secret": S}, "issuer": "ok"}, 7, {"info": 3}]}}, failed=2)

    def test_chrome_unicode_index(self):
        r = import_any(json.dumps({"a": {"secret": S, "index": "²"}, "b": {"secret": S, "issuer": "B", "index": "1"}}), None)
        self.assertEqual(len(r.entries), 2)
