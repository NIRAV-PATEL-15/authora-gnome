import base64
import json
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, "..", "authora-helper")
FIX = os.path.join(HERE, "fixtures")
URI = "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"


class Helper:
    def __init__(self):
        self.dir = tempfile.mkdtemp()
        env = dict(os.environ, AUTHORA_DATA_DIR=self.dir, AUTHORA_FAST_KDF="1", AUTHORA_MEMORY_KEYRING="1",
                   AUTHORA_TESTING="1")
        self.p = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=env, text=True, bufsize=1)
        self.n = 0

    def raw(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def call(self, op, **args):
        self.n += 1
        r = self.raw(json.dumps({"id": self.n, "op": op, **args}))
        assert r["id"] == self.n, r
        return r

    def ok(self, op, **args):
        r = self.call(op, **args)
        assert r["ok"], r
        return r["result"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(5)
        self.p.stdout.close()
        self.p.stderr.close()


class Server(unittest.TestCase):
    def setUp(self):
        self.h = Helper()

    def tearDown(self):
        self.h.close()

    def test_full_flow(self):
        h = self.h
        self.assertEqual(h.ok("status")["state"], "setup")
        r = h.call("setup", password="weak", pin="482913")
        self.assertEqual(r["error"]["code"], "password_rules")
        r = h.call("setup", password="Short#1a", pin="482913")
        self.assertEqual(r["error"]["code"], "password_rules")
        r = h.call("setup", password="Password123!", pin="482913")
        self.assertEqual(r["error"], {"code": "password_rules", "message": "That password is too common"})
        r = h.call("setup", password="Tiger#482913x", pin="482913")
        self.assertEqual(r["error"], {"code": "password_rules", "message": "Your master password can't contain your PIN"})
        h.ok("setup", password="Secret#1234", pin="482913")
        st = h.ok("status")
        self.assertEqual((st["state"], st["pin"]["available"]), ("unlocked", True))
        self.assertEqual(h.ok("list")["entries"], [])
        self.assertEqual(h.ok("addUri", text=URI), {"added": 1, "duplicates": 0, "failed": 0})
        self.assertEqual(h.ok("addUri", text=URI)["duplicates"], 1)
        [e] = h.ok("list")["entries"]
        self.assertRegex(e["code"], r"^\d{6}$")
        self.assertTrue(1 <= e["remaining"] <= 30)
        self.assertNotIn("secret", e)
        self.assertEqual(h.ok("copy", entryId=e["id"])["code"], e["code"])
        h.ok("lock")
        self.assertEqual(h.call("list")["error"]["code"], "locked")
        errs = [h.call("unlockPin", pin="000001")["error"] for _ in range(3)]
        self.assertEqual([x["triesBeforeLock"] for x in errs], [2, 1, 0])
        locked = h.call("unlockPin", pin="482913")["error"]
        self.assertEqual(locked["code"], "pin_locked")
        self.assertGreater(locked["waitMs"], 0)
        self.assertGreater(h.ok("status")["pin"]["lockedMs"], 0)
        self.assertEqual(h.ok("unlockPassword", password="Secret#1234"), {"pinAvailable": True})
        self.assertEqual(h.ok("status")["pin"]["failures"], 0)

    def test_bad_lines_do_not_kill_helper(self):
        h = self.h
        self.assertEqual(h.raw("nonsense")["error"]["code"], "bad_request")
        self.assertEqual(h.raw("{}")["error"]["code"], "bad_request")
        self.assertEqual(h.raw('{"id": 1, "op": "zzz"}')["error"]["code"], "unknown_op")
        self.assertEqual(h.raw('{"id": 2, "op": "setup", "password": 5, "pin": []}')["error"]["code"], "bad_request")
        self.assertEqual(h.ok("status")["state"], "setup")

    def test_qr_import_export_settings(self):
        h = self.h
        h.ok("setup", password="Secret#1234", pin="482913")
        png = base64.b64encode(open(os.path.join(FIX, "qr-otpauth.png"), "rb").read()).decode()
        self.assertEqual(h.ok("addQr", pngBase64=png)["added"], 1)
        self.assertEqual(h.call("addQr", pngBase64=base64.b64encode(b"x").decode())["error"]["code"], "no_qr")
        backup = os.path.join(FIX, "authora-backup.json")
        self.assertEqual(h.call("import", path=backup)["error"]["code"], "needs_password")
        self.assertEqual(h.call("import", path=backup, password="bad")["error"]["code"], "wrong_password")
        self.assertEqual(h.ok("import", path=backup, password="Fixture#1")["added"], 6)
        out = os.path.join(h.dir, "out.authora")
        self.assertEqual(h.call("export", path=out, password="Wrong#999")["error"]["code"], "wrong_password")
        h.ok("export", path=out, password="Secret#1234")
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        self.assertEqual(h.ok("getSettings"), {"autoLockMinutes": 15, "clipboardClearSeconds": 30})
        h.ok("setSetting", key="autoLockMinutes", value=5)
        self.assertEqual(h.call("setSetting", key="autoLockMinutes", value=7)["error"]["code"], "bad_request")
        self.assertEqual(h.ok("getSettings")["autoLockMinutes"], 5)

    def test_entry_ops_and_manual(self):
        h = self.h
        h.ok("setup", password="Secret#1234", pin="482913")
        r = h.ok("addManual", entry={"issuer": "Bank", "account": "card", "secret": "JBSWY3DPEHPK3PXP", "type": "hotp"})
        self.assertEqual(r["added"], 1)
        self.assertEqual(h.call("addManual", entry={"issuer": "X", "secret": "!!!"})["error"]["code"], "bad_request")
        [e] = h.ok("list")["entries"]
        self.assertTrue(e["counterBased"])
        self.assertIsNone(e["remaining"])
        before = e["code"]
        h.ok("next", entryId=e["id"])
        self.assertNotEqual(h.ok("list")["entries"][0]["code"], before)
        h.ok("update", entryId=e["id"], issuer="Bank2", account="c")
        self.assertEqual(h.ok("list")["entries"][0]["issuer"], "Bank2")
        self.assertEqual(h.call("delete", entryId="nope")["error"]["code"], "not_found")
        h.ok("delete", entryId=e["id"])
        self.assertEqual(h.ok("list")["entries"], [])
        self.assertEqual(h.call("setPin", pin="123456")["error"]["code"], "weak_pin")
        h.ok("setPin", pin="730215")
        h.ok("changePassword", old="Secret#1234", new="Better#2345")
        h.ok("lock")
        h.ok("unlockPin", pin="730215")


class Limits(unittest.TestCase):
    def setUp(self):
        self.h = Helper()
        self.h.ok("setup", password="Secret#1234", pin="482913")

    def tearDown(self):
        self.h.close()

    def _lines(self, n, start=0):
        from authora_helper.b32 import b32encode
        return "".join(f"otpauth://totp/A{i}?secret={b32encode(i.to_bytes(5, 'big')).rstrip('=')}\n"
                       for i in range(start, start + n))

    def test_import_over_entry_cap_adds_nothing(self):
        h = self.h
        h.ok("addUri", text=URI)
        path = os.path.join(h.dir, "many.txt")
        with open(path, "w") as f:
            f.write(self._lines(1000))
        err = h.call("import", path=path)["error"]
        self.assertEqual(err["code"], "too_many")
        self.assertIn("1000", err["message"])
        self.assertEqual(len(h.ok("list")["entries"]), 1)

    def test_import_up_to_entry_cap_is_allowed(self):
        h = self.h
        path = os.path.join(h.dir, "many.txt")
        with open(path, "w") as f:
            f.write(self._lines(1000))
        self.assertEqual(h.ok("import", path=path)["added"], 1000)
        self.assertEqual(h.call("addUri", text=URI)["error"]["code"], "too_many")


class ImportSpecialFiles(unittest.TestCase):
    def setUp(self):
        self.h = Helper()
        self.h.ok("setup", password="Secret#1234", pin="482913")

    def tearDown(self):
        self.h.p.kill()
        self.h.close()

    def _import_within(self, path, seconds=1.0):
        import threading
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.h.call("import", path=path)), daemon=True)
        t.start()
        t.join(seconds)
        self.assertIn("r", out, "helper did not answer in time")
        return out["r"]

    def test_fifo_is_refused(self):
        fifo = os.path.join(self.h.dir, "backup.json")
        os.mkfifo(fifo)
        self.assertEqual(self._import_within(fifo)["error"]["code"], "bad_request")

    def test_symlink_to_dev_zero_is_refused(self):
        link = os.path.join(self.h.dir, "backup2.json")
        os.symlink("/dev/zero", link)
        self.assertEqual(self._import_within(link)["error"]["code"], "bad_request")

    def test_oversized_regular_file_is_refused(self):
        big = os.path.join(self.h.dir, "big.json")
        with open(big, "wb") as f:
            f.write(b" " * 2_000_001)
        self.assertEqual(self._import_within(big)["error"]["code"], "bad_request")


class DataDir(unittest.TestCase):
    def _build(self, path):
        from unittest import mock
        from authora_helper import server
        env = {"AUTHORA_DATA_DIR": path, "AUTHORA_MEMORY_KEYRING": "1", "AUTHORA_TESTING": "1"}
        with mock.patch.dict(os.environ, env):
            return server.build_vault()

    def test_lax_existing_dir_is_tightened(self):
        d = tempfile.mkdtemp()
        os.chmod(d, 0o777)
        self._build(d)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)

    def test_symlinked_dir_is_refused(self):
        from authora_helper.server import DataDirError
        real = tempfile.mkdtemp()
        link = os.path.join(tempfile.mkdtemp(), "authora-gnome")
        os.symlink(real, link)
        with self.assertRaises(DataDirError):
            self._build(link)

    def test_refused_dir_is_reported_on_every_request(self):
        real = tempfile.mkdtemp()
        link = os.path.join(tempfile.mkdtemp(), "authora-gnome")
        os.symlink(real, link)
        env = dict(os.environ, AUTHORA_DATA_DIR=link, AUTHORA_MEMORY_KEYRING="1", AUTHORA_TESTING="1")
        p = subprocess.run([HELPER], input='{"id": 1, "op": "status"}\n', capture_output=True, text=True,
                           env=env, timeout=20)
        r = json.loads(p.stdout.splitlines()[0])
        self.assertEqual((r["id"], r["ok"], r["error"]["code"]), (1, False, "data_dir"))
        self.assertIn(link, r["error"]["message"])
        self.assertEqual(os.listdir(real), [])


class TestKnobs(unittest.TestCase):
    """AUTHORA_FAST_KDF / AUTHORA_MEMORY_KEYRING only count together with AUTHORA_TESTING=1."""

    def _build(self, **env):
        from unittest import mock
        from authora_helper import server
        base = {k: v for k, v in os.environ.items() if not k.startswith("AUTHORA_")}
        base.update(AUTHORA_DATA_DIR=tempfile.mkdtemp(), **env)
        with mock.patch.dict(os.environ, base, clear=True), \
                mock.patch.object(server, "SecretPepperStore") as real_keyring:
            real_keyring.return_value = server.MemoryPepperStore()  # never touch the user's keyring here
            return server.build_vault(), real_keyring

    def test_knobs_ignored_without_testing_flag(self):
        v, real_keyring = self._build(AUTHORA_FAST_KDF="1", AUTHORA_MEMORY_KEYRING="1")
        real_keyring.assert_called_once()
        v.setup("Secret#1234", "482913")
        with open(v.path) as f:
            doc = json.load(f)
        self.assertEqual((doc["master"]["kdf"]["m"], doc["pin"]["kdf"]["m"]), (65536, 65536))

    def test_knobs_honoured_with_testing_flag(self):
        v, real_keyring = self._build(AUTHORA_FAST_KDF="1", AUTHORA_MEMORY_KEYRING="1", AUTHORA_TESTING="1")
        real_keyring.assert_not_called()
        self.assertEqual(v.cost["m"], 1024)


class ImportErrors(unittest.TestCase):
    def setUp(self):
        self.h = Helper()
        self.h.ok("setup", password="Secret#1234", pin="482913")

    def tearDown(self):
        self.h.close()

    def _import(self, content):
        path = os.path.join(self.h.dir, "x.json")
        with open(path, "w") as f:
            f.write(content if isinstance(content, str) else json.dumps(content))
        return self.h.call("import", path=path)

    def test_bad_record_does_not_abort_import(self):
        good = {"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "label": "Good:me"}
        r = self._import([good, {"type": "HOTP", "secret": "JBSWY3DPEHPK3PXP", "counter": 10 ** 400}])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["result"]["failed"], 0 if r["result"]["added"] == 2 else 1)
        r = self._import({"services": [{"secret": "GEZDGNBVGY3TQOJQ", "name": "ok"}, 5]})
        self.assertEqual((r["result"]["added"], r["result"]["failed"]), (1, 1))

    def test_deep_nesting_is_bad_request(self):
        r = self._import("[" * 100000 + "]" * 100000)
        self.assertEqual(r["error"]["code"], "bad_request")

    def test_parse_errors_use_fixed_messages(self):
        r = self._import({"a": {"secret": "JBSWY3DPEHPK3PXP", "index": "²", "encrypted": False}, "b": 1})
        self.assertTrue(r["ok"], r)
        r = self._import({"foo": "bar"})
        self.assertEqual(r["error"], {"code": "bad_request", "message": "That isn't a backup Authora can read"})


class SafeErrors(unittest.TestCase):
    """Ops that carry secrets never answer with a generic 'Something went wrong' for known problems."""

    def setUp(self):
        self.h = Helper()
        self.h.ok("setup", password="Secret#1234", pin="482913")

    def tearDown(self):
        self.h.close()

    def test_unreadable_vault_files(self):
        h = self.h
        h.ok("addUri", text=URI)
        h.ok("lock")
        for name in ("vault.json", "vault.json.bak"):
            with open(os.path.join(h.dir, name), "w") as f:
                f.write("{garbage")
        self.assertEqual(h.ok("status")["state"], "locked")
        for op, args in (("unlockPassword", {"password": "Secret#1234"}), ("unlockPin", {"pin": "482913"})):
            err = h.call(op, **args)["error"]
            self.assertEqual(err["code"], "vault_damaged", op)
            self.assertIn("damaged", err["message"])

    def test_export_to_a_directory_or_unwritable_place(self):
        h = self.h
        for path, word in ((h.dir, "folder"), ("/proc/authora-test.authora", "save")):
            err = h.call("export", path=path, password="Secret#1234")["error"]
            self.assertEqual(err["code"], "bad_request", path)
            self.assertIn(word, err["message"])

    def test_disk_errors_on_secret_ops(self):
        from unittest import mock
        from authora_helper import server
        srv = server.Server(mock.Mock(**{"set_pin.side_effect": OSError(28, "No space left on device", "/x/vault.json.tmp"),
                                         "unlock_password.side_effect": PermissionError(13, "denied", "/x/state.json")}))
        for op, args in (("setPin", {"pin": "730215"}), ("unlockPassword", {"password": "Secret#1234"})):
            err = srv.handle(json.dumps({"id": 1, "op": op, **args}))["error"]
            self.assertEqual(err["code"], "io", op)
            self.assertNotIn("/x/", err["message"])

    def test_keyring_failure_on_set_pin(self):
        from unittest import mock
        from authora_helper import server
        from authora_helper.keyring import KeyringError
        srv = server.Server(mock.Mock(**{"set_pin.side_effect": KeyringError("Couldn't give the PIN key to GNOME Keyring.")}))
        r = srv.handle(json.dumps({"id": 1, "op": "setPin", "pin": "730215"}))
        self.assertEqual(r["error"]["code"], "keyring")
        self.assertIn("GNOME Keyring", r["error"]["message"])


class ServerRobustness(unittest.TestCase):
    def test_invalid_utf8_and_deep_json_do_not_kill_helper(self):
        h = Helper()
        try:
            h.p.stdin.close()
            h.p.stdout.close()
            env = dict(os.environ, AUTHORA_DATA_DIR=h.dir, AUTHORA_FAST_KDF="1", AUTHORA_MEMORY_KEYRING="1",
                   AUTHORA_TESTING="1")
            p = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
            out, _ = p.communicate(b"\xff\xfe bad\n" + b"[" * 100000 + b"\n" + b'{"id": 7, "op": "status"}\n', timeout=20)
            lines = [json.loads(x) for x in out.decode().splitlines()]
            self.assertEqual([l["error"]["code"] for l in lines[:2]], ["bad_request", "bad_request"])
            self.assertEqual((lines[2]["id"], lines[2]["ok"]), (7, True))
        finally:
            h.p.wait(5)
            h.p.stderr.close()
