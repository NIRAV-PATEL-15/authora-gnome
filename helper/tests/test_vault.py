import base64
import json
import os
import shutil
import tempfile
import unittest

from authora_helper.crypto import FAST_KDF, WrongPasswordError, open_envelope
from authora_helper.keyring import MemoryPepperStore
from authora_helper.otp import new_entry
from authora_helper.state import PIN_LOCK_MS, PinLocked, State
from authora_helper.vault import PinUnavailable, Vault, WrongPin

PW, PIN = "Secret#1234", "482913"
SECRET = "JBSWY3DPEHPK3PXP"


class Clock:
    t = 1_000_000

    def __call__(self):
        return self.t


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.clock = Clock()
        self.pepper = MemoryPepperStore()
        self.v = self.make(self.dir, self.pepper)

    def make(self, d, pepper):
        return Vault(d, pepper, State(os.path.join(d, "state.json"), now=self.clock), cost=FAST_KDF)

    def setup_vault(self):
        self.v.setup(PW, PIN)
        self.v.add(new_entry(issuer="GitHub", account="me", secret=SECRET))
        self.v.lock()

    def wrong(self):
        with self.assertRaises((WrongPin, PinLocked)) as cm:
            self.v.unlock_pin("000001")
        return cm.exception

    def test_setup_then_unlock_with_pin_and_password(self):
        self.setup_vault()
        self.assertTrue(self.v.exists())
        self.assertFalse(self.v.is_unlocked)
        self.v.unlock_pin(PIN)
        self.assertEqual([e.issuer for e in self.v.entries()], ["GitHub"])
        self.v.lock()
        self.v.unlock_password(PW)
        self.assertEqual(len(self.v.entries()), 1)

    def test_setup_validates(self):
        for pw, pin, code in [("weak", PIN, "password_rules"), (PW, "12345", "pin_format"), (PW, "123456", "weak_pin")]:
            with self.assertRaises(ValueError) as cm:
                self.make(tempfile.mkdtemp(), MemoryPepperStore()).setup(pw, pin)
            self.assertEqual(str(cm.exception), code)

    def test_vault_file_has_no_plaintext(self):
        self.setup_vault()
        raw = open(os.path.join(self.dir, "vault.json")).read()
        self.assertNotIn("JBSWY3DP", raw)
        self.assertNotIn("GitHub", raw)
        self.assertEqual(os.stat(os.path.join(self.dir, "vault.json")).st_mode & 0o777, 0o600)

    def test_wrong_pin_counts_then_locks_then_erases(self):
        self.setup_vault()
        e = self.wrong()
        self.assertEqual((e.tries_before_lock, e.failures, e.erased), (2, 1, False))
        self.wrong(); self.wrong()
        self.assertIsInstance(self.wrong(), PinLocked)
        self.clock.t += PIN_LOCK_MS + 1
        for _ in range(3):
            self.wrong()
        self.clock.t += PIN_LOCK_MS + 1
        self.wrong(); self.wrong()
        last = self.wrong()
        self.assertTrue(last.erased)
        self.assertFalse(self.v.has_pin())
        self.assertIsNone(self.pepper.get())
        with self.assertRaises(PinUnavailable):
            self.v.unlock_pin(PIN)
        self.v.unlock_password(PW)
        self.assertEqual(len(self.v.entries()), 1)

    def _fail_nine_times(self):
        last = None
        for i in range(9):
            if i and i % 3 == 0:
                self.clock.t += PIN_LOCK_MS + 1
            last = self.wrong()
        return last

    def test_pin_limit_holds_even_if_erase_fails(self):
        self.setup_vault()
        from unittest import mock
        with mock.patch.object(Vault, "erase_pin", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self._fail_nine_times()
            with self.assertRaises(PinUnavailable):
                self.v.unlock_pin(PIN)  # 10th attempt, correct PIN: must not be tested
        self.assertFalse(self.v.is_unlocked)
        with self.assertRaises(PinUnavailable):
            self.v.unlock_pin(PIN)  # erase now works and runs before any PIN check
        self.assertIsNone(self.pepper.get())
        self.assertFalse(self.v.is_unlocked)

    def test_erased_pin_slot_does_not_survive_in_bak(self):
        self.setup_vault()
        self.assertTrue(self._fail_nine_times().erased)
        for name in ("vault.json", "vault.json.bak"):
            with open(os.path.join(self.dir, name)) as f:
                self.assertIsNone(json.load(f)["pin"], name)

    def test_password_policy_on_setup_and_change_only(self):
        for bad in ("Short#1a", "Password123!", "Tiger#482913x"):
            with self.assertRaises(ValueError, msg=bad):
                Vault(tempfile.mkdtemp(), MemoryPepperStore(), State(os.path.join(tempfile.mkdtemp(), "s.json")),
                      cost=FAST_KDF).setup(bad, PIN)
        self.setup_vault()
        self.v.unlock_password(PW)
        with self.assertRaises(ValueError):
            self.v.change_password(PW, "Short#1a")

    def test_existing_short_password_still_unlocks(self):
        from authora_helper.crypto import password_bytes
        self.setup_vault()
        self.v.unlock_password(PW)
        doc = self.v._read()
        doc["master"] = self.v._wrap(password_bytes("Ab1!xy"), self.v._dek)  # set under the old 6-char rules
        self.v._write(doc)
        self.v.lock()
        self.v.unlock_password("Ab1!xy")
        self.assertTrue(self.v.is_unlocked)

    def test_correct_pin_resets_failures(self):
        self.setup_vault()
        self.wrong(); self.wrong()
        self.v.unlock_pin(PIN)
        self.assertEqual(self.v.state.pin_status()["failures"], 0)

    def test_missing_pepper_falls_back_to_master(self):
        self.setup_vault()
        self.pepper.delete()
        self.assertFalse(self.v.has_pin())
        with self.assertRaises(PinUnavailable):
            self.v.unlock_pin(PIN)
        self.v.unlock_password(PW)
        self.assertEqual(len(self.v.entries()), 1)

    def test_copied_file_without_pepper_cannot_use_pin(self):
        self.setup_vault()
        other = tempfile.mkdtemp()
        shutil.copy(os.path.join(self.dir, "vault.json"), os.path.join(other, "vault.json"))
        stolen = self.make(other, MemoryPepperStore())
        with self.assertRaises(PinUnavailable):
            stolen.unlock_pin(PIN)

    def test_wrong_password_throttles(self):
        self.setup_vault()
        for _ in range(3):
            with self.assertRaises(WrongPasswordError):
                self.v.unlock_password("Wrong#123")
        from authora_helper.state import Throttled
        with self.assertRaises(Throttled):
            self.v.unlock_password(PW)

    def test_change_pin_and_password_rewrap_without_reencrypting_data(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        self.v.set_pin("730215")  # re-seals the data: it carries the new PIN pepper
        before = json.load(open(os.path.join(self.dir, "vault.json")))["data"]["ct"]
        self.v.change_password(PW, "Better#2345")
        after = json.load(open(os.path.join(self.dir, "vault.json")))["data"]["ct"]
        self.assertEqual(before, after)
        self.v.lock()
        self.v.unlock_pin("730215")
        self.v.lock()
        self.v.unlock_password("Better#2345")
        with self.assertRaises(WrongPasswordError):
            self.v.change_password(PW, "Other#33")

    def test_set_pin_after_erase_restores_pin(self):
        self.setup_vault()
        self.v.unlock_password(PW)
        self.v.erase_pin()
        self.assertFalse(self.v.has_pin())
        self.v.set_pin("730215")
        self.v.lock()
        self.v.unlock_pin("730215")

    def test_entry_ops(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        e = self.v.entries()[0]
        self.v.update(e.id, "GH", "you")
        h = new_entry(type="hotp", issuer="Bank", secret=SECRET)
        self.v.add(h)
        self.v.next_counter(h.id)
        self.v.lock(); self.v.unlock_pin(PIN)
        es = {x.issuer: x for x in self.v.entries()}
        self.assertEqual((es["GH"].account, es["Bank"].counter), ("you", 1))
        self.v.delete(h.id)
        self.assertEqual(len(self.v.entries()), 1)
        with self.assertRaises(KeyError):
            self.v.delete("nope")

    def test_corrupt_main_uses_bak(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        self.v.add(new_entry(issuer="AWS", secret=SECRET))  # creates .bak of the previous version
        self.v.lock()
        open(os.path.join(self.dir, "vault.json"), "w").write("{garbage")
        self.v.unlock_pin(PIN)
        self.assertEqual([e.issuer for e in self.v.entries()], ["GitHub"])

    def _corrupt_data(self, name):
        path = os.path.join(self.dir, name)
        doc = json.load(open(path))
        ct = bytearray(base64.b64decode(doc["data"]["ct"]))
        ct[0] ^= 0xFF  # still a well-formed box, but it won't decrypt
        doc["data"]["ct"] = base64.b64encode(bytes(ct)).decode()
        json.dump(doc, open(path, "w"))

    def test_corrupt_data_falls_back_to_bak_and_is_not_a_wrong_pin(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        self.v.add(new_entry(issuer="AWS", secret=SECRET))  # .bak now holds the GitHub-only version
        self.v.lock()
        self._corrupt_data("vault.json")
        self.v.unlock_pin(PIN)
        self.assertEqual([e.issuer for e in self.v.entries()], ["GitHub"])
        self.assertEqual(self.v.state.pin_status()["failures"], 0)
        self.v.lock()
        self.v.unlock_password(PW)
        self.assertEqual([e.issuer for e in self.v.entries()], ["GitHub"])

    def test_corrupt_data_everywhere_is_reported_and_not_counted(self):
        from authora_helper.vault import VaultDamaged
        self.setup_vault()
        self.v.unlock_pin(PIN)
        self.v.add(new_entry(issuer="AWS", secret=SECRET))
        self.v.lock()
        self._corrupt_data("vault.json")
        self._corrupt_data("vault.json.bak")
        with self.assertRaises(VaultDamaged):
            self.v.unlock_pin(PIN)
        self.assertEqual(self.v.state.pin_status()["failures"], 0)
        with self.assertRaises(VaultDamaged):
            self.v.unlock_password(PW)
        self.assertEqual(self.v.state.password_wait_ms(), 0)
        self.assertFalse(self.v.is_unlocked)

    def test_locked_vault_refuses_data_access(self):
        self.setup_vault()
        from authora_helper.vault import VaultLocked
        with self.assertRaises(VaultLocked):
            self.v.entries()

    def test_export_backup_opens_with_authora_envelope(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        with self.assertRaises(WrongPasswordError):
            self.v.export_backup("Wrong#123")
        out = json.loads(self.v.export_backup(PW))
        self.assertEqual(open_envelope(out, PW)["entries"][0]["secret"], SECRET)


class ReviewFixes(VaultTests):
    def test_old_master_password_does_not_open_bak_after_change(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        self.v.change_password(PW, "Better#2345")
        bak = json.load(open(os.path.join(self.dir, "vault.json.bak")))
        from authora_helper.crypto import derive_key, decrypt, password_bytes
        with self.assertRaises(WrongPasswordError):
            decrypt(bak["master"], derive_key(password_bytes(PW), bak["master"]["kdf"]))

    def test_master_password_checks_are_throttled_while_unlocked(self):
        self.setup_vault()
        self.v.unlock_pin(PIN)
        from authora_helper.state import Throttled
        for _ in range(3):
            with self.assertRaises(WrongPasswordError):
                self.v.change_password("Guess#123", "Better#2345")
        with self.assertRaises(Throttled):
            self.v.export_backup(PW)
