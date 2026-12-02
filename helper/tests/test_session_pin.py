"""V1: the PIN only works within a login session. The pepper lives in the keyring's in-memory session collection
and inside the encrypted vault data, never in a persistent keyring."""
import base64
import json
import os
import shutil
import tempfile
import unittest

from authora_helper.crypto import FAST_KDF, decrypt
from authora_helper.keyring import MemoryPepperStore, SecretPepperStore
from authora_helper.state import State
from authora_helper.vault import PinUnavailable, Vault

PW, PIN = "Secret#1234", "482913"


class SessionStore(MemoryPepperStore):
    """The keyring's session collection: survives lock/unlock, wiped at logout or reboot."""

    def logout(self):
        self.delete()


class SessionPin(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.session = SessionStore()
        self.v = self.make(self.dir, self.session)
        self.v.setup(PW, PIN)
        self.v.lock()

    @staticmethod
    def make(d, store):
        return Vault(d, store, State(os.path.join(d, "state.json")), cost=FAST_KDF)

    def doc(self, name="vault.json"):
        with open(os.path.join(self.dir, name)) as f:
            return json.load(f)

    def data(self, name="vault.json"):
        return json.loads(decrypt(self.doc(name)["data"], self.v._dek))

    def test_pin_needs_one_master_unlock_per_login_session(self):
        self.v.unlock_pin(PIN)
        self.v.lock()
        self.session.logout()
        self.assertFalse(self.v.has_pin())
        with self.assertRaises(PinUnavailable):
            self.v.unlock_pin(PIN)
        self.assertEqual(self.v.state.pin_status()["failures"], 0, "a missing session pepper is not a wrong PIN")
        self.v.unlock_password(PW)
        self.v.lock()
        self.assertTrue(self.v.has_pin())
        self.v.unlock_pin(PIN)  # same PIN as before, no new PIN needed
        self.assertTrue(self.v.is_unlocked)

    def test_status_tells_a_set_pin_from_no_pin(self):
        from authora_helper.server import Server
        srv = Server(self.v)
        self.assertEqual(srv.op_status({})["pin"]["configured"], True)
        self.session.logout()
        pin = srv.op_status({})["pin"]
        self.assertEqual((pin["available"], pin["configured"]), (False, True))
        self.v.erase_pin()
        self.assertEqual(srv.op_status({})["pin"]["configured"], False)

    def test_stolen_data_dir_cannot_use_the_pin(self):
        other = os.path.join(tempfile.mkdtemp(), "copy")
        shutil.copytree(self.dir, other)
        stolen = self.make(other, SessionStore())  # a fresh boot: nothing in the session collection
        self.assertFalse(stolen.has_pin())
        with self.assertRaises(PinUnavailable):
            stolen.unlock_pin(PIN)
        self.assertFalse(stolen.is_unlocked)

    def test_pepper_is_only_in_the_session_and_inside_encrypted_data(self):
        pepper = self.session.get()
        self.assertEqual(len(pepper), 32)
        b64 = base64.b64encode(pepper).decode()
        for name in os.listdir(self.dir):
            with open(os.path.join(self.dir, name), "rb") as f:
                self.assertNotIn(b64.encode(), f.read(), name)
        self.v.unlock_password(PW)
        self.assertEqual(self.data()["pinPepper"], b64)

    def test_set_pin_writes_the_vault_before_the_session_pepper(self):
        self.v.unlock_password(PW)
        old_salt = self.doc()["pin"]["kdf"]["salt"]
        seen = {}
        real_set = self.session.set

        def set_(b):
            seen["salt"] = self.doc()["pin"]["kdf"]["salt"]
            seen["pepper"] = self.data()["pinPepper"]
            real_set(b)
        self.session.set = set_
        self.v.set_pin("730215")
        self.assertNotEqual(seen["salt"], old_salt, "new slot was on disk before the pepper went to the keyring")
        self.assertEqual(seen["pepper"], base64.b64encode(self.session.get()).decode())
        self.assertNotEqual(self.doc("vault.json.bak")["pin"]["kdf"]["salt"], old_salt, "old slot rotated out of .bak")
        self.v.lock()
        self.v.unlock_pin("730215")

    def test_erase_pin_removes_slot_pepper_and_session_copy(self):
        self.v.unlock_password(PW)
        self.v.erase_pin()
        self.assertIsNone(self.session.get())
        for name in ("vault.json", "vault.json.bak"):
            self.assertIsNone(self.doc(name)["pin"], name)
            self.assertNotIn("pinPepper", self.data(name), name)

    def test_legacy_vault_without_data_pepper_drops_its_pin_slot_on_password_unlock(self):
        self.v.unlock_password(PW)
        self.v._pin_pepper = None  # a vault from before: the pepper lived only in the login keyring
        self.v._save()
        self.v.lock()
        self.session.logout()
        self.v.unlock_password(PW)
        self.assertIsNone(self.doc()["pin"])
        self.assertIsNone(self.doc("vault.json.bak")["pin"])
        self.assertFalse(self.v.has_pin())
        self.v.set_pin("730215")
        self.v.lock()
        self.v.unlock_pin("730215")


# ---- SecretPepperStore against a fake libsecret ----
class _Value:
    def __init__(self, text):
        self.text = text

    def get_text(self):
        return self.text


class _Item:
    def __init__(self, keyring, collection, attrs, secret, locked=False):
        self.k, self.collection, self.attrs, self.secret, self.locked = keyring, collection, attrs, secret, locked
        self.path = f"/org/freedesktop/secrets/collection/{collection}/{id(self)}"

    def get_object_path(self):
        return self.path

    def get_locked(self):
        return self.locked

    def load_secret_sync(self, _c):
        if self.locked:
            raise AssertionError("must not read a locked item")

    def get_secret(self):
        return _Value(self.secret)

    def delete_sync(self, _c):
        if self.locked:
            raise AssertionError("must not touch a locked item (could prompt)")
        self.k.items.remove(self)


class FakeSecret:
    COLLECTION_SESSION = "session"
    COLLECTION_DEFAULT = "default"

    class SchemaFlags:
        NONE = 0

    class SchemaAttributeType:
        STRING = 0

    class ServiceFlags:
        NONE = 0

    class CollectionFlags:
        NONE = 0

    class SearchFlags:
        NONE, ALL, UNLOCK, LOAD_SECRETS = 0, 2, 4, 8

    def __init__(self):
        self.items = []
        self.searches = []
        fake = self

        class Schema:
            @staticmethod
            def new(*a):
                return "schema"

        class Collection:
            def __init__(self, name):
                self.name = name

            def get_object_path(self):
                return f"/org/freedesktop/secrets/collection/{self.name}"

            @staticmethod
            def for_alias_sync(_service, alias, _flags, _c):
                return Collection(alias)

            def search_sync(self, _schema, attrs, flags, _c):
                fake.searches.append((self.name, flags))
                return [i for i in fake.items if i.collection == self.name and i.attrs == attrs]

        class Service:
            @staticmethod
            def get_sync(_flags, _c):
                return Service()

            def search_sync(self, _schema, attrs, flags, _c):
                fake.searches.append(("*", flags))
                return [i for i in fake.items if i.attrs == attrs]

        self.Schema, self.Collection, self.Service = Schema, Collection, Service

    def password_store_sync(self, _schema, attrs, collection, _label, value, _c):
        self.items = [i for i in self.items if not (i.collection == collection and i.attrs == attrs)]
        self.items.append(_Item(self, collection, dict(attrs), value))
        return True


class SecretStore(unittest.TestCase):
    PEP = base64.b64encode(b"\x01" * 32).decode()
    OLD = base64.b64encode(b"\x02" * 32).decode()

    def setUp(self):
        self.s = FakeSecret()
        self.store = SecretPepperStore(secret=self.s)

    def test_pepper_goes_to_the_session_collection(self):
        self.store.set(b"\x01" * 32)
        self.assertEqual([(i.collection, i.secret) for i in self.s.items], [("session", self.PEP)])
        self.assertEqual(self.store.get(), b"\x01" * 32)

    def test_reads_only_the_session_collection_and_never_unlocks(self):
        self.s.items.append(_Item(self.s, "login", {"kind": "pin-pepper"}, self.OLD, locked=True))
        self.assertIsNone(self.store.get())
        self.assertTrue(all(not flags & FakeSecret.SearchFlags.UNLOCK for _, flags in self.s.searches))

    def test_old_login_keyring_pepper_is_deleted(self):
        self.s.items.append(_Item(self.s, "login", {"kind": "pin-pepper"}, self.OLD))
        self.s.items.append(_Item(self.s, "login", {"kind": "something-else"}, self.OLD))
        self.store.set(b"\x01" * 32)
        self.assertEqual(self.store.get(), b"\x01" * 32)
        self.assertEqual(sorted((i.collection, i.attrs["kind"]) for i in self.s.items),
                         [("login", "something-else"), ("session", "pin-pepper")])

    def test_locked_login_item_is_left_alone(self):
        self.s.items.append(_Item(self.s, "login", {"kind": "pin-pepper"}, self.OLD, locked=True))
        self.store.set(b"\x01" * 32)  # would raise in the fake if it touched the locked item
        self.assertEqual(self.store.get(), b"\x01" * 32)

    def test_delete_removes_session_pepper(self):
        self.store.set(b"\x01" * 32)
        self.store.delete()
        self.assertIsNone(self.store.get())
        self.assertEqual(self.s.items, [])
