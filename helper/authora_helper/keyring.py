"""The PIN pepper: 32 random bytes kept in the GNOME Keyring, so a copied vault file can't be attacked via the PIN."""
import base64


class KeyringError(Exception):
    """The GNOME Keyring could not store the PIN key."""


class MemoryPepperStore:
    """In-memory stand-in for tests (AUTHORA_MEMORY_KEYRING=1)."""

    def __init__(self):
        self._v = None

    def get(self):
        return self._v

    def set(self, b: bytes):
        self._v = bytes(b)

    def delete(self):
        self._v = None


class SecretPepperStore:
    """libsecret (GNOME Keyring) via PyGObject. Calls are synchronous; they run in the helper, never in the shell.

    The pepper is kept only in the keyring's **session** collection: in memory, never locked, wiped at logout or
    reboot. A copy of the disk (even with the login keyring) therefore never holds it, and after a restart the PIN
    stays unusable until the master password has been entered once (the vault keeps the pepper inside its
    encrypted data and puts it back here). Lookups never unlock anything, so nothing can pop up a prompt."""

    ATTRS = {"kind": "pin-pepper"}

    def __init__(self, secret=None, attrs=None):
        if secret is None:
            import gi
            gi.require_version("Secret", "1")
            from gi.repository import Secret as secret
        self.Secret = secret
        self.attrs = dict(attrs or self.ATTRS)
        self.schema = secret.Schema.new("org.authora.gnome", secret.SchemaFlags.NONE,
                                        {"kind": secret.SchemaAttributeType.STRING})
        self._migrated = False

    def _session(self, service):
        S = self.Secret
        return S.Collection.for_alias_sync(service, S.COLLECTION_SESSION, S.CollectionFlags.NONE, None)

    def _migrate(self, service, session):
        """Older versions kept the pepper in the persistent login keyring: delete any such copy. Locked items
        are skipped (touching them could prompt); they are retried the next time the helper starts."""
        if self._migrated:
            return
        prefix = session.get_object_path().rstrip("/") + "/" if session is not None else None
        try:
            pending = False
            for item in service.search_sync(self.schema, self.attrs, self.Secret.SearchFlags.ALL, None):
                if prefix and item.get_object_path().startswith(prefix):
                    continue
                if item.get_locked():
                    pending = True
                    continue
                try:
                    item.delete_sync(None)
                except Exception:  # noqa: BLE001
                    pending = True
            self._migrated = not pending
        except Exception:  # noqa: BLE001
            pass

    def _session_items(self):
        S = self.Secret
        service = S.Service.get_sync(S.ServiceFlags.NONE, None)
        session = self._session(service)
        self._migrate(service, session)
        if session is None:
            return []
        return session.search_sync(self.schema, self.attrs, S.SearchFlags.ALL, None)  # no UNLOCK flag

    def get(self):
        try:
            for item in self._session_items():
                if item.get_locked():
                    continue
                item.load_secret_sync(None)
                value = item.get_secret()
                if value is None:
                    continue
                b = base64.b64decode(value.get_text() or "", validate=True)
                if len(b) == 32:
                    return b
        except Exception:  # noqa: BLE001 — unavailable keyring == no PIN
            return None
        return None

    def set(self, b: bytes):
        S = self.Secret
        try:
            self._session_items()  # runs the migration first
            ok = S.password_store_sync(self.schema, self.attrs, S.COLLECTION_SESSION,
                                       "Authora for GNOME (PIN key, this session only)", base64.b64encode(b).decode(),
                                       None)
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            raise KeyringError("Couldn't give the PIN key to GNOME Keyring. "
                               "Your PIN will work after your next master-password unlock.")

    def delete(self):
        try:
            for item in self._session_items():
                try:
                    item.delete_sync(None)
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            pass
