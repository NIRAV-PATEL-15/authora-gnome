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

    Lookups never unlock the keyring: a locked keyring would otherwise pop an unlock prompt and stall
    the helper. A locked or missing keyring simply means "no PIN" and the master password is used."""

    ATTRS = {"kind": "pin-pepper"}

    def __init__(self):
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
        self.Secret = Secret
        self.schema = Secret.Schema.new("org.authora.gnome", Secret.SchemaFlags.NONE,
                                        {"kind": Secret.SchemaAttributeType.STRING})

    def get(self):
        S = self.Secret
        try:
            service = S.Service.get_sync(S.ServiceFlags.NONE, None)
            items = service.search_sync(self.schema, self.ATTRS, S.SearchFlags.NONE, None)  # no UNLOCK flag
            for item in items:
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
        try:
            ok = self.Secret.password_store_sync(self.schema, self.ATTRS, self.Secret.COLLECTION_DEFAULT,
                                                 "Authora for GNOME (PIN key)", base64.b64encode(b).decode(), None)
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            raise KeyringError("Couldn't save the PIN key in GNOME Keyring. Make sure your login keyring is unlocked.")

    def delete(self):
        try:
            self.Secret.password_clear_sync(self.schema, self.ATTRS, None)
        except Exception:  # noqa: BLE001
            pass
