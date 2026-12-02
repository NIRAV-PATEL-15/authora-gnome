"""The PIN pepper: 32 random bytes kept in the GNOME Keyring, so a copied vault file can't be attacked via the PIN."""
import base64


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
    """libsecret (GNOME Keyring) via PyGObject. Calls are synchronous; they run in the helper, never in the shell."""

    ATTRS = {"kind": "pin-pepper"}

    def __init__(self):
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
        self.Secret = Secret
        self.schema = Secret.Schema.new("org.authora.gnome", Secret.SchemaFlags.NONE,
                                        {"kind": Secret.SchemaAttributeType.STRING})

    def get(self):
        try:
            v = self.Secret.password_lookup_sync(self.schema, self.ATTRS, None)
        except Exception:  # keyring locked / unavailable: the PIN is simply unavailable
            return None
        if not v:
            return None
        try:
            b = base64.b64decode(v, validate=True)
        except ValueError:
            return None
        return b if len(b) == 32 else None

    def set(self, b: bytes):
        ok = self.Secret.password_store_sync(self.schema, self.ATTRS, self.Secret.COLLECTION_DEFAULT,
                                             "Authora for GNOME (PIN key)", base64.b64encode(b).decode(), None)
        if not ok:
            raise RuntimeError("Could not store the PIN key in the keyring")

    def delete(self):
        try:
            self.Secret.password_clear_sync(self.schema, self.ATTRS, None)
        except Exception:
            pass
