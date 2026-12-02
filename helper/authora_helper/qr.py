"""QR decoding via a short-lived `gjs` subprocess running jsQR (no Python QR library needed)."""
import os
import subprocess
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_CANDIDATES = (
    os.path.join(_HERE, "..", "..", "qr", "decode.js"),               # installed: <ext>/helper/authora_helper -> <ext>/qr
    os.path.join(_HERE, "..", "..", "extension", "qr", "decode.js"),  # source checkout
)


def _script():
    env = os.environ.get("AUTHORA_QR_SCRIPT")
    if env:
        return env
    for c in _CANDIDATES:
        if os.path.exists(c):
            return os.path.abspath(c)
    raise FileNotFoundError("decode.js not found")


def decode_png(png: bytes, gjs: str = "gjs", script: str = None, timeout: float = 10.0):
    """Return the QR text in the image, or None."""
    fd, path = tempfile.mkstemp(suffix=".png")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(png)
        r = subprocess.run([gjs, script or _script(), path], capture_output=True, text=True, timeout=timeout)
        text = r.stdout.strip()
        return text or None
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        os.unlink(path)
