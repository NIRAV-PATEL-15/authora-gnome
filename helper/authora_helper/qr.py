"""QR decoding via a short-lived `gjs` subprocess running jsQR (no Python QR library needed)."""
import os
import resource
import shutil
import struct
import subprocess

_HERE = os.path.dirname(os.path.abspath(__file__))
_CANDIDATES = (
    os.path.join(_HERE, "..", "..", "qr", "decode.js"),               # installed: <ext>/helper/authora_helper -> <ext>/qr
    os.path.join(_HERE, "..", "..", "extension", "qr", "decode.js"),  # source checkout
)


class QrDecoderMissing(Exception):
    def __init__(self):
        super().__init__("QR decoding needs gjs, which wasn't found")


_gjs_path = None


def _gjs() -> str:
    """Absolute path of gjs, looked up once (never re-resolved through PATH per call)."""
    global _gjs_path
    if _gjs_path is None:
        found = shutil.which("gjs")
        if not found:
            raise QrDecoderMissing()
        _gjs_path = os.path.abspath(found)
    return _gjs_path


def _script():
    env = os.environ.get("AUTHORA_QR_SCRIPT") if os.environ.get("AUTHORA_TESTING") == "1" else None
    if env:
        return env
    for c in _CANDIDATES:
        if os.path.exists(c):
            return os.path.abspath(c)
    raise FileNotFoundError("decode.js not found")


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_SIDE = 4096           # px; a QR screenshot never needs more, and it bounds the decoded pixel buffer
DECODER_DATA_LIMIT = 1 << 30  # bytes of heap the decoder may use (RLIMIT_DATA)


def png_size(png: bytes):
    """(width, height) from the IHDR chunk, or None if this isn't a PNG."""
    if len(png) < 24 or not png.startswith(PNG_MAGIC) or png[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", png[16:24])


def _acceptable(png: bytes) -> bool:
    size = png_size(png)
    return size is not None and all(0 < n <= MAX_SIDE for n in size)


def _limit_memory():
    # RLIMIT_DATA rather than RLIMIT_AS: SpiderMonkey reserves >2 GiB of address space at start-up
    # (PROT_NONE, never committed), so an address-space cap low enough to matter stops gjs starting at all.
    resource.setrlimit(resource.RLIMIT_DATA, (DECODER_DATA_LIMIT, DECODER_DATA_LIMIT))


def decode_png(png: bytes, gjs: str = None, script: str = None, timeout: float = 10.0):
    """Return the QR text in the image, or None. Only PNGs up to MAX_SIDE x MAX_SIDE are handed to the decoder.
    Raises QrDecoderMissing if gjs isn't installed."""
    if not _acceptable(png):
        return None
    gjs = gjs or _gjs()
    # The image holds the secret: it goes over a pipe, never into a file that could outlive us.
    try:
        r = subprocess.run([gjs, script or _script()], input=png, capture_output=True,
                           timeout=timeout, preexec_fn=_limit_memory)
    except (OSError, subprocess.SubprocessError):
        return None
    text = r.stdout.decode("utf-8", errors="replace").strip()
    return text or None
