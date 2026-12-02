import os
import struct
import unittest
import zlib
from unittest import mock

from authora_helper import qr
from authora_helper.qr import decode_png

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def png_header(width, height):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + chunk + struct.pack(">I", zlib.crc32(chunk))


class Qr(unittest.TestCase):
    def test_decodes_png(self):
        png = open(os.path.join(FIX, "qr-otpauth.png"), "rb").read()
        self.assertEqual(decode_png(png), "otpauth://totp/QrCo:me?secret=JBSWY3DPEHPK3PXP&issuer=QrCo")

    def test_non_qr_image_gives_none(self):
        self.assertIsNone(decode_png(b"not a png"))

    def test_non_png_formats_never_reach_the_decoder(self):
        bmp = b"BM" + b"\x00" * 200
        with mock.patch.object(qr.subprocess, "run") as run:
            self.assertIsNone(decode_png(bmp))
            self.assertIsNone(decode_png(b"<svg xmlns='http://www.w3.org/2000/svg'/>"))
        run.assert_not_called()

    def test_oversized_png_dimensions_never_reach_the_decoder(self):
        with mock.patch.object(qr.subprocess, "run") as run:
            self.assertIsNone(decode_png(png_header(20000, 20000) + b"\x00" * 64))
            self.assertIsNone(decode_png(png_header(4097, 10) + b"\x00" * 64))
            self.assertIsNone(decode_png(png_header(0, 10) + b"\x00" * 64))
            self.assertIsNone(decode_png(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8))  # truncated, no IHDR
        run.assert_not_called()

    def test_decoder_runs_with_a_memory_limit(self):
        png = open(os.path.join(FIX, "qr-otpauth.png"), "rb").read()
        with mock.patch.object(qr.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout=b"x\n")
            decode_png(png)
        self.assertIsNotNone(run.call_args.kwargs.get("preexec_fn"))


class QrNeverTouchesDisk(unittest.TestCase):
    def test_png_goes_to_the_decoder_over_stdin(self):
        png = open(os.path.join(FIX, "qr-otpauth.png"), "rb").read()
        with mock.patch.object(qr.subprocess, "run") as run, \
                mock.patch("tempfile.mkstemp") as mkstemp, mock.patch("tempfile.NamedTemporaryFile") as ntf:
            run.return_value = mock.Mock(stdout=b"otpauth://totp/x?secret=A\n")
            self.assertEqual(decode_png(png), "otpauth://totp/x?secret=A")
        mkstemp.assert_not_called()
        ntf.assert_not_called()
        self.assertEqual(run.call_args.kwargs.get("input"), png)
        self.assertNotIn(png, run.call_args.args[0])
