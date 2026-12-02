import os
import unittest

from authora_helper.qr import decode_png

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


class Qr(unittest.TestCase):
    def test_decodes_png(self):
        png = open(os.path.join(FIX, "qr-otpauth.png"), "rb").read()
        self.assertEqual(decode_png(png), "otpauth://totp/QrCo:me?secret=JBSWY3DPEHPK3PXP&issuer=QrCo")

    def test_non_qr_image_gives_none(self):
        self.assertIsNone(decode_png(b"not a png"))
