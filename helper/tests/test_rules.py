import unittest

from authora_helper.rules import is_pin_format, is_weak_pin, password_problems


class Rules(unittest.TestCase):
    def test_password(self):
        self.assertEqual(password_problems("Ab1!xyzuvw"), [])
        self.assertEqual(password_problems("abcdefghij"), ["upper", "digit", "symbol"])
        self.assertEqual(password_problems("Ab1!xyzuv"), ["length"])
        self.assertEqual(password_problems("Ab1!xy"), ["length"])

    def test_common_passwords_rejected(self):
        for pw in ("Password1!", "Password123!", "P@ssw0rd2024!", "Qwerty123!", "Welcome123!", "Letmein!2024",
                   "Iloveyou1!", "Admin12345!", "Authora123!"):
            self.assertIn("common", password_problems(pw), pw)
        self.assertNotIn("common", password_problems("Horse-battery9X"))

    def test_password_containing_pin_rejected(self):
        self.assertIn("pin", password_problems("Tiger#482913x", pin="482913"))
        self.assertNotIn("pin", password_problems("Tiger#482913x", pin="730215"))
        self.assertNotIn("pin", password_problems("Tiger#482913x"))

    def test_pin(self):
        self.assertTrue(is_pin_format("482913"))
        for bad in ("12345", "1234567", "12a456", 123456, None):
            self.assertFalse(is_pin_format(bad))
        for w in ("000000", "999999", "123456", "654321", "012345", "987654", "121212", "123123", "112233"):
            self.assertTrue(is_weak_pin(w), w)
        for ok in ("482913", "730215", "246810"):
            self.assertFalse(is_weak_pin(ok), ok)
