import unittest

from authora_helper.rules import is_pin_format, is_weak_pin, password_problems


class Rules(unittest.TestCase):
    def test_password(self):
        self.assertEqual(password_problems("Ab1!xy"), [])
        self.assertEqual(password_problems("abcdef"), ["upper", "digit", "symbol"])
        self.assertEqual(password_problems("Ab1!x"), ["length"])

    def test_pin(self):
        self.assertTrue(is_pin_format("482913"))
        for bad in ("12345", "1234567", "12a456", 123456, None):
            self.assertFalse(is_pin_format(bad))
        for w in ("000000", "999999", "123456", "654321", "012345", "987654", "121212", "123123", "112233"):
            self.assertTrue(is_weak_pin(w), w)
        for ok in ("482913", "730215", "246810"):
            self.assertFalse(is_weak_pin(ok), ok)
