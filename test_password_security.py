import sys
import unittest
from unittest.mock import MagicMock

# Mock external dependencies if not installed so tests can run in minimal environments
for mod in ['fastapi', 'fastapi.security', 'faker']:
    if mod not in sys.modules:
        try:
            __import__(mod)
        except ImportError:
            sys.modules[mod] = MagicMock()

if 'pydantic' not in sys.modules:
    try:
        __import__('pydantic')
    except ImportError:
        pydantic_mock = MagicMock()
        class BaseModel:
            pass
        pydantic_mock.BaseModel = BaseModel
        pydantic_mock.validator = lambda *a, **k: (lambda f: f)
        sys.modules['pydantic'] = pydantic_mock

import main


class PasswordSecurityTests(unittest.TestCase):
    def test_hash_and_verify_success(self):
        password = "SecurePassword123!"
        hashed = main.hash_password(password)

        self.assertIn("$", hashed)
        parts = hashed.split("$")
        self.assertEqual(len(parts), 2)
        salt_hex, hash_hex = parts
        # Salt is 16 bytes = 32 hex chars
        self.assertEqual(len(salt_hex), 32)
        # PBKDF2-HMAC-SHA256 digest is 32 bytes = 64 hex chars
        self.assertEqual(len(hash_hex), 64)

        # Correct password must verify
        self.assertTrue(main.verify_password(hashed, password))

    def test_verify_wrong_password(self):
        hashed = main.hash_password("CorrectPassword1!")
        self.assertFalse(main.verify_password(hashed, "WrongPassword2@"))

    def test_salt_uniqueness(self):
        password = "SamePassword123!"
        hash1 = main.hash_password(password)
        hash2 = main.hash_password(password)

        self.assertNotEqual(hash1, hash2)
        self.assertTrue(main.verify_password(hash1, password))
        self.assertTrue(main.verify_password(hash2, password))

    def test_malformed_stored_password_handled_safely(self):
        malformed_inputs = [
            "",
            "nosplitseparator",
            "salt$hash$toomanyparts",
            "$",
            "invalidhex!$abcdef",
            None,
            12345,
            "1234567890abcdef1234567890abcdef$",
            "$1234567890abcdef1234567890abcdef",
        ]
        for bad_stored in malformed_inputs:
            with self.subTest(bad_stored=bad_stored):
                self.assertFalse(main.verify_password(bad_stored, "SomePassword1!"))

    def test_malformed_provided_password_handled_safely(self):
        hashed = main.hash_password("ValidPassword1!")
        for bad_provided in [None, 12345, ("tuple",)]:
            with self.subTest(bad_provided=bad_provided):
                self.assertFalse(main.verify_password(hashed, bad_provided))


if __name__ == "__main__":
    unittest.main()
