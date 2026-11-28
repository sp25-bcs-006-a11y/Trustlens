import string
import hashlib
import string
import os
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError

from password_checker import (
    COMMON_PASSWORDS,
    _check_breach,
    _request_pwned_range,
    analyze_password,
    generate_password,
    generate_passphrase,
)


class PasswordCheckerTests(unittest.TestCase):
    def test_bundled_common_password_corpus_has_about_500_entries(self):
        self.assertGreaterEqual(len(COMMON_PASSWORDS), 500)

    def test_common_and_leetspeak_passwords_are_very_weak(self):
        for password in ("password", "P@ssw0rd", "PASSW0RD"):
            with self.subTest(password=password):
                result = analyze_password(password)
                self.assertLessEqual(result["strength"], 10)
                self.assertIn(
                    "Common or predictable password",
                    [finding["title"] for finding in result["findings"]],
                )

    def test_sequences_repeats_dates_and_character_classes_are_flagged(self):
        sequence = analyze_password("Abc12345")
        repeated = analyze_password("abcabcabc")
        date = analyze_password("sunshine1998")
        all_digits = analyze_password("123456789012")
        self.assertIn(
            "Sequential or keyboard-walk pattern",
            [finding["title"] for finding in sequence["findings"]],
        )
        self.assertIn(
            "Repeated character pattern",
            [finding["title"] for finding in repeated["findings"]],
        )
        self.assertIn(
            "Contains a year or date pattern",
            [finding["title"] for finding in date["findings"]],
        )
        self.assertIn(
            "Only one character class",
            [finding["title"] for finding in all_digits["findings"]],
        )

    def test_strong_password_returns_an_estimate_without_echoing_password(self):
        password = "G7!rP4#tQ9xZ2wLm"
        result = analyze_password(password)
        self.assertGreaterEqual(result["strength"], 80)
        self.assertEqual(result["label"], "Very strong")
        self.assertGreater(result["estimated_entropy_bits"], 60)
        self.assertEqual(result["length"], len(password))
        self.assertNotIn(password, repr(result))

    def test_breach_range_matching_and_not_found(self):
        password = "local-only-secret-543!"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        with patch("password_checker._request_pwned_range", return_value=digest[5:] + ":42\n"):
            self.assertEqual(_check_breach(password), {"status": "breached", "count": 42})
        with patch("password_checker._request_pwned_range", return_value="A" * 35 + ":1\n"):
            self.assertEqual(_check_breach(password), {"status": "not_found", "count": 0})

    def test_breached_password_caps_strength_and_lookup_failures_are_reported(self):
        password = "another-local-secret-234!"
        suffix = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()[5:]
        with patch.dict(os.environ, {"EXTENSIONGUARD_DISABLE_EXTERNAL": ""}), patch(
            "password_checker._request_pwned_range",
            return_value=suffix + ":3\n",
        ):
            result = analyze_password(password, check_breach=True)
        self.assertEqual(result["breach"]["status"], "breached")
        self.assertLessEqual(result["strength"], 10)
        self.assertIn("Found in known data breaches", [item["title"] for item in result["findings"]])

        with patch.dict(os.environ, {"EXTENSIONGUARD_DISABLE_EXTERNAL": ""}), patch(
            "password_checker._request_pwned_range",
            side_effect=URLError("offline"),
        ):
            unavailable = analyze_password(password, check_breach=True)
        self.assertEqual(unavailable["breach"]["status"], "unavailable")

    def test_external_lookup_can_be_disabled(self):
        with patch.dict(os.environ, {"EXTENSIONGUARD_DISABLE_EXTERNAL": "1"}), patch(
            "password_checker._request_pwned_range"
        ) as request_range:
            result = analyze_password("some-password", check_breach=True)
        self.assertEqual(result["breach"]["status"], "disabled")
        request_range.assert_not_called()

    def test_request_contains_only_the_five_character_prefix(self):
        password = "never-send-this-whole-password"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b""
        opener = Mock()
        opener.open.return_value = response
        with patch("password_checker.build_opener", return_value=opener):
            self.assertEqual(_request_pwned_range(digest[:5]), "")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.pwnedpasswords.com/range/" + digest[:5])
        self.assertEqual(request.get_header("Add-padding"), "true")
        self.assertNotIn(password, request.full_url)
        self.assertNotIn(digest[5:], request.full_url)

    def test_generators_guarantee_selected_classes_and_passphrase_length(self):
        generated = generate_password()
        self.assertEqual(len(generated), 16)
        self.assertTrue(any(char in "abcdefghijklmnopqrstuvwxyz" for char in generated))
        self.assertTrue(any(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" for char in generated))
        self.assertTrue(any(char in "0123456789" for char in generated))
        self.assertTrue(any(char in string.punctuation for char in generated))
        without_symbols = generate_password(length=12, symbols=False)
        self.assertFalse(any(char in string.punctuation for char in without_symbols))
        passphrase = generate_passphrase()
        self.assertIn(len(passphrase.split("-")), (4, 5, 6))
        self.assertGreater(len({generate_password() for _ in range(20)}), 18)


if __name__ == "__main__":
    unittest.main()
