import hashlib
import os
import socket
import unittest
from unittest.mock import patch

from email_analyzer import EmailAnalysisError, analyze_email


class EmailAnalyzerTests(unittest.TestCase):
    def clean_message(self, from_header="Colleague <alex@company.example>", subject="Notes", body="A routine project update."):
        return (
            f"From: {from_header}\r\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\r\n"
            "Message-ID: <clean-1@company.example>\r\n"
            "Authentication-Results: mx.company.example; spf=pass; dkim=pass; dmarc=pass\r\n"
            f"Subject: {subject}\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"{body}"
        )

    def attachment_message(self, filename, content_type="application/octet-stream", payload="attachment bytes"):
        return (
            "From: Colleague <alex@company.example>\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\n"
            "Message-ID: <attachment-1@company.example>\n"
            "Authentication-Results: mx.company.example; spf=pass; dkim=pass; dmarc=pass\n"
            "Subject: Shared file\n"
            "MIME-Version: 1.0\n"
            'Content-Type: multipart/mixed; boundary="attachment-boundary"\n\n'
            "--attachment-boundary\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Please review this file.\n"
            "--attachment-boundary\n"
            f"Content-Type: {content_type}\n"
            f'Content-Disposition: attachment; filename="{filename}"\n\n'
            f"{payload}\n"
            "--attachment-boundary--\n"
        )

    def test_sender_identity_signals_fire_and_stay_absent_for_clean_input(self):
        clean_titles = {
            finding["title"]
            for finding in analyze_email(self.clean_message())["findings"]
        }
        cases = {
            "Display name impersonates a known brand": self.clean_message(
                "PayPal Support <alert@sender.example.invalid>"
            ),
            "Sender domain resembles a known brand": self.clean_message(
                "Colleague <alex@paypai.invalid>"
            ),
            "Sender domain uses IDN or Punycode": self.clean_message(
                "Colleague <alex@xn--bcher-kva.example>"
            ),
            "Brand-like display name uses a free email provider": self.clean_message(
                "Bank Security <notice@gmail.com>"
            ),
            "Return-Path domain differs from sender": self.clean_message().replace(
                "Subject:", "Return-Path: <bounce@other.example>\r\nSubject:"
            ),
            "Missing Message-ID header": self.clean_message().replace(
                "Message-ID: <clean-1@company.example>\r\n", ""
            ),
            "Missing Date header": self.clean_message().replace(
                "Date: Tue, 20 Jan 2026 10:00:00 +0000\r\n", ""
            ),
        }
        for expected_title, message in cases.items():
            with self.subTest(finding=expected_title):
                titles = {
                    finding["title"]
                    for finding in analyze_email(message)["findings"]
                }
                self.assertIn(expected_title, titles)
                self.assertNotIn(expected_title, clean_titles)

    def test_wording_signals_fire_and_wording_points_are_capped(self):
        cases = {
            "Urgent or pressure-based subject": self.clean_message(subject="Invoice attached"),
            "Message requests sensitive action": self.clean_message(body="Confirm identity and claim your refund."),
            "Generic email greeting": self.clean_message(body="Dear customer, the meeting is at noon."),
            "All-caps or excessive exclamation in subject": self.clean_message(subject="ACT NOW!!!"),
        }
        clean_titles = {
            finding["title"]
            for finding in analyze_email(self.clean_message())["findings"]
        }
        for expected_title, message in cases.items():
            with self.subTest(finding=expected_title):
                titles = {
                    finding["title"]
                    for finding in analyze_email(message)["findings"]
                }
                self.assertIn(expected_title, titles)
                self.assertNotIn(expected_title, clean_titles)

        combined = analyze_email(self.clean_message(
            subject="URGENT! Invoice attached!",
            body="Dear user, your account is suspended. Confirm identity within 24 hours.",
        ))
        wording_titles = {
            "Urgent or pressure-based subject",
            "Message requests sensitive action",
            "Generic email greeting",
            "All-caps or excessive exclamation in subject",
        }
        self.assertLessEqual(
            sum(item["points"] for item in combined["findings"] if item["title"] in wording_titles),
            25,
        )

    def test_attachment_findings_fire_only_for_matching_metadata(self):
        cases = {
            "Dangerous attachment extension": ("payload.exe", "application/x-msdownload"),
            "Double file extension": ("invoice.pdf.exe", "application/octet-stream"),
            "Macro-enabled Office attachment": (
                "report.docm",
                "application/vnd.ms-word.document.macroEnabled.12",
            ),
            "Archive or HTML attachment": ("archive.zip", "application/zip"),
            "Attachment type mismatch": ("invoice.pdf", "image/png"),
        }
        clean_titles = {
            finding["title"]
            for finding in analyze_email(
                self.attachment_message("notes.txt", "text/plain")
            )["findings"]
        }
        for expected_title, (filename, content_type) in cases.items():
            with self.subTest(finding=expected_title):
                result = analyze_email(self.attachment_message(filename, content_type))
                self.assertIn(
                    expected_title,
                    {finding["title"] for finding in result["findings"]},
                )
                self.assertNotIn(expected_title, clean_titles)

    def test_attachment_hash_is_sha256_of_decoded_bytes(self):
        result = analyze_email(
            self.attachment_message("notes.txt", "text/plain", "known attachment bytes")
        )
        self.assertEqual(len(result["attachments"]), 1)
        self.assertEqual(
            result["attachments"][0]["sha256"],
            hashlib.sha256(b"known attachment bytes").hexdigest(),
        )

    def test_attachment_count_is_capped_at_twenty(self):
        parts = [
            f'--many\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename="file{index}.txt"\r\n\r\npayload\r\n'
            for index in range(25)
        ]
        message = (
            'From: Colleague <alex@company.example>\r\n'
            'Date: Tue, 20 Jan 2026 10:00:00 +0000\r\n'
            'Message-ID: <many@company.example>\r\n'
            'Authentication-Results: mx.company.example; spf=pass; dkim=pass; dmarc=pass\r\n'
            'MIME-Version: 1.0\r\n'
            'Content-Type: multipart/mixed; boundary="many"\r\n\r\n'
            + "".join(parts)
            + "--many--\r\n"
        )
        result = analyze_email(message)
        self.assertEqual(len(result["attachments"]), 20)
        self.assertTrue(result["attachment_limit_reached"])

    def test_malformed_mime_structure_is_flagged(self):
        message = (
            'From: Colleague <alex@company.example>\n'
            'Date: Tue, 20 Jan 2026 10:00:00 +0000\n'
            'Message-ID: <broken@company.example>\n'
            'MIME-Version: 1.0\n'
            'Content-Type: multipart/mixed; boundary="broken"\n\n'
            '--broken\nContent-Type: text/plain\n\nIncomplete multipart body'
        )
        result = analyze_email(message)
        self.assertIn(
            "Malformed MIME structure",
            {finding["title"] for finding in result["findings"]},
        )

    def test_gmail_brand_double_extension_case_is_high(self):
        message = (
            'From: PayPal Support <alert@gmail.com>\n'
            'Date: Tue, 20 Jan 2026 10:00:00 +0000\n'
            'Message-ID: <phishing@gmail.com>\n'
            'Authentication-Results: mx.example.invalid; spf=fail; dkim=fail; dmarc=fail\n'
            'Subject: Invoice attached\n'
            'MIME-Version: 1.0\n'
            'Content-Type: multipart/mixed; boundary="invoice"\n\n'
            '--invoice\nContent-Type: text/plain\n\nPlease review your invoice.\n'
            '--invoice\nContent-Type: application/octet-stream\n'
            'Content-Disposition: attachment; filename="invoice.pdf.exe"\n\n'
            'payload\n--invoice--\n'
        )
        result = analyze_email(message)
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["score"], 61)

    def test_synthetic_legitimate_sample_is_low_risk(self):
        sample_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "samples",
            "emails",
            "legitimate.eml",
        )
        with open(sample_path, encoding="utf-8") as sample_file:
            result = analyze_email(sample_file.read())
        self.assertEqual(result["risk_level"], "Low")

    def test_malicious_looking_content_in_attachments_is_not_link_parsed(self):
        result = analyze_email(
            self.attachment_message(
                "notes.txt",
                "text/plain",
                "https://paypal-login.example.invalid/verify-account",
            )
        )
        self.assertEqual(result["link_count"], 0)

    def test_spoof_signals_and_suspicious_link_raise_risk(self):
        message = b"""From: PayPal Support <alert@sender.example.invalid>
Reply-To: recover@external-mail.example.invalid
Authentication-Results: mx.example.invalid; spf=fail; dkim=none; dmarc=fail
Subject: URGENT: Verify your account
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="mail-boundary"

--mail-boundary
Content-Type: text/plain; charset=utf-8

Enter your password now: https://paypal-security.example.invalid/login?token=secret-token
--mail-boundary
Content-Type: text/html; charset=utf-8

<a href="https://paypal-security.example.invalid/login?token=secret-token">https://paypal.com</a>
--mail-boundary--
"""
        result = analyze_email(message)
        titles = [finding["title"] for finding in result["findings"]]
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["score"], 61)
        self.assertIn("Reply-to domain differs from sender", titles)
        self.assertIn("SPF authentication did not pass", titles)
        self.assertIn("DKIM authentication did not pass", titles)
        self.assertIn("DMARC authentication did not pass", titles)
        self.assertIn("Urgent or pressure-based subject", titles)
        self.assertIn("Message requests sensitive action", titles)
        self.assertIn("Displayed link does not match its destination", titles)
        self.assertIn("Email contains a link with URL risk signals", titles)
        self.assertEqual(result["link_count"], 1)
        self.assertNotIn("alert@sender.example.invalid", repr(result))
        self.assertNotIn("secret-token", repr(result))
        self.assertNotIn("URGENT: Verify your account", repr(result))

    def test_passing_authentication_and_plain_message_have_low_risk(self):
        result = analyze_email(
            "From: colleague@example.com\r\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\r\n"
            "Message-ID: <notes@example.com>\r\n"
            "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            "Subject: Notes\r\n\r\n"
            "Hello, here are the notes from today."
        )
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["link_count"], 0)
        self.assertEqual(result["sender_domain"], "example.com")

    def test_html_link_destination_is_reviewed_without_network_access(self):
        message = """From: sender@example.com
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/html; charset=utf-8

<a href="https://example.com/path?private=do-not-show">Read the report</a>
"""
        with patch("socket.getaddrinfo", side_effect=AssertionError("network lookup attempted")):
            result = analyze_email(message)
        self.assertEqual(result["link_count"], 1)
        self.assertEqual(result["links"][0]["hostname"], "example.com")
        self.assertNotIn("private=do-not-show", repr(result))

    def test_defanged_links_are_normalized_for_offline_analysis(self):
        message = """From: sender@example.com
Subject: Please review
Content-Type: text/plain; charset=utf-8

Visit hxxps://paypal[.]example.invalid/verify-account.
"""
        result = analyze_email(message)
        self.assertEqual(result["link_count"], 1)
        self.assertEqual(result["links"][0]["hostname"], "paypal.example.invalid")
        self.assertIn(
            "Email contains a link with URL risk signals",
            [finding["title"] for finding in result["findings"]],
        )

    def test_empty_oversized_and_invalid_inputs_are_rejected(self):
        for value in ("", b" \r\n", "a" * 1_048_577, None):
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaises(EmailAnalysisError):
                    analyze_email(value)

    def test_link_count_is_bounded(self):
        links = " ".join(
            f"https://host{index}.example.invalid/path"
            for index in range(25)
        )
        result = analyze_email(
            "From: sender@example.com\n"
            "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\n\n"
            + links
        )
        self.assertEqual(result["link_count"], 20)
        self.assertLessEqual(len(result["links"]), 20)

    def test_attachment_content_is_not_inspected(self):
        message = b"""From: sender@example.com
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mail-boundary"

--mail-boundary
Content-Type: text/plain; charset=utf-8

The message body contains no link.
--mail-boundary
Content-Type: text/plain; charset=utf-8
Content-Disposition: attachment; filename="notes.txt"

https://paypal-login.example.invalid/verify-account
--mail-boundary--
"""
        result = analyze_email(message)
        self.assertEqual(result["link_count"], 0)


if __name__ == "__main__":
    unittest.main()
