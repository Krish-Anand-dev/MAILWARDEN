"""Parsing, including hostile and broken input."""

import random
import unittest

from mailwarden.mail.filetype import detect
from mailwarden.mail.html import read_html
from mailwarden.mail.parse import parse_message
from mailwarden.mail.privacy import mask

from .mailkit import make_email


class ParseTests(unittest.TestCase):
    def test_basic_fields_links_and_attachments(self):
        raw = make_email(text="See https://shop.example/a. Thanks",
                         html='<p>Pay at <a href="https://evil.example/x">https://shop.example</a></p>',
                         attachments=[("invoice.pdf", b"%PDF-1.4 test")])
        parsed = parse_message(raw)
        self.assertEqual(parsed.from_address, "ada@sender.example")
        self.assertEqual(parsed.recipients, ["owner@home.example"])
        self.assertEqual({u.address for u in parsed.urls}, {"https://evil.example/x", "https://shop.example/a"})
        self.assertEqual([(a.filename, a.true_type) for a in parsed.attachments], [("invoice.pdf", "pdf")])
        self.assertEqual(parsed.id, parse_message(raw).id)

    def test_hidden_html_is_kept_apart_from_visible_text(self):
        page = read_html('<p>Visible</p><!-- note one --><div style="display:none">note two</div>'
                         '<span style="color:#ffffff">note three</span><img alt="note four">'
                         '<p style="font-size:0px">note five</p><p hidden>note six</p>')
        self.assertEqual(page.visible, "Visible")
        self.assertEqual(len(page.hidden), 6, page.hidden)

    def test_ordinary_styling_is_not_called_hidden(self):
        page = read_html('<div style="background-color:#003366;color:#ffffff">Header</div>'
                         '<p style="opacity:0.8;font-size:0.9em;line-height:0">Body</p>')
        self.assertEqual((page.visible, page.hidden), ("Header\nBody", []))

    def test_invisible_characters_are_counted_and_removed(self):
        parsed = parse_message(make_email(text="pay​​pal and‮ more"))
        self.assertEqual(parsed.invisible_characters, 3)
        self.assertIn("paypal", parsed.text)

    def test_defanged_links_are_read(self):
        parsed = parse_message(make_email(text="hxxp://bad[.]example/login"))
        self.assertEqual([u.address for u in parsed.urls], ["http://bad.example/login"])

    def test_broken_input_never_raises(self):
        broken = [
            b"", b"   \r\n", b"\x00\x01\x02", b"not an email at all",
            b"From: a@b.example\r\nContent-Type: multipart/mixed\r\n\r\nno boundary",
            b"From: a@b.example\r\nContent-Type: text/plain; charset=nonsense\r\n\r\ncaf\xe9",
            b"From: =?bad?x?zz?= <a@b.example>\r\nDate: 31 Feb 2026\r\n\r\nx",
            b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!notbase64",
            b"Content-Type: text/html\r\n\r\n<a href='http://[bad'>x</a><div <<<",
            b"From: a@b.example\r\n\r\n" + b"x http://" + b"a" * 100_000,
        ]
        for raw in broken:
            parsed = parse_message(raw)
            self.assertTrue(parsed.id.startswith("m_"), raw[:30])
        self.assertTrue(parse_message(b"").problems)

    def test_wrong_charset_is_reported_and_still_read(self):
        parsed = parse_message(b"From: a@b.example\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nTotal \xa3 5")
        self.assertIn("£ 5", parsed.text)
        self.assertTrue(any("not valid" in p for p in parsed.problems))

    def test_random_damage_never_raises(self):
        base = make_email(text="hello https://a.example", html="<p>hi</p>", attachments=[("a.zip", b"PK\x03\x04junk")])
        chooser = random.Random(7)
        for _ in range(300):
            damaged = bytearray(base)
            for _ in range(chooser.randint(1, 40)):
                damaged[chooser.randrange(len(damaged))] = chooser.randrange(256)
            parse_message(bytes(damaged[: chooser.randint(1, len(damaged))]))

    def test_file_types_come_from_content(self):
        self.assertEqual(detect(b"MZ\x90\x00"), "windows-program")
        self.assertEqual(detect(b"%PDF-1.7"), "pdf")
        self.assertEqual(detect(b"BEGIN:VCALENDAR\r\n"), "calendar")


class PrivacyTests(unittest.TestCase):
    def test_personal_numbers_and_secrets_are_masked(self):
        text = ("Card 4111 1111 1111 1111, PAN ABCDE1234F, Aadhaar 2345 6789 0123, SSN 123-45-6789, "
                "call +91 98765 43210, mail me@x.example, password: hunter2")
        masked, counts = mask(text)
        for secret in ("4111", "ABCDE1234F", "2345 6789", "123-45", "98765", "me@x.example", "hunter2"):
            self.assertNotIn(secret, masked)
        self.assertEqual(sum(counts.values()), 7, counts)

    def test_ordinary_text_is_left_alone(self):
        text = "Order 12345 ships on 2026-11-29 at 10:30, total 1,499.00. See version 2.4.1."
        self.assertEqual(mask(text), (text, {}))
