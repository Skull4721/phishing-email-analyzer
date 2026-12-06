from __future__ import annotations

import hashlib

import pytest

from conftest import build_eml, parse
from pea.parser import (
    MAX_DEPTH,
    MessageTooLarge,
    extract_forwarded_original,
    parse_addresses,
    parse_message,
    sniff_type,
)


def test_basic_fields():
    email = parse(
        from_='"Ann Example" <Ann@Partner.example>',
        subject="Hi there",
        extra={"Reply-To": "x@other.example", "Return-Path": "<b@bounce.example>"},
    )
    assert email.from_addr.address == "ann@partner.example"
    assert email.from_addr.display_name == "Ann Example"
    assert email.from_addr.domain == "partner.example"
    assert email.reply_to[0].address == "x@other.example"
    assert email.return_path == "b@bounce.example"
    assert email.subject == "Hi there"
    assert email.parse_warnings == ()


def test_rfc2047_subject_and_name_are_decoded():
    raw = (
        b"From: =?utf-8?b?w4Jubg==?= <ann@partner.example>\r\n"
        b"Subject: =?iso-8859-1?q?Gr=FC=DFe?=\r\n\r\nbody\r\n"
    )
    email = parse_message(raw)
    assert email.subject == "Grüße"
    assert email.from_addr.display_name == "Ânn"


def test_quoted_printable_and_base64_bodies():
    qp = (
        b"From: a@partner.example\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/alternative; boundary="b"\r\n\r\n'
        b"--b\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"Visit https://qp.example/pa=\r\nth now\r\n"
        b"--b\r\nContent-Type: text/html; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"PGEgaHJlZj0iaHR0cHM6Ly9iNjQuZXhhbXBsZS94Ij5jbGljazwvYT4=\r\n"
        b"--b--\r\n"
    )
    email = parse_message(qp)
    hrefs = {link.href for link in email.links}
    assert "https://qp.example/path" in hrefs
    assert "https://b64.example/x" in hrefs
    html_link = next(link for link in email.links if link.source == "html")
    assert html_link.display_text == "click"


def test_nested_multipart_with_attachment():
    raw = (
        b"From: a@partner.example\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
        b'--outer\r\nContent-Type: multipart/related; boundary="mid"\r\n\r\n'
        b'--mid\r\nContent-Type: multipart/alternative; boundary="in"\r\n\r\n'
        b"--in\r\nContent-Type: text/plain\r\n\r\ndeep text\r\n"
        b"--in\r\nContent-Type: text/html\r\n\r\n<p>deep <a href='https://x.example'>x</a></p>\r\n"
        b"--in--\r\n--mid--\r\n"
        b"--outer\r\nContent-Type: application/pdf\r\n"
        b'Content-Disposition: attachment; filename="a.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--outer--\r\n"
    )
    email = parse_message(raw)
    assert "deep text" in email.text_body
    assert email.links[0].href == "https://x.example"
    att = email.attachments[0]
    assert att.filename == "a.pdf"
    assert att.detected_type == "pdf"
    assert att.sha256 == hashlib.sha256(b"%PDF-1.4\n").hexdigest()


def test_excessive_nesting_is_bounded():
    depth = MAX_DEPTH + 5
    head = b"From: a@partner.example\r\nMIME-Version: 1.0\r\n"
    body = b""
    for i in range(depth):
        body += f'Content-Type: multipart/mixed; boundary="b{i}"\r\n\r\n--b{i}\r\n'.encode()
    body += b"Content-Type: text/plain\r\n\r\nbottom\r\n"
    for i in reversed(range(depth)):
        body += f"--b{i}--\r\n".encode()
    email = parse_message(head + body)
    assert any("nesting" in w for w in email.parse_warnings)


def test_non_utf8_charsets_decode():
    raw = (
        "From: a@partner.example\r\nSubject: test\r\n"
        "Content-Type: text/plain; charset=windows-1252\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\nPrice €10 – café\r\n"
    ).encode("cp1252")
    email = parse_message(raw)
    assert "€10 – café" in email.text_body


def test_unknown_charset_falls_back_with_warning():
    raw = (
        b"From: a@partner.example\r\nContent-Type: text/plain; charset=x-made-up\r\n\r\n"
        b"hello \xff world\r\n"
    )
    email = parse_message(raw)
    assert "hello" in email.text_body
    assert any("Unknown charset" in w for w in email.parse_warnings)


def test_raw_8bit_header_bytes_do_not_crash():
    raw = b"From: J\xf6rg <jorg@partner.example>\r\nSubject: Gr\xfc\xdfe\r\n\r\nbody\r\n"
    email = parse_message(raw)
    assert email.subject == "Grüße"
    assert email.from_addr.address == "jorg@partner.example"
    email.subject.encode("utf-8")  # no lone surrogates left behind


def test_malformed_headers_are_tolerated():
    raw = (
        b"From: <<<broken@@@>>>\r\nTo: ,,,\r\nSubject: ok\r\nDate: not a date\r\n"
        b"Content-Type: text/plain; charset=\r\nThis line has no colon\r\n\r\nbody\r\n"
    )
    email = parse_message(raw)
    assert email.subject == "ok"


def test_missing_from_warns():
    email = parse_message(b"Subject: nothing\r\n\r\nbody")
    assert email.from_addr is None
    assert any("No From header" in w for w in email.parse_warnings)


def test_empty_input():
    email = parse_message(b"")
    assert email.from_addr is None
    assert email.links == ()


def test_size_limit():
    with pytest.raises(MessageTooLarge):
        parse_message(b"x" * 101, max_bytes=100)


def test_parse_addresses_salvages_garbage():
    assert parse_addresses('"Bob, Jr" <bob@x.example>')[0].address == "bob@x.example"
    assert parse_addresses("totally not an address") == []
    salvaged = parse_addresses('Weird "quote <a@b.example>')
    assert salvaged
    assert salvaged[0].address == "a@b.example"


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"MZ\x90\x00", "exe"),
        (b"%PDF-1.7", "pdf"),
        (b"PK\x03\x04rest", "zip"),
        (b"\x7fELF", "elf"),
        (b"<!DOCTYPE html><html>", "html"),
        (b"\x00" * 0x8001 + b"CD001\x01", "iso"),
        (b"plain text", ""),
    ],
)
def test_sniff_type(data, kind):
    assert sniff_type(data) == kind


def test_zip_members_listed_without_extraction():
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.js", b"x")
    data = buf.getvalue()
    for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        idx = data.find(sig)
        data = data[: idx + offset] + bytes([data[idx + offset] | 1]) + data[idx + offset + 1 :]
    email = parse(attachments=[("a.zip", data, "application/zip")])
    att = email.attachments[0]
    assert att.archive_members == ("payload.js",)
    assert att.archive_encrypted is True


def test_corrupt_zip_is_harmless():
    email = parse(attachments=[("a.zip", b"PK\x03\x04garbage", "application/zip")])
    assert email.attachments[0].archive_members == ()


def test_html_only_visible_text():
    email = parse(text=None, html="<html><style>.x{}</style><p>Hello <b>you</b></p></html>")
    assert email.visible_text == "Hello you"


def test_forwarded_original_extracted():
    inner = build_eml(subject="Inner phish")
    from email.message import EmailMessage
    from email.parser import BytesParser
    from email.policy import SMTP, default

    outer = EmailMessage()
    outer["From"] = "sam@bluepeakfreight.test"
    outer["Subject"] = "Fwd"
    outer.set_content("see attached")
    outer.add_attachment(BytesParser(policy=default).parsebytes(inner))
    data = outer.as_bytes(policy=SMTP)
    extracted = extract_forwarded_original(data)
    assert extracted is not None
    assert parse_message(extracted).subject == "Inner phish"
    assert extract_forwarded_original(inner) is None
    # The wrapper itself lists the forwarded mail as an attachment.
    assert parse_message(data).attachments[0].content_type == "message/rfc822"
