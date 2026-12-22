"""Hostile-input-safe parsing of raw RFC 5322 / MIME messages.

Rules this module follows:
- Input size is capped before parsing.
- MIME trees are walked iteratively with a depth and part-count limit.
- Unknown or broken charsets fall back to UTF-8 with replacement characters.
- Attachments are hashed and their first bytes compared against file signatures.
  ZIP archives have their member *names* listed; nothing is extracted, executed,
  rendered or fetched.
- Every problem becomes a parse warning instead of an exception.
"""

from __future__ import annotations

import codecs
import hashlib
import io
import re
import zipfile
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses

from pea.domains import find_urls
from pea.htmltext import html_links
from pea.models import Address, Attachment, Link, ParsedEmail

MAX_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_PARTS = 200
MAX_DEPTH = 20
MAX_BODY_CHARS = 1_000_000
MAX_ZIP_MEMBERS = 500


class MessageTooLarge(ValueError):
    pass


def _decode_header_value(name: str, raw: str) -> str:
    """Decode RFC 2047 words without ever raising on malformed input."""
    raw = _fix_surrogates("".join(raw.splitlines()))
    try:
        return str(policy.default.header_factory(name, raw))
    except Exception:
        try:
            return str(make_header(decode_header(raw)))
        except Exception:
            return raw


def _fix_surrogates(value: str) -> str:
    """Raw 8-bit header bytes arrive as surrogate escapes; turn them into real text."""
    if not any("\udc80" <= ch <= "\udcff" for ch in value):
        return value
    raw = value.encode("utf-8", "surrogateescape")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _clean(value: str) -> str:
    # Collapse folding whitespace and drop control characters (except tab).
    value = _fix_surrogates(value)
    value = re.sub(r"\r?\n[ \t]*", " ", value)
    return "".join(ch for ch in value if ch == "\t" or ch >= " ").strip()


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'=-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+")


def parse_addresses(value: str) -> list[Address]:
    if not value:
        return []
    try:
        pairs = getaddresses([value])
    except Exception:
        pairs = []
    out = [Address(_clean(name), addr.strip().lower()) for name, addr in pairs if "@" in addr]
    if out:
        return out
    # Strict parsing failed (Python rejects ambiguous input): salvage what we can.
    match = _EMAIL_RE.search(value)
    if match:
        name = value[: match.start()].strip().strip('"<').strip()
        return [Address(_clean(name), match.group(0).lower())]
    return []


def _charset_ok(charset: str) -> bool:
    try:
        codecs.lookup(charset)
    except LookupError:
        return False
    return True


def _decode_text(part: Message, warnings: list[str]) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        raw = part.get_payload()
        payload = raw.encode("utf-8", "replace") if isinstance(raw, str) else b""
    charset = part.get_content_charset() or "utf-8"
    if not _charset_ok(charset):
        warnings.append(f"Unknown charset '{charset[:40]}' - decoded as UTF-8 with replacements")
        charset = "utf-8"
    try:
        text = payload.decode(charset, errors="replace")
    except Exception:
        text = payload.decode("utf-8", errors="replace")
    return text


_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "exe"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),  # legacy Office / MSI
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpg"),
    (b"GIF8", "gif"),
    (b"{\\rtf", "rtf"),
)


def sniff_type(payload: bytes) -> str:
    for magic, kind in _SIGNATURES:
        if payload.startswith(magic):
            return kind
    if len(payload) > 0x8006 and payload[0x8001:0x8006] == b"CD001":
        return "iso"
    head = payload[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "html"
    return ""


def _inspect_zip(payload: bytes, warnings: list[str]) -> tuple[tuple[str, ...], bool]:
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            if len(zf.infolist()) > MAX_ZIP_MEMBERS:
                warnings.append("Archive member list truncated")
            infos = zf.infolist()[:MAX_ZIP_MEMBERS]
            names = tuple(i.filename for i in infos)
            encrypted = any(i.flag_bits & 0x1 for i in infos)
            return names, encrypted
    except Exception:
        warnings.append("Archive directory unavailable")
        return (), False


def _attachment_from_part(part: Message, warnings: list[str]) -> Attachment:
    try:
        filename = part.get_filename() or ""
    except Exception:
        filename = ""
    filename = _clean(_decode_header_value("x-filename", filename)) if filename else ""
    ctype = part.get_content_type()
    if ctype == "message/rfc822":
        inner = part.get_payload()
        try:
            payload = inner[0].as_bytes() if isinstance(inner, list) and inner else b""
        except Exception:
            payload = b""
        filename = filename or "attached-message.eml"
    else:
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
            warnings.append(f"Could not decode attachment '{filename[:60]}'")
    kind = sniff_type(payload)
    members: tuple[str, ...] = ()
    encrypted = False
    if kind == "zip":
        members, encrypted = _inspect_zip(payload, warnings)
    return Attachment(
        filename=filename,
        content_type=ctype,
        size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        detected_type=kind,
        archive_members=members,
        archive_encrypted=encrypted,
    )


def _is_attachment(part: Message) -> bool:
    disposition = (part.get("Content-Disposition") or "").split(";", 1)[0].strip().lower()
    if disposition == "attachment":
        return True
    try:
        has_name = bool(part.get_filename())
    except Exception:
        has_name = False
    ctype = part.get_content_type()
    if ctype in ("text/plain", "text/html") and not has_name:
        return False
    return has_name or part.get_content_maintype() not in ("text", "multipart")


def _walk(msg: Message, warnings: list[str]):
    """Iterative, bounded MIME walk. Does not descend into attached messages."""
    stack: list[tuple[Message, int]] = [(msg, 0)]
    count = 0
    while stack:
        part, depth = stack.pop()
        count += 1
        if count > MAX_PARTS:
            warnings.append(f"More than {MAX_PARTS} MIME parts - the rest were skipped")
            return
        if part.is_multipart() and part.get_content_type() != "message/rfc822":
            if depth >= MAX_DEPTH:
                warnings.append(f"MIME nesting deeper than {MAX_DEPTH} levels - skipped")
                continue
            children = part.get_payload()
            if isinstance(children, list):
                stack.extend((child, depth + 1) for child in reversed(children))
            continue
        yield part


def parse_message(data: bytes, max_bytes: int = MAX_MESSAGE_BYTES) -> ParsedEmail:
    if len(data) > max_bytes:
        raise MessageTooLarge(f"Message is {len(data)} bytes; the limit is {max_bytes}")
    warnings: list[str] = []
    msg = BytesParser(policy=policy.default).parsebytes(data)

    headers: list[tuple[str, str]] = []
    for name, raw in msg.raw_items():
        headers.append((name, _clean(_decode_header_value(name, str(raw)))))
    for defect in getattr(msg, "defects", [])[:10]:
        warnings.append(f"Header defect: {type(defect).__name__}")
    if not headers or not any(k.lower() == "from" for k, _ in headers):
        warnings.append("No From header found - this may not be a complete email")

    def first(name: str) -> str:
        lname = name.lower()
        return next((v for k, v in headers if k.lower() == lname), "")

    from_list = parse_addresses(first("From"))
    if sum(k.lower() == "from" for k, _ in headers) > 1 or len(from_list) != 1:
        warnings.append("Expected one unambiguous From address")
    remaining = MAX_BODY_CHARS
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []
    try:
        for part in _walk(msg, warnings):
            if _is_attachment(part):
                attachments.append(_attachment_from_part(part, warnings))
            elif part.get_content_maintype() == "text":
                content = _decode_text(part, warnings)
                if len(content) > remaining:
                    warnings.append("Combined message text truncated")
                dest = html_parts if part.get_content_type() == "text/html" else text_parts
                dest.append(content[:remaining])
                remaining = max(0, remaining - len(content))
    except Exception as exc:  # pragma: no cover - defensive; stdlib parser is lenient
        warnings.append(f"Body parsing stopped early: {type(exc).__name__}")

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)
    from pea.htmltext import MAX_LINKS

    links: list[Link] = list(html_links(html_body))
    seen = {link.href for link in links}
    for url in find_urls(text_body):
        if len(links) >= MAX_LINKS:
            break
        if url not in seen:
            seen.add(url)
            links.append(Link(url, "", "text"))

    if len(links) >= MAX_LINKS:
        warnings.append("Link inspection limit reached")
    return ParsedEmail(
        subject=first("Subject"),
        from_addr=from_list[0] if from_list else None,
        reply_to=tuple(parse_addresses(first("Reply-To"))),
        return_path=first("Return-Path").strip().strip("<>").lower(),
        to=tuple(parse_addresses(first("To"))),
        date=first("Date"),
        message_id=first("Message-ID"),
        headers=tuple(headers),
        text_body=text_body,
        html_body=html_body,
        links=tuple(links),
        attachments=tuple(attachments),
        parse_warnings=tuple(dict.fromkeys(warnings)),
    )


def extract_forwarded_original(data: bytes) -> bytes | None:
    """If ``data`` is a "Report phishing" wrapper around one attached email, return it.

    Many report buttons forward the suspicious email as a message/rfc822
    attachment. Analyzing the wrapper would only describe the reporter.
    """
    if len(data) > MAX_MESSAGE_BYTES:
        return None
    msg = BytesParser(policy=policy.default).parsebytes(data)
    inner = [p for p in _walk(msg, []) if p.get_content_type() == "message/rfc822"]
    if len(inner) != 1:
        return None
    payload = inner[0].get_payload()
    if not isinstance(payload, list) or not payload:
        return None
    try:
        return payload[0].as_bytes(policy=policy.default.clone(linesep="\r\n"))
    except Exception:
        return None
