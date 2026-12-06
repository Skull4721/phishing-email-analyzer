"""Attachment analysis by name, declared type and file signature only.

Attachments are never opened, rendered or executed: the parser hashes them and
compares the first bytes to known signatures; ZIP member *names* are listed.
"""

from __future__ import annotations

import re

from pea.config import Config
from pea.models import Attachment, Category, Finding, ParsedEmail

EXECUTABLE_EXT = {
    "exe",
    "scr",
    "com",
    "pif",
    "bat",
    "cmd",
    "msi",
    "msp",
    "dll",
    "cpl",
    "jar",
    "js",
    "jse",
    "vbs",
    "vbe",
    "wsf",
    "wsh",
    "hta",
    "ps1",
    "psm1",
    "lnk",
    "reg",
    "apk",
    "app",
    "sh",
    "elf",
    "chm",
    "msc",
    "appx",
    "msix",
}
DISK_IMAGE_EXT = {"iso", "img", "vhd", "vhdx", "udf"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "potm", "sldm", "xlsb"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "ace", "arj", "xz", "bz2"}
DOCUMENT_EXT = {
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "txt",
    "rtf",
    "csv",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "odt",
    "ods",
}

# What a file *should* start with for a given extension.
_EXPECTED_SIGNATURE = {
    "pdf": {"pdf"},
    "docx": {"zip"},
    "xlsx": {"zip"},
    "pptx": {"zip"},
    "docm": {"zip"},
    "xlsm": {"zip"},
    "doc": {"ole", "rtf"},
    "xls": {"ole"},
    "ppt": {"ole"},
    "msi": {"ole"},
    "zip": {"zip"},
    "rar": {"rar"},
    "7z": {"7z"},
    "png": {"png"},
    "jpg": {"jpg"},
    "jpeg": {"jpg"},
    "gif": {"gif"},
    "exe": {"exe"},
    "dll": {"exe"},
    "scr": {"exe"},
    "iso": {"iso"},
    "html": {"html"},
    "htm": {"html"},
    "rtf": {"rtf"},
}
# Declared MIME types that contradict an extension.
_EXPECTED_MIME_PREFIX = {
    "pdf": ("application/pdf",),
    "png": ("image/png",),
    "jpg": ("image/jpeg",),
    "jpeg": ("image/jpeg",),
    "gif": ("image/gif",),
    "txt": ("text/plain",),
    "csv": ("text/csv", "text/plain", "application/vnd.ms-excel"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml",),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml",),
}
_GENERIC_MIME = {"application/octet-stream", "application/binary", "application/x-download"}
_BIDI = {"‮", "‭", "‪", "‫", "‏", "‎", "⁦", "⁧", "⁨"}


def _ext(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    return name.rsplit(".", 1)[-1].strip() if "." in name else ""


def _risk_class(ext: str) -> tuple[str, int] | None:
    if ext in EXECUTABLE_EXT:
        return "a program or script that runs when opened", 45
    if ext in DISK_IMAGE_EXT:
        return "a disk image, used to smuggle programs past email filters", 40
    if ext in MACRO_EXT:
        return "an Office file that can contain macros", 35
    if ext in HTML_EXT:
        return "a web page that opens in the browser, often a fake login page", 30
    return None


def _one(att: Attachment, body_text: str) -> list[Finding]:
    findings: list[Finding] = []
    name = att.filename or "(no file name)"
    shown_name = "".join("?" if c in _BIDI else c for c in name)
    ext = _ext(name)
    evidence = (f"{shown_name} ({att.content_type}, {att.size} bytes)", f"SHA-256: {att.sha256}")

    if any(c in _BIDI for c in name):
        findings.append(
            Finding(
                "ATT-BIDI-NAME",
                Category.ATTACHMENTS,
                "File name hides its real extension",
                45,
                "The file name contains invisible right-to-left control characters, which "
                "make a name like 'invoice‮gpj.exe' display as 'invoiceexe.jpg'. There "
                "is no innocent reason for this in an attachment.",
                evidence,
                ("T1566.001", "T1036.002"),
            )
        )

    parts = [p.strip() for p in name.lower().split(".")]
    if len(parts) >= 3 and parts[-2] in DOCUMENT_EXT and _risk_class(ext):
        findings.append(
            Finding(
                "ATT-DOUBLE-EXT",
                Category.ATTACHMENTS,
                "Double file extension",
                30,
                f"'{shown_name}' is made to look like a .{parts[-2]} file, but the real "
                f"type is .{ext}. Windows hides known extensions by default, so the user "
                f"sees only '.{parts[-2]}'.",
                evidence,
                ("T1566.001", "T1036.007"),
            )
        )
    elif re.search(r"\s{3,}\.\w+$", name):
        findings.append(
            Finding(
                "ATT-PADDED-EXT",
                Category.ATTACHMENTS,
                "Extension pushed out of view",
                20,
                "The file name has a run of spaces before the extension so the real type "
                "is cut off in most mail apps.",
                evidence,
                ("T1566.001", "T1036"),
            )
        )

    risk = _risk_class(ext)
    if risk:
        description, weight = risk
        findings.append(
            Finding(
                f"ATT-RISKY-{ext.upper()}",
                Category.ATTACHMENTS,
                f"Risky attachment type (.{ext})",
                weight,
                f"'{shown_name}' is {description}. Business partners rarely need to send "
                "this type by email; treat it as hostile until proven otherwise.",
                evidence,
                ("T1566.001",),
            )
        )

    expected = _EXPECTED_SIGNATURE.get(ext)
    if att.detected_type and expected and att.detected_type not in expected:
        weight = 45 if att.detected_type in ("exe", "elf") else 25
        findings.append(
            Finding(
                "ATT-CONTENT-MISMATCH",
                Category.ATTACHMENTS,
                "File content does not match its extension",
                weight,
                f"'{shown_name}' is named .{ext}, but its first bytes are those of a "
                f"{att.detected_type.upper()} file. Disguising the file type is a deliberate "
                "act.",
                evidence,
                ("T1566.001", "T1036.008"),
            )
        )
    elif att.detected_type in ("exe", "elf") and ext not in ("exe", "dll", "scr", "com", "elf"):
        findings.append(
            Finding(
                "ATT-HIDDEN-EXECUTABLE",
                Category.ATTACHMENTS,
                "Attachment is a program",
                45,
                f"'{shown_name}' contains a Windows or Linux program even though its name "
                "does not say so.",
                evidence,
                ("T1566.001", "T1036.008"),
            )
        )

    mime_ok = _EXPECTED_MIME_PREFIX.get(ext)
    ctype = att.content_type.lower()
    if mime_ok and ctype not in _GENERIC_MIME and not ctype.startswith(mime_ok):
        findings.append(
            Finding(
                "ATT-MIME-MISMATCH",
                Category.ATTACHMENTS,
                "Declared type does not match the extension",
                12,
                f"The email labels '{shown_name}' as {att.content_type}, which is not what a "
                f".{ext} file should be. Mail filters often trust the label, so a wrong one "
                "can be an attempt to slip past them.",
                evidence,
                ("T1566.001",),
            )
        )

    if ext in ARCHIVE_EXT or (att.detected_type == "zip" and ext not in _EXPECTED_SIGNATURE):
        risky_members = [m for m in att.archive_members if _risk_class(_ext(m))]
        protected_hint = bool(
            re.search(
                r"(?i)\b(password|passcode|pw|kennwort|contraseña)\b\s*[:=is-]*\s*\S+", body_text
            )
        )
        if att.archive_encrypted or protected_hint:
            reason = (
                "is encrypted"
                if att.archive_encrypted
                else "comes with a password in the message body"
            )
            findings.append(
                Finding(
                    "ATT-PROTECTED-ARCHIVE",
                    Category.ATTACHMENTS,
                    "Password-protected archive",
                    35,
                    f"The archive '{shown_name}' {reason}. Encryption stops mail filters "
                    "and antivirus from looking inside, which is exactly why malware "
                    "senders use it.",
                    evidence,
                    ("T1566.001", "T1027.013"),
                )
            )
        if risky_members:
            findings.append(
                Finding(
                    "ATT-ARCHIVE-RISKY-CONTENT",
                    Category.ATTACHMENTS,
                    "Archive contains programs or scripts",
                    40,
                    f"'{shown_name}' contains files that run when opened: "
                    f"{', '.join(risky_members[:5])}. (Names were read from the archive "
                    "index; nothing was extracted.)",
                    evidence,
                    ("T1566.001",),
                )
            )
    return findings


def check_attachments(email: ParsedEmail, cfg: Config) -> list[Finding]:
    body = email.visible_text
    findings: list[Finding] = []
    for att in email.attachments:
        findings.extend(_one(att, body))
    return findings


DETECTORS = (check_attachments,)
