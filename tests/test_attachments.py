from __future__ import annotations

import io
import zipfile

import pytest

from conftest import parse, rule_ids
from pea.detectors.attachments import check_attachments

PDF = b"%PDF-1.4\n%%EOF"
EXE = b"MZ" + b"\x00" * 40


def findings_for(cfg, *atts, text="See attached."):
    return check_attachments(parse(text=text, attachments=list(atts)), cfg)


def test_clean_pdf(cfg):
    assert findings_for(cfg, ("invoice.pdf", PDF, "application/pdf")) == []


def test_double_extension_executable(cfg):
    found = findings_for(cfg, ("Scan.pdf.exe", EXE, "application/octet-stream"))
    assert {"ATT-DOUBLE-EXT", "ATT-RISKY-EXE"} <= rule_ids(found)
    double = next(f for f in found if f.rule_id == "ATT-DOUBLE-EXT")
    assert "T1036.007" in double.techniques
    assert any(e.startswith("SHA-256: ") for e in double.evidence)


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("run.js", "ATT-RISKY-JS"),
        ("disk.iso", "ATT-RISKY-ISO"),
        ("disk.img", "ATT-RISKY-IMG"),
        ("login.html", "ATT-RISKY-HTML"),
        ("page.htm", "ATT-RISKY-HTM"),
        ("budget.xlsm", "ATT-RISKY-XLSM"),
        ("report.docm", "ATT-RISKY-DOCM"),
        ("setup.msi", "ATT-RISKY-MSI"),
        ("shortcut.lnk", "ATT-RISKY-LNK"),
    ],
)
def test_risky_types(cfg, name, rule):
    assert rule in rule_ids(findings_for(cfg, (name, b"placeholder", "application/octet-stream")))


def test_content_mismatch_exe_named_pdf(cfg):
    found = findings_for(cfg, ("invoice.pdf", EXE, "application/pdf"))
    mismatch = next(f for f in found if f.rule_id == "ATT-CONTENT-MISMATCH")
    assert mismatch.weight >= 45


def test_hidden_executable_without_known_extension(cfg):
    found = findings_for(cfg, ("readme.dat", EXE, "application/octet-stream"))
    assert "ATT-HIDDEN-EXECUTABLE" in rule_ids(found)


def test_mime_mismatch(cfg):
    found = findings_for(cfg, ("photo.png", b"\x89PNG....", "application/pdf"))
    assert rule_ids(found) == {"ATT-MIME-MISMATCH"}


def test_generic_mime_is_not_a_mismatch(cfg):
    assert findings_for(cfg, ("photo.png", b"\x89PNG....", "application/octet-stream")) == []


def test_bidi_override_name(cfg):
    found = findings_for(cfg, ("invoice‮gpj.exe", EXE, "application/octet-stream"))
    bidi = next(f for f in found if f.rule_id == "ATT-BIDI-NAME")
    assert "‮" not in bidi.evidence[0]


def test_padded_extension(cfg):
    found = findings_for(cfg, ("statement      .txt", b"hello", "text/plain"))
    assert "ATT-PADDED-EXT" in rule_ids(found)


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in members:
            zf.writestr(name, b"x")
    return buf.getvalue()


def test_password_mentioned_with_archive(cfg):
    found = findings_for(
        cfg, ("docs.zip", _zip(["a.txt"]), "application/zip"), text="The archive password: 4471"
    )
    assert rule_ids(found) == {"ATT-PROTECTED-ARCHIVE"}


def test_archive_with_script_inside(cfg):
    found = findings_for(cfg, ("docs.zip", _zip(["invoice.pdf.js"]), "application/zip"))
    assert "ATT-ARCHIVE-RISKY-CONTENT" in rule_ids(found)


def test_plain_archive_is_quiet(cfg):
    assert findings_for(cfg, ("photos.zip", _zip(["a.jpg"]), "application/zip")) == []
