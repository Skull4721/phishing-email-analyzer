import json
from email.message import EmailMessage

import pytest

from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.detectors.headers import trusted_auth_results
from pea.evaluate import load_manifest
from pea.parser import parse_message
from pea.web.app import create_app


def test_first_header_only():
    msg = parse_message(
        b"Authentication-Results: ; spf=pass\r\n"
        b"Authentication-Results: mx.bluepeakfreight.test; spf=pass\r\n\r\n"
    )
    assert trusted_auth_results(msg, Config()) == ({}, "", True)


def test_wrapper_still_checked():
    inner = EmailMessage()
    inner["From"] = "sam@bluepeakfreight.test"
    inner.set_content("Hello")
    outer = EmailMessage()
    outer["From"] = "user@example.com"
    outer["Subject"] = "wrapper"
    outer.set_content("Buy gift cards ASAP and keep this confidential")
    outer.add_attachment(inner)
    report = analyze_bytes(outer.as_bytes())
    assert report.summary["subject"] == "wrapper"
    assert report.summary["other_message"]["subject"] == ""


def test_partial_review(monkeypatch):
    monkeypatch.setattr("pea.parser.MAX_BODY_CHARS", 3)
    report = analyze_bytes(b"From: sam@example.com\nFrom: lee@example.org\n\nHello")
    assert len(report.summary["parse_warnings"]) == 2
    assert report.score >= 25


@pytest.mark.parametrize("entry", [{"file": "../outside.eml"}, {"file": "alias.eml"}])
def test_sample_stays_local(tmp_path, entry):
    (tmp_path / "a.eml").write_text("hello")
    (tmp_path / "alias.eml").symlink_to(tmp_path / "a.eml")
    (tmp_path / "manifest.json").write_text(json.dumps([dict(entry, label="Likely safe")]))
    with pytest.raises(ValueError):
        load_manifest(tmp_path)


@pytest.mark.parametrize(
    "values",
    [{"brands": {"Vendor": "vendor.test"}}, {"known_domains": [1]}, {"malicious_threshold": True}],
)
def test_config_types(values):
    with pytest.raises(ValueError):
        Config.from_mapping(values)


def test_upload_bound():
    with pytest.raises(ValueError):
        create_app(max_bytes=0)
