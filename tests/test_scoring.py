from __future__ import annotations

import pytest

from conftest import build_eml, parse
from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.models import Category, Finding, Verdict
from pea.scoring import (
    map_techniques,
    recommend_actions,
    score_findings,
    verdict_for,
)


def f(weight, rule="X", cat=Category.CONTENT, techniques=()):
    return Finding(rule, cat, "t", weight, "e", (), techniques)


@pytest.mark.parametrize(
    ("score", "verdict"),
    [
        (0, Verdict.LIKELY_SAFE),
        (24, Verdict.LIKELY_SAFE),
        (25, Verdict.SUSPICIOUS),
        (59, Verdict.SUSPICIOUS),
        (60, Verdict.MALICIOUS),
        (100, Verdict.MALICIOUS),
    ],
)
def test_threshold_boundaries(score, verdict):
    assert verdict_for(score, Config()) is verdict


def test_custom_thresholds():
    cfg = Config(suspicious_threshold=10, malicious_threshold=20)
    assert verdict_for(15, cfg) is Verdict.SUSPICIOUS
    assert verdict_for(20, cfg) is Verdict.MALICIOUS


def test_score_is_clamped():
    assert score_findings([f(80), f(80)]) == 100
    assert score_findings([f(-10)]) == 0
    assert score_findings([]) == 0


def test_severity_levels():
    assert [f(w).severity for w in (-5, 0, 5, 10, 25)] == ["info", "info", "low", "medium", "high"]


def test_techniques_only_for_risky_verdicts(cfg):
    email = parse()
    findings = [f(40, techniques=("T1566.001",)), f(30, techniques=("T1566.001", "T1036.007"))]
    mapped = map_techniques(email, findings, Verdict.MALICIOUS, cfg)
    assert [t["id"] for t in mapped] == ["T1036.007", "T1566.001"]
    assert mapped[1]["name"] == "Phishing: Spearphishing Attachment"
    assert map_techniques(email, findings, Verdict.LIKELY_SAFE, cfg) == []


def test_via_service_mapping(cfg):
    email = parse(from_="n@sharebox.test", text="https://sharebox.test/f/1")
    mapped = map_techniques(email, [f(30)], Verdict.SUSPICIOUS, cfg)
    assert [t["id"] for t in mapped] == ["T1566.003"]


def test_actions_safe():
    actions = recommend_actions(parse(), [], Verdict.LIKELY_SAFE)
    assert "legitimate" in actions[0]


def test_actions_malicious_cover_each_category():
    email = parse(text="https://evil.test")
    findings = [
        f(30, "LINK-RAW-IP", Category.LINKS),
        f(30, "ATT-RISKY-EXE", Category.ATTACHMENTS),
        f(30, "CONTENT-BEC", Category.CONTENT),
        f(30, "LOOKALIKE-TYPO", Category.LOOKALIKE),
        f(30, "HDR-STAFF-IMPERSONATION", Category.HEADERS),
    ]
    text = " ".join(recommend_actions(email, findings, Verdict.MALICIOUS))
    for phrase in (
        "Verify the sender",
        "verify matches",
        "reset their password",
        "SHA-256",
        "isolate the device",
        "gift cards",
        "takedown",
        "impersonated staff",
    ):
        assert phrase in text


def test_actions_suspicious_holds_message():
    actions = recommend_actions(parse(), [f(30)], Verdict.SUSPICIOUS)
    assert actions[0].startswith("Quarantine")


def test_end_to_end_credential_phish_is_malicious():
    data = build_eml(
        from_="IT Help Desk <helpdesk@bluepeakfreight-it.test>",
        subject="Password expires today",
        text=None,
        html="<p>Your password will expire. Verify your account immediately.</p>"
        '<a href="http://203.0.113.9/login">https://sso.bluepeakfreight.test</a>',
        auth="spf=fail; dkim=none; dmarc=fail",
    )
    report = analyze_bytes(data)
    assert report.verdict is Verdict.MALICIOUS
    assert any(t["id"] == "T1566.002" for t in report.techniques)
    as_dict = report.to_dict()
    assert as_dict["verdict"] == "Malicious"
    assert as_dict["findings"][0]["severity"] == "high"


def test_end_to_end_normal_mail_is_safe():
    report = analyze_bytes(build_eml(text="Lunch Friday?"))
    assert report.verdict is Verdict.LIKELY_SAFE
    assert report.techniques == []


def test_unwrap_can_be_disabled():
    from email.message import EmailMessage
    from email.parser import BytesParser
    from email.policy import SMTP, default

    inner = BytesParser(policy=default).parsebytes(
        build_eml(subject="inner", text="Buy gift cards ASAP and keep this confidential")
    )
    outer = EmailMessage()
    outer["From"] = "sam@bluepeakfreight.test"
    outer["Subject"] = "outer"
    outer.set_content("fwd")
    outer.add_attachment(inner)
    data = outer.as_bytes(policy=SMTP)
    assert analyze_bytes(data).summary["subject"] == "inner"
    assert any(x.rule_id == "META-UNWRAPPED" for x in analyze_bytes(data).findings)
    assert analyze_bytes(data, unwrap=False).summary["subject"] == "outer"
