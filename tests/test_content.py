from __future__ import annotations

from conftest import parse, rule_ids
from pea.detectors.content import (
    check_bec,
    check_brand_mismatch,
    check_credential_request,
    check_urgency,
)


def test_urgency_scales_and_caps(cfg):
    one = check_urgency(parse(text="Please reply ASAP."), cfg)[0]
    many = check_urgency(
        parse(
            subject="URGENT final notice",
            text="Act now. Your account will be suspended within 24 hours. Legal action follows.",
        ),
        cfg,
    )[0]
    assert one.weight == 10
    assert many.weight == 20
    assert '"urgent"' in many.evidence


def test_urgency_word_boundaries(cfg):
    # "nonurgent" and "asaparagus" style substrings must not match.
    assert check_urgency(parse(text="This is a nonurgent note about asaparagus."), cfg) == []


def test_credentials(cfg):
    found = check_credential_request(
        parse(text="Please verify your account and confirm your password."), cfg
    )
    assert found[0].weight == 20
    assert found[0].techniques == ("T1566.002",)


def test_credentials_from_html_only(cfg):
    email = parse(text=None, html="<p>Your <b>mailbox is full</b>.</p>")
    assert rule_ids(check_credential_request(email, cfg)) == {"CONTENT-CREDENTIALS"}


def test_bec_gift_cards(cfg):
    found = check_bec(
        parse(text="Are you at your desk? Buy gift cards and keep this confidential."), cfg
    )[0]
    assert found.title.startswith("Payment or gift-card")
    assert found.weight >= 40
    assert found.techniques == ("T1656",)


def test_bec_bank_change(cfg):
    found = check_bec(
        parse(text="Our bank details have changed, use the new account details."), cfg
    )[0]
    assert found.weight >= 30


def test_bec_opener_only_is_low(cfg):
    found = check_bec(parse(text="Are you available?"), cfg)[0]
    assert found.weight == 10
    assert found.techniques == ()


def test_no_content_findings_for_normal_mail(cfg):
    email = parse(text="Lunch at noon Friday?")
    for check in (check_urgency, check_credential_request, check_bec):
        assert check(email, cfg) == []


def test_brand_mismatch(cfg):
    email = parse(from_="Nimbus Support <help@nimbus-help.test>", subject="Your Nimbus mailbox")
    found = check_brand_mismatch(email, cfg)
    assert rule_ids(found) == {"CONTENT-BRAND-MISMATCH"}
    assert "cloudnimbus[.]test" in found[0].explanation


def test_brand_from_real_domain_is_fine(cfg):
    email = parse(from_="Nimbus <alerts@mail.cloudnimbus.test>", subject="Nimbus update")
    assert check_brand_mismatch(email, cfg) == []


def test_brand_mismatch_needs_sender(cfg):
    assert check_brand_mismatch(parse(from_="", subject="Nimbus"), cfg) == []
