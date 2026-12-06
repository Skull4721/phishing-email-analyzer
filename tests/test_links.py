from __future__ import annotations

import pytest

from conftest import parse, rule_ids
from pea.detectors import links as L
from pea.domains import (
    defang_url,
    find_urls,
    parse_ip_host,
    registrable_domain,
    url_has_userinfo,
    url_host,
)


def run_all(email, cfg):
    out = []
    for detector in L.DETECTORS:
        out.extend(detector(email, cfg))
    return out


def test_text_href_mismatch(cfg):
    email = parse(
        text=None, html='<a href="https://evil.test/x">https://www.ledgerlyne.test/pay</a>'
    )
    findings = L.check_text_href_mismatch(email, cfg)
    assert rule_ids(findings) == {"LINK-TEXT-MISMATCH"}
    assert "hxxps://evil[.]test/x" in findings[0].evidence[0]


def test_matching_text_and_href_is_fine(cfg):
    email = parse(
        text=None,
        html='<a href="https://app.ledgerlyne.test/x">ledgerlyne.test</a>'
        '<a href="https://evil.test">Click here</a>',
    )
    assert L.check_text_href_mismatch(email, cfg) == []


@pytest.mark.parametrize(
    "href",
    [
        "http://203.0.113.9/login",
        "http://[2001:db8::1]/x",
        "http://3405803781/",
        "http://0xCB007109/",
    ],
)
def test_raw_ip_urls(cfg, href):
    email = parse(text=f"go to {href} now")
    assert rule_ids(L.check_ip_urls(email, cfg)) == {"LINK-RAW-IP"}


def test_shortener(cfg):
    email = parse(text="see https://bit.ly/abc123")
    assert rule_ids(L.check_shorteners(email, cfg)) == {"LINK-SHORTENER"}


def test_at_trick(cfg):
    email = parse(text="https://ledgerlyne.test@evil.test/pay")
    findings = L.check_userinfo_trick(email, cfg)
    assert rule_ids(findings) == {"LINK-AT-TRICK"}
    assert url_host("https://ledgerlyne.test@evil.test/pay") == "evil.test"


def test_suspicious_tld(cfg):
    email = parse(text="https://invoice-portal.example.zip/a")
    assert rule_ids(L.check_suspicious_tlds(email, cfg)) == {"LINK-SUSPICIOUS-TLD"}


def test_new_domains_excludes_known_sender_and_protected(cfg):
    email = parse(
        from_="a@partner.example",
        text="https://partner.example/a https://example.com/b https://ledgerlyne.test/c "
        "https://brand-new.example/d https://203.0.113.1/",
    )
    findings = L.check_new_domains(email, cfg)
    assert findings[0].evidence == ("brand-new[.]example",)


def test_dangerous_schemes_and_forms(cfg):
    email = parse(
        text=None,
        html='<a href="javascript:alert(1)">x</a>'
        '<form action="https://collect.test/p"><input name=p></form>',
    )
    found = rule_ids(run_all(email, cfg))
    assert {"LINK-DANGEROUS-SCHEME", "LINK-HTML-FORM"} <= found


def test_mailto_links_are_ignored(cfg):
    email = parse(
        from_="a@ledgerlyne.test",
        text=None,
        html='<a href="mailto:help@ledgerlyne.test">help@ledgerlyne.test</a>',
    )
    assert run_all(email, cfg) == []


def test_clean_email_has_no_link_findings(cfg):
    email = parse(from_="n@freightweekly.example", text="https://freightweekly.example/issue")
    assert run_all(email, cfg) == []


# ---- helpers in pea.domains


def test_find_urls_trims_punctuation_and_handles_www():
    assert find_urls("Go to https://a.example/x). Or www.b.example, ok") == [
        "https://a.example/x",
        "http://www.b.example",
    ]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://login.example.com/path?q=1", "hxxps://login[.]example[.]com/path?q=1"),
        ("HTTP://A.EXAMPLE/", "HXXP://A[.]EXAMPLE/"),
        ("ftp://files.example/x", "fxp://files[.]example/x"),
    ],
)
def test_defang_url(url, expected):
    assert defang_url(url) == expected


def test_domain_helpers():
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("a.b.example.test") == "example.test"
    assert registrable_domain("203.0.113.1") == "203.0.113.1"
    assert parse_ip_host("not-an-ip") is None
    assert parse_ip_host("99999999999") is None
    assert url_host("http://[bad") == ""
    assert url_has_userinfo("http://[bad") is False
    assert url_host("www.example.test/path") == "www.example.test"
