from __future__ import annotations

import pytest

from conftest import parse, rule_ids
from pea.detectors.lookalike import (
    check_lookalikes,
    damerau_levenshtein,
    decode_punycode,
    match_lookalike,
    skeleton,
)

PROTECTED = ("bluepeakfreight.test", "ledgerlyne.test", "cloudnimbus.test", "acme.test")


@pytest.mark.parametrize(
    ("host", "technique", "protected"),
    [
        ("c1oudnimbus.test", "homoglyph", "cloudnimbus.test"),
        ("cloudnirnbus.test", "homoglyph", "cloudnimbus.test"),  # rn -> m
        ("ledgerlyne.example", "tld-swap", "ledgerlyne.test"),
        ("ledger-lyne.test", "hyphenation", "ledgerlyne.test"),
        ("bluepeakfreight-billing.test", "added-word", "bluepeakfreight.test"),
        ("bluepeakfrieght.test", "typo", "bluepeakfreight.test"),  # swapped letters
        ("ledgerlyn.test", "typo", "ledgerlyne.test"),
        ("bluepeakfreight.test.secure-login.example", "subdomain", "bluepeakfreight.test"),
        ("mail.c1oudnimbus.test", "homoglyph", "cloudnimbus.test"),
    ],
)
def test_lookalike_techniques(host, technique, protected):
    match = match_lookalike(host, PROTECTED)
    assert match is not None, host
    assert match.technique == technique
    assert match.protected == protected


def test_punycode_cyrillic():
    # "ledgerlyne" with a Cyrillic "е", encoded as punycode.
    host = "lеdgerlyne.test".encode("idna").decode("ascii")
    assert host.startswith("xn--")
    match = match_lookalike(host, PROTECTED)
    assert match is not None
    assert match.technique == "punycode"
    assert "lеdgerlyne" in match.detail


@pytest.mark.parametrize(
    "host",
    [
        "bluepeakfreight.test",
        "mail.bluepeakfreight.test",
        "freightweekly.example",
        "example.com",
        "203.0.113.5",
        "",
    ],
)
def test_not_lookalikes(host):
    assert match_lookalike(host, PROTECTED) is None


def test_short_names_are_skipped():
    assert match_lookalike("abc.example", ("abc.test",)) is None


def test_bad_punycode_does_not_crash():
    assert decode_punycode("xn--zz-invalid-ç.test")
    assert match_lookalike("xn--a.test", PROTECTED) is None


def test_skeleton_and_distance():
    assert skeleton("C1оudNimbus") == "cloudnimbus"
    assert skeleton("café") == "cafe"
    assert damerau_levenshtein("abcd", "abdc") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3
    assert damerau_levenshtein("same", "same") == 0
    assert damerau_levenshtein("a", "abcdefgh") == 7


def test_check_lookalikes_scans_sender_reply_to_return_path_and_links(cfg):
    email = parse(
        from_="Billing <billing@ledgerlyne.example>",
        extra={"Reply-To": "x@c1oudnimbus.test", "Return-Path": "<b@ledger-lyne.test>"},
        html='<a href="https://bluepeakfreight-sso.test/login">sign in</a>',
    )
    findings = check_lookalikes(email, cfg)
    assert rule_ids(findings) == {
        "LOOKALIKE-TLD-SWAP",
        "LOOKALIKE-HOMOGLYPH",
        "LOOKALIKE-HYPHENATION",
        "LOOKALIKE-ADDED-WORD",
    }
    link = next(f for f in findings if f.rule_id == "LOOKALIKE-ADDED-WORD")
    assert link.techniques == ("T1566.002",)
    assert "bluepeakfreight-sso[.]test" in link.explanation


def test_check_lookalikes_clean(cfg):
    assert check_lookalikes(parse(from_="a@bluepeakfreight.test"), cfg) == []
