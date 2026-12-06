from __future__ import annotations

import pytest

from conftest import parse, rule_ids
from pea.config import Config
from pea.detectors.headers import (
    check_authentication,
    check_display_name,
    check_message_id,
    check_received_chain,
    check_sender_mismatch,
    parse_authentication_results,
)


class TestSenderMismatch:
    def test_reply_to_other_domain(self, cfg):
        email = parse(extra={"Reply-To": "x@freemail.test"})
        findings = check_sender_mismatch(email, cfg)
        assert rule_ids(findings) == {"HDR-REPLYTO-MISMATCH"}
        assert "freemail[.]test" in findings[0].explanation

    def test_reply_to_same_org_subdomain_is_fine(self, cfg):
        email = parse(extra={"Reply-To": "support@help.partner.example"})
        assert check_sender_mismatch(email, cfg) == []

    def test_return_path_mismatch_weight_depends_on_dmarc(self, cfg):
        passing = parse(extra={"Return-Path": "<b@esp.example>"})
        failing = parse(extra={"Return-Path": "<b@esp.example>"}, auth="spf=pass; dmarc=fail")
        assert check_sender_mismatch(passing, cfg)[0].weight == 0
        assert check_sender_mismatch(failing, cfg)[0].weight > 0

    def test_no_from(self, cfg):
        email = parse(from_="")
        assert rule_ids(check_sender_mismatch(email, cfg)) == {"HDR-NO-FROM"}


class TestDisplayName:
    def test_role_name_from_outside(self, cfg):
        email = parse(from_="IT Support <helpdesk@random.example>")
        assert rule_ids(check_display_name(email, cfg)) == {"HDR-ROLE-IMPERSONATION"}

    def test_role_name_from_inside_is_fine(self, cfg):
        email = parse(from_="IT Support <it@bluepeakfreight.test>")
        assert check_display_name(email, cfg) == []

    def test_staff_name_from_outside(self, cfg):
        email = parse(from_="Dana Whitfield <dana.w@freemail.test>")
        findings = check_display_name(email, cfg)
        assert rule_ids(findings) == {"HDR-STAFF-IMPERSONATION"}
        assert findings[0].techniques == ("T1656",)

    def test_embedded_address_in_display_name(self, cfg):
        email = parse(from_='"ceo@bluepeakfreight.test" <x@evil.test>')
        assert rule_ids(check_display_name(email, cfg)) == {"HDR-DISPLAY-EMAIL"}

    def test_word_boundaries(self, cfg):
        # "Admin" inside "Badminton" must not count as a role name.
        email = parse(from_="Badminton Club <club@sports.example>")
        assert check_display_name(email, cfg) == []

    def test_no_display_name(self, cfg):
        assert check_display_name(parse(from_="x@evil.test"), cfg) == []


class TestAuthentication:
    def test_parse_results(self):
        authserv, results = parse_authentication_results(
            "mx.example; spf=pass smtp.mailfrom=a.example; dkim=fail header.d=a; "
            "dmarc=fail (p=reject); dkim=pass"
        )
        assert authserv == "mx.example"
        assert results == {"spf": "pass", "dkim": "fail", "dmarc": "fail"}

    def test_all_pass_is_trust_signal(self, cfg):
        findings = check_authentication(parse(), cfg)
        assert rule_ids(findings) == {"AUTH-ALL-PASS"}
        assert findings[0].weight < 0

    @pytest.mark.parametrize(
        ("auth", "expected"),
        [
            (
                "spf=fail; dkim=fail; dmarc=fail",
                {"AUTH-SPF-FAIL", "AUTH-DKIM-FAIL", "AUTH-DMARC-FAIL"},
            ),
            ("spf=softfail; dkim=pass; dmarc=pass", {"AUTH-SPF-SOFTFAIL"}),
            ("spf=pass", {"AUTH-DKIM-MISSING", "AUTH-DMARC-MISSING"}),
            (
                "spf=none; dkim=none; dmarc=none",
                {"AUTH-SPF-NONE", "AUTH-DKIM-NONE", "AUTH-DMARC-NONE"},
            ),
        ],
    )
    def test_results(self, cfg, auth, expected):
        assert rule_ids(check_authentication(parse(auth=auth), cfg)) == expected

    def test_missing_header(self, cfg):
        findings = check_authentication(parse(auth=None), cfg)
        assert rule_ids(findings) == {"AUTH-MISSING"}
        assert "no Authentication-Results" in findings[0].explanation

    def test_untrusted_authserv_is_ignored(self, cfg):
        email = parse(
            auth=None,
            extra={"Authentication-Results": "attacker.test; spf=pass; dkim=pass; dmarc=pass"},
        )
        findings = check_authentication(email, cfg)
        assert rule_ids(findings) == {"AUTH-MISSING"}
        assert "could have been forged" in findings[0].explanation

    def test_without_trusted_list_uses_topmost(self):
        cfg = Config(trusted_authserv_ids=())
        email = parse(
            auth=None,
            extra={"Authentication-Results": "anyhost.test; spf=pass; dkim=pass; dmarc=fail"},
        )
        assert "AUTH-DMARC-FAIL" in rule_ids(check_authentication(email, cfg))

    def test_received_spf_fallback(self, cfg):
        email = parse(auth=None, extra={"Received-SPF": "fail (domain does not designate)"})
        findings = rule_ids(check_authentication(email, cfg))
        assert "AUTH-SPF-FAIL" in findings


class TestReceivedChain:
    def test_normal_chain_only_has_private_info(self, cfg):
        findings = check_received_chain(parse(), cfg)
        assert rule_ids(findings) == {"ROUTE-PRIVATE-IP"}
        assert findings[0].weight == 0
        # Documentation ranges (198.51.100.0/24) are not reported as private.
        assert findings[0].evidence == ("10.0.0.5",)

    def test_no_received(self, cfg):
        assert rule_ids(check_received_chain(parse(received=[]), cfg)) == {"ROUTE-NO-RECEIVED"}

    def test_time_going_backwards(self, cfg):
        hops = [
            "from b ([198.51.100.2]) by mx; Tue, 03 Nov 2026 09:00:00 +0000",
            "from a ([198.51.100.1]) by b; Tue, 03 Nov 2026 10:00:00 +0000",
        ]
        assert "ROUTE-TIME-BACKWARDS" in rule_ids(check_received_chain(parse(received=hops), cfg))

    def test_slow_delivery_and_future_date(self, cfg):
        hops = [
            "from b ([198.51.100.2]) by mx; Thu, 05 Nov 2026 10:00:00 +0000",
            "from a ([198.51.100.1]) by b; Tue, 03 Nov 2026 10:00:00 +0000",
        ]
        email = parse(received=hops, date="Fri, 06 Nov 2026 10:00:00 +0000")
        assert {"ROUTE-SLOW-DELIVERY", "ROUTE-DATE-FUTURE"} <= rule_ids(
            check_received_chain(email, cfg)
        )

    def test_bogon_and_many_hops(self, cfg):
        hops = [
            f"from h{i} ([198.51.100.{i}]) by x; Tue, 03 Nov 2026 10:00:00 +0000" for i in range(13)
        ]
        hops.append("from evil ([127.0.0.1]) by x; Tue, 03 Nov 2026 10:00:00 +0000")
        findings = rule_ids(check_received_chain(parse(received=hops), cfg))
        assert {"ROUTE-MANY-HOPS", "ROUTE-BOGON-IP"} <= findings

    def test_unparseable_received_lines(self, cfg):
        hops = ["garbage without date", "from x [not-an-ip] by y; not a date"]
        assert check_received_chain(parse(received=hops), cfg) == []


def test_missing_message_id(cfg):
    assert rule_ids(check_message_id(parse(message_id=None), cfg)) == {"HDR-NO-MESSAGE-ID"}
    assert check_message_id(parse(), cfg) == []
