"""Header analysis: sender mismatches, impersonation, authentication, routing."""

from __future__ import annotations

import ipaddress
import itertools
import re
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

from pea.config import Config
from pea.domains import defang_domain, defang_email, is_same_or_subdomain, registrable_domain
from pea.models import Category, Finding, ParsedEmail

IMPERSONATION_TERMS = (
    "it support",
    "it help desk",
    "helpdesk",
    "help desk",
    "service desk",
    "it department",
    "it team",
    "administrator",
    "admin",
    "payroll",
    "human resources",
    "hr department",
    "security team",
    "accounts payable",
    "finance department",
    "ceo",
    "cfo",
    "office of the ceo",
    "mail system",
    "postmaster",
    "it services",
)


def _is_internal(domain: str, cfg: Config) -> bool:
    return any(is_same_or_subdomain(domain, d) for d in cfg.internal_domains)


def _org(domain: str) -> str:
    return registrable_domain(domain)


# ---------------------------------------------------------------- sender mismatch


def check_sender_mismatch(email: ParsedEmail, cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    if email.from_addr is None:
        findings.append(
            Finding(
                "HDR-NO-FROM",
                Category.HEADERS,
                "No usable From address",
                10,
                "The From header is missing or could not be parsed, so the sender cannot "
                "be identified. Legitimate mail almost always has a valid From address.",
            )
        )
        return findings
    from_org = _org(email.from_addr.domain)

    for reply in email.reply_to:
        if reply.domain and _org(reply.domain) != from_org:
            findings.append(
                Finding(
                    "HDR-REPLYTO-MISMATCH",
                    Category.HEADERS,
                    "Replies go to a different domain than the sender",
                    20,
                    f"The email says it is from {defang_domain(from_org)}, but hitting Reply "
                    f"would send your answer to {defang_domain(_org(reply.domain))}. "
                    "Attackers use this so the conversation continues on an address they "
                    "control, a common pattern in invoice and payment fraud.",
                    (
                        f"From: {defang_email(email.from_addr.address)}",
                        f"Reply-To: {defang_email(reply.address)}",
                    ),
                )
            )
            break

    rp_domain = email.return_path.rsplit("@", 1)[1] if "@" in email.return_path else ""
    dmarc_pass = trusted_auth_results(email, cfg)[0].get("dmarc") == "pass"
    if rp_domain and _org(rp_domain) != from_org:
        findings.append(
            Finding(
                "HDR-RETURNPATH-MISMATCH",
                Category.HEADERS,
                "Bounce address (Return-Path) is on another domain",
                0 if dmarc_pass else 8,
                f"Bounces go to {defang_domain(_org(rp_domain))} rather than "
                f"{defang_domain(from_org)}. This is normal for newsletters sent through a "
                "mailing service, so on its own it is weak evidence; it matters more when "
                "DMARC does not pass"
                + (" (here DMARC passed, so no points are added)." if dmarc_pass else "."),
                (f"Return-Path: {defang_email(email.return_path)}",),
            )
        )
    return findings


# ------------------------------------------------------- display-name impersonation


def check_display_name(email: ParsedEmail, cfg: Config) -> list[Finding]:
    sender = email.from_addr
    if sender is None or not sender.display_name:
        return []
    name = sender.display_name
    lname = name.lower()
    external = not _is_internal(sender.domain, cfg)
    findings: list[Finding] = []

    embedded = re.findall(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+", name)
    for addr in embedded:
        if addr.lower() != sender.address:
            findings.append(
                Finding(
                    "HDR-DISPLAY-EMAIL",
                    Category.HEADERS,
                    "Display name shows a different email address",
                    30,
                    f"The sender's name is written as an email address "
                    f"({defang_domain(addr)}), but the real address is "
                    f"{defang_email(sender.address)}. Many mail apps show only the name, "
                    "so the reader sees a trusted-looking address that is not the real one.",
                    (f"Display name: {defang_domain(name)}",),
                    ("T1656",),
                )
            )
            return findings

    if not external:
        return findings

    staff = next((s for s in cfg.staff_names if s.lower() in lname), None)
    if staff:
        findings.append(
            Finding(
                "HDR-STAFF-IMPERSONATION",
                Category.HEADERS,
                "Uses a staff member's name from an outside address",
                30,
                f"The display name matches staff member '{staff}', but the message came "
                f"from {defang_domain(sender.domain)}, which is not one of your domains. "
                "This is the classic setup for CEO fraud and gift-card scams.",
                (f"From: {name} <{defang_email(sender.address)}>",),
                ("T1656",),
            )
        )
        return findings

    term = next(
        (t for t in IMPERSONATION_TERMS if re.search(rf"(?<![a-z]){re.escape(t)}(?![a-z])", lname)),
        None,
    )
    if term:
        findings.append(
            Finding(
                "HDR-ROLE-IMPERSONATION",
                Category.HEADERS,
                "Claims to be an internal team but sends from outside",
                25,
                f"The display name says '{name}', which reads like an internal team, but "
                f"the address is on {defang_domain(sender.domain)}, outside your "
                "organisation. Real internal teams send from your own domain.",
                (f"From: {name} <{defang_email(sender.address)}>",),
                ("T1656",),
            )
        )
    return findings


# ------------------------------------------------------------- authentication


_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_AUTH_WEIGHTS = {
    "dmarc": {"fail": 30, "none": 6, "temperror": 4, "permerror": 8},
    "spf": {"fail": 15, "softfail": 8, "none": 4, "neutral": 4, "permerror": 6, "temperror": 2},
    "dkim": {"fail": 15, "none": 4, "neutral": 4, "permerror": 6, "temperror": 2, "policy": 6},
}
_AUTH_WHAT = {
    "spf": "SPF checks whether the sending server is allowed to send for the domain",
    "dkim": "DKIM checks a cryptographic signature that proves the message was not altered",
    "dmarc": "DMARC checks that the visible From domain is the one SPF/DKIM actually verified",
}


def parse_authentication_results(value: str) -> tuple[str, dict[str, str]]:
    """Return (authserv-id, {method: result}) from one Authentication-Results value.

    Only the first result per method is kept, as RFC 8601 lists them in order.
    """
    authserv = value.split(";", 1)[0].strip().split()[0].lower() if value.strip() else ""
    results: dict[str, str] = {}
    body = value.split(";", 1)[1] if ";" in value else ""
    for method, result in _RESULT_RE.findall(body):
        results.setdefault(method.lower(), result.lower())
    return authserv, results


def _received_spf(email: ParsedEmail) -> str:
    values = email.header_values("Received-SPF")
    if not values:
        return ""
    return values[0].strip().split()[0].lower() if values[0].strip() else ""


def trusted_auth_results(email: ParsedEmail, cfg: Config) -> tuple[dict[str, str], str, bool]:
    """Pick the authentication results we can trust.

    Returns (results, source, had_any_ar_header). Results stamped by a host that
    is not in ``trusted_authserv_ids`` are ignored, because the sender can write
    any Authentication-Results header they like before the message reaches you.
    """
    ar_values = email.header_values("Authentication-Results")
    for value in ar_values:  # topmost (newest) first
        authserv, results = parse_authentication_results(value)
        trusted = not cfg.trusted_authserv_ids or authserv in cfg.trusted_authserv_ids
        if trusted and results:
            return results, authserv, True
        if not cfg.trusted_authserv_ids:
            break
    spf = _received_spf(email)
    if spf:
        return {"spf": spf}, "Received-SPF", bool(ar_values)
    return {}, "", bool(ar_values)


def check_authentication(email: ParsedEmail, cfg: Config) -> list[Finding]:
    chosen, source, had_ar = trusted_auth_results(email, cfg)
    ar_values = had_ar
    if not chosen:
        detail = (
            "Authentication-Results headers exist, but none came from a server you trust "
            f"({', '.join(cfg.trusted_authserv_ids)}), so they could have been forged by the "
            "sender."
            if ar_values
            else "There is no Authentication-Results header at all."
        )
        return [
            Finding(
                "AUTH-MISSING",
                Category.AUTH,
                "Sender authentication could not be verified",
                10,
                f"{detail} Without SPF, DKIM and DMARC results there is no proof the "
                "message really came from the domain it claims.",
            )
        ]

    findings: list[Finding] = []
    for method in ("dmarc", "spf", "dkim"):
        result = chosen.get(method)
        if result is None:
            weight = 5 if method == "dmarc" else 3
            findings.append(
                Finding(
                    f"AUTH-{method.upper()}-MISSING",
                    Category.AUTH,
                    f"No {method.upper()} result recorded",
                    weight,
                    f"The receiving server did not record a {method.upper()} result. "
                    f"{_AUTH_WHAT[method]}.",
                    (f"Checked by: {source}",),
                )
            )
            continue
        weight = _AUTH_WEIGHTS[method].get(result, 0)
        if weight:
            findings.append(
                Finding(
                    f"AUTH-{method.upper()}-{result.upper()}",
                    Category.AUTH,
                    f"{method.upper()} result: {result}",
                    weight,
                    f"{_AUTH_WHAT[method]}. Here it returned '{result}', so the claimed "
                    "sender is not confirmed"
                    + (" and the message may be spoofed." if result == "fail" else "."),
                    (f"{method}={result} (checked by {source})",),
                )
            )
    if all(chosen.get(m) == "pass" for m in ("spf", "dkim", "dmarc")):
        findings.append(
            Finding(
                "AUTH-ALL-PASS",
                Category.AUTH,
                "SPF, DKIM and DMARC all passed",
                -10,
                "The sending domain is authenticated. This proves who sent the message, "
                "not that the sender is honest: attackers can pass these checks on domains "
                "they own, so lookalike-domain findings still apply.",
                (f"Checked by: {source}",),
            )
        )
    return findings


# ---------------------------------------------------------------- routing


_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


def is_private_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """RFC 1918 / CGNAT / ULA only. (ipaddress.is_private also covers documentation ranges.)"""
    return any(ip.version == net.version and ip in net for net in _PRIVATE_NETS)


_RECEIVED_IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)\]")


def _received_time(value: str) -> datetime | None:
    if ";" not in value:
        return None
    try:
        dt = parsedate_to_datetime(value.rsplit(";", 1)[1].strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_received_chain(email: ParsedEmail) -> list[dict]:
    """Hops from origin (oldest) to your gateway (newest)."""
    hops = []
    for value in reversed(email.header_values("Received")):
        from_clause = value.split(" by ", 1)[0]
        ips = []
        for raw in _RECEIVED_IP_RE.findall(from_clause):
            try:
                ips.append(ipaddress.ip_address(raw))
            except ValueError:
                continue
        hops.append({"raw": value, "ips": ips, "time": _received_time(value)})
    return hops


def check_received_chain(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hops = parse_received_chain(email)
    if not hops:
        return [
            Finding(
                "ROUTE-NO-RECEIVED",
                Category.ROUTING,
                "No Received headers",
                8,
                "Every email that crosses the internet gets a Received line from each "
                "server. None are present, so this file may be hand-made or was stripped.",
            )
        ]
    findings: list[Finding] = []
    if len(hops) > 12:
        findings.append(
            Finding(
                "ROUTE-MANY-HOPS",
                Category.ROUTING,
                f"Unusually long route ({len(hops)} hops)",
                5,
                "Most messages pass through fewer than ten servers. A very long chain can "
                "mean relaying through open relays or forged Received lines.",
            )
        )

    private_ips, bogon_ips = [], []
    for hop in hops:
        for ip in hop["ips"]:
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
                bogon_ips.append(str(ip))
            elif is_private_ip(ip):
                private_ips.append(str(ip))
    if bogon_ips:
        findings.append(
            Finding(
                "ROUTE-BOGON-IP",
                Category.ROUTING,
                "Route contains impossible source addresses",
                10,
                "A Received line claims the message came from a loopback, link-local or "
                "unspecified address. Real mail servers do not relay from these, so the "
                "line is likely forged to confuse analysis.",
                tuple(bogon_ips[:5]),
            )
        )
    if private_ips:
        findings.append(
            Finding(
                "ROUTE-PRIVATE-IP",
                Category.ROUTING,
                "Private network addresses in the route",
                0,
                "Some hops use private (internal) IP addresses. This is normal for the "
                "sender's own network and your internal mail servers, and is shown for "
                "context only.",
                tuple(sorted(set(private_ips))[:5]),
            )
        )

    times = [h["time"] for h in hops if h["time"] is not None]
    backwards = any(
        later < earlier - timedelta(minutes=5) for earlier, later in itertools.pairwise(times)
    )
    if backwards:
        findings.append(
            Finding(
                "ROUTE-TIME-BACKWARDS",
                Category.ROUTING,
                "Timestamps go backwards along the route",
                10,
                "A later server stamped an earlier time than the server before it (by more "
                "than five minutes). Clock drift happens, but this is also a sign that some "
                "Received lines were forged.",
            )
        )
    if len(times) >= 2 and times[-1] - times[0] > timedelta(hours=24):
        findings.append(
            Finding(
                "ROUTE-SLOW-DELIVERY",
                Category.ROUTING,
                "Delivery took more than a day",
                4,
                "The first and last servers are more than 24 hours apart. Often harmless "
                "(queued retries), occasionally a sign of a re-sent or replayed message.",
            )
        )
    try:
        sent = parsedate_to_datetime(email.date) if email.date else None
    except (TypeError, ValueError):
        sent = None
    if sent is not None and times:
        sent = sent if sent.tzinfo else sent.replace(tzinfo=UTC)
        if sent - times[-1] > timedelta(hours=1):
            findings.append(
                Finding(
                    "ROUTE-DATE-FUTURE",
                    Category.ROUTING,
                    "Date header is in the future",
                    6,
                    "The Date the sender wrote is more than an hour after your server "
                    "received the message. Some bulk senders fake dates to stay at the top "
                    "of the inbox.",
                    (f"Date: {email.date}",),
                )
            )
    return findings


def check_message_id(email: ParsedEmail, cfg: Config) -> list[Finding]:
    if email.message_id.strip():
        return []
    return [
        Finding(
            "HDR-NO-MESSAGE-ID",
            Category.HEADERS,
            "Missing Message-ID",
            4,
            "Mail servers add a unique Message-ID to almost every message. A missing one "
            "suggests the email was produced by a script rather than a normal mail system.",
        )
    ]


DETECTORS = (
    check_sender_mismatch,
    check_display_name,
    check_authentication,
    check_received_chain,
    check_message_id,
)
