"""Link analysis. URLs are only parsed as text; nothing is ever fetched."""

from __future__ import annotations

import re

from pea.config import Config
from pea.domains import (
    defang_domain,
    defang_url,
    is_same_or_subdomain,
    parse_ip_host,
    registrable_domain,
    tld,
    url_has_userinfo,
    url_host,
)
from pea.models import Category, Finding, Link, ParsedEmail

_DOMAINISH_RE = re.compile(
    r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]\S*)?$"
)
MAX_EVIDENCE = 5


def _displayed_host(text: str) -> str:
    """Host shown in a link's visible text, if the text looks like a URL/domain."""
    text = text.strip()
    match = _DOMAINISH_RE.match(text)
    if not match:
        return ""
    host = match.group(1).lower()
    # "Click.here" style text is not a domain; require a plausible TLD.
    return host if 2 <= len(tld(host)) <= 24 and tld(host).isalpha() else ""


def _web_links(email: ParsedEmail) -> list[Link]:
    return [
        link
        for link in email.links
        if not link.href.lower().startswith(("mailto:", "tel:", "cid:", "#"))
    ]


def check_scheme(email: ParsedEmail, cfg: Config) -> list[Finding]:
    bad = [
        link
        for link in email.links
        if link.href.lower().lstrip().startswith(("javascript:", "data:", "vbscript:", "file:"))
    ]
    if not bad:
        return []
    return [
        Finding(
            "LINK-DANGEROUS-SCHEME",
            Category.LINKS,
            "Link runs script or embeds data",
            30,
            "A link uses a javascript:, data:, vbscript: or file: address. Legitimate "
            "emails link to web pages; these schemes are used to run code or show a fake "
            "login page without hosting it anywhere.",
            tuple(defang_url(link.href)[:120] for link in bad[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_text_href_mismatch(email: ParsedEmail, cfg: Config) -> list[Finding]:
    mismatches = []
    for link in _web_links(email):
        if link.source != "html":
            continue
        shown = _displayed_host(link.display_text)
        real = url_host(link.href)
        if not shown or not real:
            continue
        if registrable_domain(shown) != registrable_domain(real):
            mismatches.append(
                f"shows {defang_domain(shown)} but goes to {defang_url(link.href)[:120]}"
            )
    if not mismatches:
        return []
    return [
        Finding(
            "LINK-TEXT-MISMATCH",
            Category.LINKS,
            "Link text shows one site but opens another",
            30,
            "The visible text of a link is a web address, but clicking it opens a "
            "different site. This is one of the strongest signs of a phishing link.",
            tuple(mismatches[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_ip_urls(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hits = [link.href for link in _web_links(email) if parse_ip_host(url_host(link.href))]
    if not hits:
        return []
    return [
        Finding(
            "LINK-RAW-IP",
            Category.LINKS,
            "Link points to a bare IP address",
            20,
            "A link goes to a numeric IP address instead of a domain name. Companies "
            "almost never do this in email; attackers do it to avoid domain reputation "
            "checks.",
            tuple(defang_url(h)[:120] for h in hits[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_shorteners(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hits = [
        link.href
        for link in _web_links(email)
        if any(is_same_or_subdomain(url_host(link.href), s) for s in cfg.url_shorteners)
    ]
    if not hits:
        return []
    return [
        Finding(
            "LINK-SHORTENER",
            Category.LINKS,
            "Link uses a URL shortener",
            10,
            "A shortened link hides where it really goes. Not malicious by itself, but it "
            "stops the reader (and this tool) from seeing the destination.",
            tuple(defang_url(h)[:120] for h in hits[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_userinfo_trick(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hits = [link.href for link in _web_links(email) if url_has_userinfo(link.href)]
    if not hits:
        return []
    return [
        Finding(
            "LINK-AT-TRICK",
            Category.LINKS,
            "Link hides its real destination with '@'",
            25,
            "Everything before an '@' in a web address is ignored by the browser. "
            "'https://trusted.test@evil.test/' really opens evil.test. Legitimate links "
            "do not use this.",
            tuple(defang_url(h)[:120] for h in hits[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_suspicious_tlds(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hosts = sorted(
        {
            url_host(link.href)
            for link in _web_links(email)
            if tld(url_host(link.href)) in cfg.suspicious_tlds
        }
    )
    if not hosts:
        return []
    return [
        Finding(
            "LINK-SUSPICIOUS-TLD",
            Category.LINKS,
            "Link uses a domain ending often abused",
            10,
            "These domain endings are cheap and heavily used for short-lived phishing "
            "sites. Some legitimate sites use them too, so this is a supporting signal.",
            tuple(defang_domain(h) for h in hosts[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


def check_new_domains(email: ParsedEmail, cfg: Config) -> list[Finding]:
    sender_org = registrable_domain(email.from_addr.domain) if email.from_addr else ""
    trusted = (*cfg.known_domains, *cfg.protected_domains, *cfg.url_shorteners)
    new = set()
    for link in _web_links(email):
        host = url_host(link.href)
        if not host or parse_ip_host(host):
            continue
        org = registrable_domain(host)
        if org == sender_org or any(is_same_or_subdomain(host, d) for d in trusted):
            continue
        new.add(org)
    if not new:
        return []
    return [
        Finding(
            "LINK-NEW-DOMAIN",
            Category.LINKS,
            "Links to domains not seen before",
            6,
            "These link domains are not in your list of domains seen in normal mail and "
            "are not the sender's own domain. New domains are not bad by themselves, but "
            "phishing sites are usually only days old. (Offline tool: no WHOIS lookup.)",
            tuple(defang_domain(d) for d in sorted(new)[:MAX_EVIDENCE]),
        )
    ]


def check_forms(email: ParsedEmail, cfg: Config) -> list[Finding]:
    forms = [link for link in email.links if link.source == "form"]
    if not forms:
        return []
    return [
        Finding(
            "LINK-HTML-FORM",
            Category.LINKS,
            "Email contains a form that submits data",
            25,
            "The email body has an HTML form that sends whatever you type to a web "
            "address. Real companies never ask you to type passwords into an email.",
            tuple(defang_url(f.href)[:120] for f in forms[:MAX_EVIDENCE]),
            ("T1566.002",),
        )
    ]


DETECTORS = (
    check_scheme,
    check_text_href_mismatch,
    check_ip_urls,
    check_shorteners,
    check_userinfo_trick,
    check_suspicious_tlds,
    check_new_domains,
    check_forms,
)
