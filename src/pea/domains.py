"""Small, dependency-free helpers for URLs, hosts and de-fanging."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# Multi-label public suffixes we care about. A full Public Suffix List would be
# more accurate; this keeps the tool offline and dependency-free (see README).
_MULTI_LABEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "co.in",
    "com.br",
    "com.mx",
    "co.za",
    "com.cn",
    "com.sg",
    "com.tr",
}

_URL_RE = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s<>"'`]+|www\.[^\s<>"'`]+)""")
_TRAILING_PUNCT = ".,;:!?)]}'\""


def find_urls(text: str, limit: int = 500) -> list[str]:
    """Find URLs in plain text. Trailing punctuation from prose is trimmed."""
    urls: list[str] = []
    for match in _URL_RE.finditer(text or ""):
        url = match.group(1).rstrip(_TRAILING_PUNCT)
        if url.lower().startswith("www."):
            url = "http://" + url
        urls.append(url)
        if len(urls) >= limit:
            break
    return urls


def url_host(url: str) -> str:
    """Return the lower-case host of a URL, or "" if there is none."""
    candidate = url.strip()
    if "://" not in candidate and not candidate.lower().startswith(("mailto:", "javascript:")):
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
        host = parts.hostname or ""
    except ValueError:
        return ""
    return host.strip(".").lower()


def url_has_userinfo(url: str) -> bool:
    """True for ``http://trusted.test@evil.test/`` style URLs."""
    try:
        netloc = urlsplit(url.strip()).netloc
    except ValueError:
        return False
    return "@" in netloc


def parse_ip_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Recognise dotted, bracketed, decimal (3232235777) and hex (0xC0A80101) IPs."""
    host = host.strip("[]")
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        if host.isdigit():
            return ipaddress.IPv4Address(int(host))
        if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", host):
            return ipaddress.IPv4Address(int(host, 16))
    except ValueError:
        return None
    return None


def registrable_domain(host: str) -> str:
    """Best-effort "example.co.uk" from "mail.login.example.co.uk"."""
    host = host.strip(".").lower()
    if not host or parse_ip_host(host) is not None:
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_same_or_subdomain(host: str, domain: str) -> bool:
    host, domain = host.lower().strip("."), domain.lower().strip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


def defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def defang_email(address: str) -> str:
    """Defang only the domain of an address: "sam.lee@corp[.]test"."""
    if "@" not in address:
        return defang_domain(address)
    local, domain = address.rsplit("@", 1)
    return f"{local}@{defang_domain(domain)}"


def defang_url(url: str) -> str:
    """Make a URL unclickable for safe sharing: hxxp:// and [.] in the host."""
    out = re.sub(r"(?i)^http", lambda m: "hxxp" if m.group(0).islower() else "HXXP", url.strip())
    out = re.sub(r"(?i)^ftp", "fxp", out)
    host = url_host(url)
    if host:
        idx = out.lower().find(host)
        if idx != -1:
            out = out[:idx] + defang_domain(out[idx : idx + len(host)]) + out[idx + len(host) :]
    return out


def tld(host: str) -> str:
    return host.rsplit(".", 1)[-1].lower() if "." in host else ""
