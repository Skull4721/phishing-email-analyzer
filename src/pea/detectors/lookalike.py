"""Lookalike-domain detection against a configured list of protected domains.

Techniques covered:
- punycode (xn--) labels decoded and compared after confusable folding
- homoglyphs / confusables: Cyrillic and Greek letters, 0/o, 1/l, rn/m, vv/w
- small edit distance (typos, swapped or doubled letters)
- added hyphens or extra words ("bluepeak-freight", "bluepeakfreight-billing")
- TLD swaps ("bluepeakfreight.example" vs "bluepeakfreight.test")
- protected name buried in a subdomain ("bluepeakfreight.test.login.evil.test")
"""

from __future__ import annotations

import contextlib
import unicodedata
from dataclasses import dataclass

from pea.config import Config
from pea.domains import (
    defang_domain,
    is_same_or_subdomain,
    parse_ip_host,
    registrable_domain,
    url_host,
)
from pea.models import Category, Finding, ParsedEmail

# Characters that look like ASCII letters. Not the full Unicode confusables
# table, but the ones seen in real phishing kits.
_CONFUSABLES = {
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "ɡ": "g",
    "һ": "h",
    "ӏ": "l",
    "ʟ": "l",
    "ո": "n",
    "α": "a",
    "ο": "o",
    "ν": "v",
    "ρ": "p",
    "τ": "t",
    "κ": "k",
    "ι": "i",
    "μ": "u",
    "ɑ": "a",
    "ǀ": "l",
    "ı": "i",
    "ℓ": "l",
    "𝚘": "o",
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "$": "s",
    "@": "a",
}
_MULTI_CONFUSABLES = (("rn", "m"), ("vv", "w"))


def decode_punycode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            with contextlib.suppress(UnicodeError, ValueError):
                label = label.encode("ascii").decode("idna")
        labels.append(label)
    return ".".join(labels)


def skeleton(text: str) -> str:
    """Fold a string to the ASCII letters a reader would think they see."""
    text = unicodedata.normalize("NFKC", text.lower())
    # Strip accents: "é" -> "e".
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    text = "".join(_CONFUSABLES.get(c, c) for c in text)
    for seq, repl in _MULTI_CONFUSABLES:
        text = text.replace(seq, repl)
    return text


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (adjacent swaps count as one edit)."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 3:
        return abs(len(a) - len(b))
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _split(domain: str) -> tuple[str, str]:
    """("bluepeakfreight", "test") from "bluepeakfreight.test"."""
    name, _, suffix = domain.partition(".")
    return name, suffix


@dataclass(frozen=True)
class LookalikeMatch:
    host: str
    protected: str
    technique: str
    detail: str


def match_lookalike(host: str, protected_domains: tuple[str, ...]) -> LookalikeMatch | None:
    """Return how ``host`` imitates a protected domain, or None if it does not."""
    host = host.lower().strip(".")
    if not host or parse_ip_host(host) is not None:
        return None
    if any(is_same_or_subdomain(host, p) for p in protected_domains):
        return None

    decoded = decode_punycode(host)
    reg = registrable_domain(decoded)
    cand_name, cand_suffix = _split(reg)

    for protected in protected_domains:
        p_name, p_suffix = _split(protected)
        if len(p_name) < 4:
            continue  # too short to judge without drowning in false positives

        if decoded != host and skeleton(reg) == skeleton(protected):
            return LookalikeMatch(
                host, protected, "punycode", f"punycode that displays as '{decoded}'"
            )
        if skeleton(cand_name) == skeleton(p_name) and cand_name != p_name:
            return LookalikeMatch(
                host, protected, "homoglyph", "swaps letters for look-alike characters"
            )
        if cand_name == p_name and cand_suffix != p_suffix:
            return LookalikeMatch(
                host, protected, "tld-swap", f"same name with a different ending (.{cand_suffix})"
            )
        if cand_name.replace("-", "") == p_name.replace("-", "") and cand_name != p_name:
            return LookalikeMatch(host, protected, "hyphenation", "adds or removes hyphens")
        if p_name in cand_name and len(cand_name) > len(p_name):
            return LookalikeMatch(
                host, protected, "added-word", "adds extra words around the real name"
            )
        limit = 1 if len(p_name) < 7 else 2
        dist = damerau_levenshtein(skeleton(cand_name), skeleton(p_name))
        if 0 < dist <= limit:
            return LookalikeMatch(
                host, protected, "typo", f"differs by {dist} character{'s' if dist > 1 else ''}"
            )
        # Protected domain used as a subdomain of something else.
        sub = decoded[: -len(reg)].rstrip(".")
        if sub and (protected in sub or p_name in sub.split(".")):
            return LookalikeMatch(
                host, protected, "subdomain", f"puts the real name in front of '{reg}'"
            )
    return None


_WEIGHTS = {
    "punycode": 35,
    "homoglyph": 35,
    "typo": 30,
    "tld-swap": 30,
    "hyphenation": 30,
    "added-word": 25,
    "subdomain": 30,
}


def check_lookalikes(email: ParsedEmail, cfg: Config) -> list[Finding]:
    candidates: list[tuple[str, str]] = []
    if email.from_addr and email.from_addr.domain:
        candidates.append(("sender", email.from_addr.domain))
    candidates.extend(("Reply-To", r.domain) for r in email.reply_to if r.domain)
    if "@" in email.return_path:
        candidates.append(("Return-Path", email.return_path.rsplit("@", 1)[1]))
    candidates.extend(("link", url_host(link.href)) for link in email.links)

    findings: list[Finding] = []
    seen: set[str] = set()
    for where, host in candidates:
        if not host or host in seen:
            continue
        seen.add(host)
        match = match_lookalike(host, cfg.protected_domains)
        if match is None:
            continue
        place = (
            "sending address"
            if where == "sender"
            else ("link" if where == "link" else f"{where} address")
        )
        findings.append(
            Finding(
                f"LOOKALIKE-{match.technique.upper()}",
                Category.LOOKALIKE,
                f"Lookalike of {defang_domain(match.protected)} in the {place}",
                _WEIGHTS[match.technique],
                f"The {place} uses {defang_domain(host)}, which imitates the protected "
                f"domain {defang_domain(match.protected)}: it {match.detail}. Lookalike "
                "domains are registered by attackers so a quick glance reads as the real "
                "company.",
                (f"{where}: {defang_domain(host)}", f"imitates: {defang_domain(match.protected)}"),
                ("T1566.002",) if where == "link" else ("T1656",),
            )
        )
    return findings


DETECTORS = (check_lookalikes,)
