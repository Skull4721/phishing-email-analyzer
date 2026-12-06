"""Plain data types shared by the parser, detectors, scoring and interfaces.

Everything here is immutable or treated as such, so detectors stay pure functions:
``ParsedEmail`` in, ``list[Finding]`` out.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class Category(StrEnum):
    HEADERS = "headers"
    AUTH = "authentication"
    ROUTING = "routing"
    LOOKALIKE = "lookalike"
    LINKS = "links"
    ATTACHMENTS = "attachments"
    CONTENT = "content"


class Verdict(StrEnum):
    MALICIOUS = "Malicious"
    SUSPICIOUS = "Suspicious"
    LIKELY_SAFE = "Likely safe"


@dataclass(frozen=True)
class Finding:
    """One reason the analyzer thinks something about the email.

    ``weight`` is added to the risk score. Negative weights are trust signals
    (for example, SPF, DKIM and DMARC all passing). ``explanation`` is written
    for a help desk analyst, not for a mail engineer. Any URL or domain inside
    ``explanation`` or ``evidence`` is already de-fanged.
    """

    rule_id: str
    category: Category
    title: str
    weight: int
    explanation: str
    evidence: tuple[str, ...] = ()
    # Optional MITRE ATT&CK technique hints, e.g. ("T1566.002",)
    techniques: tuple[str, ...] = ()

    @property
    def severity(self) -> str:
        if self.weight <= 0:
            return "info"
        if self.weight < 10:
            return "low"
        if self.weight < 25:
            return "medium"
        return "high"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["category"] = str(self.category)
        data["severity"] = self.severity
        data["evidence"] = list(self.evidence)
        data["techniques"] = list(self.techniques)
        return data


@dataclass(frozen=True)
class Address:
    display_name: str
    address: str

    @property
    def domain(self) -> str:
        if "@" not in self.address:
            return ""
        return self.address.rsplit("@", 1)[1].strip().strip(">").lower()


@dataclass(frozen=True)
class Link:
    """A link found in the message, with the text a reader would have seen."""

    href: str
    display_text: str = ""
    source: str = "text"  # "html", "text" or "form"


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    # File type guessed from the first bytes ("exe", "pdf", "zip", ...), or "".
    # Bytes are only compared against signatures; never executed or rendered.
    detected_type: str = ""
    # Names inside an archive, if it was a ZIP we could list without extracting.
    archive_members: tuple[str, ...] = ()
    archive_encrypted: bool = False


@dataclass(frozen=True)
class ParsedEmail:
    subject: str
    from_addr: Address | None
    reply_to: tuple[Address, ...]
    return_path: str
    to: tuple[Address, ...]
    date: str
    message_id: str
    headers: tuple[tuple[str, str], ...]
    text_body: str
    html_body: str
    links: tuple[Link, ...]
    attachments: tuple[Attachment, ...]
    # Problems met while parsing (malformed headers, unknown charsets, limits hit).
    parse_warnings: tuple[str, ...] = ()

    def header_values(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    @property
    def visible_text(self) -> str:
        """Text a reader would see: the plain part, or the HTML part's text."""
        from pea.htmltext import html_to_text  # local import keeps models dependency-free

        if self.text_body.strip():
            return self.text_body
        return html_to_text(self.html_body)


@dataclass
class Report:
    verdict: Verdict
    score: int
    findings: list[Finding]
    techniques: list[dict]
    actions: list[str]
    summary: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "verdict": str(self.verdict),
            "score": self.score,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "mitre_attack": self.techniques,
            "recommended_actions": self.actions,
        }
