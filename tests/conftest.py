from __future__ import annotations

from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

import pytest

from pea.config import Config
from pea.parser import parse_message

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
MX = "mx.bluepeakfreight.test"


def build_eml(
    *,
    from_: str = "Ann Example <ann@partner.example>",
    to: str = "sam.lee@bluepeakfreight.test",
    subject: str = "Hello",
    text: str | None = "Plain body",
    html: str | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
    auth: str | None = "spf=pass smtp.mailfrom=partner.example; dkim=pass; dmarc=pass",
    received: list[str] | None = None,
    extra: dict[str, str] | None = None,
    date: str = "Tue, 03 Nov 2026 10:00:00 +0000",
    message_id: str | None = "<abc@partner.example>",
) -> bytes:
    msg = EmailMessage()
    if received is None:
        received = [
            f"from edge.bluepeakfreight.test ([10.0.0.5]) by {MX}; Tue, 03 Nov 2026 10:00:05 +0000",
            "from mail.partner.example ([198.51.100.7]) by edge.bluepeakfreight.test; "
            "Tue, 03 Nov 2026 10:00:02 +0000",
        ]
    for hop in received:
        msg["Received"] = hop
    if auth is not None:
        msg["Authentication-Results"] = f"{MX}; {auth}"
    for key, value in (extra or {}).items():
        msg[key] = value
    msg["From"] = from_
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = date
    if message_id:
        msg["Message-ID"] = message_id
    if text is not None:
        msg.set_content(text)
    if html is not None:
        if text is None:
            msg.set_content(html, subtype="html")
        else:
            msg.add_alternative(html, subtype="html")
    for name, data, ctype in attachments or []:
        maintype, subtype = ctype.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg.as_bytes(policy=SMTP)


def parse(**kwargs):
    return parse_message(build_eml(**kwargs))


@pytest.fixture
def cfg() -> Config:
    return Config()


def rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}
