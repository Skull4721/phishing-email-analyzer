"""Content analysis: pressure language, credential requests, BEC patterns, brand mismatch.

Phrase lists are deliberately small and readable. Each match is reported, so an
analyst can see exactly which words drove the score.
"""

from __future__ import annotations

import re

from pea.config import Config
from pea.domains import defang_domain, defang_email, is_same_or_subdomain
from pea.models import Category, Finding, ParsedEmail

URGENCY_PHRASES = (
    "urgent",
    "immediately",
    "right away",
    "asap",
    "within 24 hours",
    "within 48 hours",
    "today only",
    "final notice",
    "final warning",
    "last chance",
    "act now",
    "account will be suspended",
    "account will be closed",
    "will be deactivated",
    "will be deleted",
    "failure to",
    "avoid suspension",
    "unusual activity",
    "suspicious activity",
    "unauthorized access",
    "expires today",
    "time sensitive",
    "time-sensitive",
    "past due",
    "overdue",
    "legal action",
)
CREDENTIAL_PHRASES = (
    "verify your account",
    "verify your identity",
    "confirm your password",
    "confirm your account",
    "re-enter your password",
    "update your password",
    "validate your mailbox",
    "validate your account",
    "sign in to keep",
    "login to keep",
    "log in to keep",
    "keep your password",
    "password expires",
    "password will expire",
    "mailbox is full",
    "mailbox quota",
    "storage is full",
    "update your payment",
    "confirm your credentials",
    "enter your credentials",
    "your login details",
    "re-authenticate",
    "reactivate your account",
    "unlock your account",
    "shared a document with you",
    "view the secure document",
)
BEC_PHRASES = {
    "gift card": "asks for gift cards",
    "gift cards": "asks for gift cards",
    "itunes card": "asks for gift cards",
    "scratch off": "asks for gift-card codes to be scratched off",
    "send me the codes": "asks for gift-card codes",
    "wire transfer": "asks for a wire transfer",
    "bank details have changed": "says bank details have changed",
    "new bank details": "gives new bank details",
    "updated bank details": "gives new bank details",
    "change of bank": "says bank details have changed",
    "new account details": "gives new payment account details",
    "update our banking": "asks to change banking information",
    "remittance to the new account": "redirects a payment",
    "change the direct deposit": "asks to change payroll direct deposit",
    "change my direct deposit": "asks to change payroll direct deposit",
    "update my direct deposit": "asks to change payroll direct deposit",
    "are you at your desk": "opens with 'are you at your desk', a common BEC opener",
    "are you available": "opens by asking if you are available, a common BEC opener",
    "keep this confidential": "asks for secrecy",
    "keep this between us": "asks for secrecy",
    "don't tell anyone": "asks for secrecy",
    "i'm in a meeting": "says the requester cannot be reached by phone",
    "i am in a meeting": "says the requester cannot be reached by phone",
    "can't talk right now": "says the requester cannot be reached by phone",
}


def _matches(text: str, phrases) -> list[str]:
    found = []
    for phrase in phrases:
        if re.search(rf"(?<![a-z]){re.escape(phrase)}(?![a-z])", text):
            found.append(phrase)
    return found


def _text(email: ParsedEmail) -> str:
    return f"{email.subject}\n{email.visible_text}".lower()


def check_urgency(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hits = _matches(_text(email), URGENCY_PHRASES)
    if not hits:
        return []
    weight = min(5 + 5 * len(hits), 20)
    return [
        Finding(
            "CONTENT-URGENCY",
            Category.CONTENT,
            "Pressure and urgency language",
            weight,
            "The message pushes the reader to act fast or face consequences. Pressure "
            "is used to stop people from pausing to check. Score grows with each phrase, "
            "up to 20.",
            tuple(f'"{h}"' for h in hits[:8]),
        )
    ]


def check_credential_request(email: ParsedEmail, cfg: Config) -> list[Finding]:
    hits = _matches(_text(email), CREDENTIAL_PHRASES)
    if not hits:
        return []
    weight = min(15 + 5 * (len(hits) - 1), 30)
    return [
        Finding(
            "CONTENT-CREDENTIALS",
            Category.CONTENT,
            "Asks the reader to sign in or verify",
            weight,
            "The message asks the reader to verify, sign in or update account details. "
            "This is the core of a credential-harvesting email; real services rarely ask "
            "for this by email.",
            tuple(f'"{h}"' for h in hits[:8]),
            ("T1566.002",),
        )
    ]


def check_bec(email: ParsedEmail, cfg: Config) -> list[Finding]:
    text = _text(email)
    hits = _matches(text, BEC_PHRASES)
    if not hits:
        return []
    reasons = list(dict.fromkeys(BEC_PHRASES[h] for h in hits))
    payment = any(
        k in r for r in reasons for k in ("gift", "wire", "bank", "payment", "deposit", "banking")
    )
    weight = min((30 if payment else 10) + 5 * (len(reasons) - 1), 45)
    return [
        Finding(
            "CONTENT-BEC",
            Category.CONTENT,
            "Payment or gift-card request (business email compromise pattern)"
            if payment
            else "Social-engineering opener",
            weight,
            "The message " + "; ".join(reasons) + ". Business email compromise (BEC) "
            "scams pretend to be a boss or supplier and ask for money, gift cards or bank "
            "changes. Always confirm such requests by phone using a number you already "
            "have, not one in the email.",
            tuple(f'"{h}"' for h in hits[:8]),
            ("T1656",) if payment else (),
        )
    ]


def check_brand_mismatch(email: ParsedEmail, cfg: Config) -> list[Finding]:
    if email.from_addr is None or not email.from_addr.domain:
        return []
    sender = email.from_addr.domain
    shown = f"{email.from_addr.display_name}\n{email.subject}".lower()
    findings = []
    for brand, domains in cfg.brands.items():
        if not re.search(rf"(?<![a-z]){re.escape(brand.lower())}(?![a-z])", shown):
            continue
        if any(is_same_or_subdomain(sender, d) for d in domains):
            continue
        findings.append(
            Finding(
                "CONTENT-BRAND-MISMATCH",
                Category.CONTENT,
                f"Mentions {brand} but is not sent from {brand}",
                20,
                f"The sender name or subject presents this as a message from {brand}, but "
                f"it was sent from {defang_domain(sender)}. {brand} sends from "
                f"{', '.join(defang_domain(d) for d in domains)}.",
                (
                    f"From: {defang_email(email.from_addr.address)}",
                    f"Subject: {email.subject[:120]}",
                ),
                ("T1656",),
            )
        )
    return findings


DETECTORS = (check_urgency, check_credential_request, check_bec, check_brand_mismatch)
