"""Turn findings into a verdict, a MITRE ATT&CK mapping and response steps."""

from __future__ import annotations

from pea.config import Config
from pea.domains import is_same_or_subdomain, url_host
from pea.models import Category, Finding, ParsedEmail, Verdict

TECHNIQUES = {
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1566.003": "Phishing: Spearphishing via Service",
    "T1656": "Impersonation",
    "T1036": "Masquerading",
    "T1036.002": "Masquerading: Right-to-Left Override",
    "T1036.007": "Masquerading: Double File Extension",
    "T1036.008": "Masquerading: Masquerade File Type",
    "T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
}


def score_findings(findings: list[Finding]) -> int:
    return max(0, min(100, sum(f.weight for f in findings)))


def verdict_for(score: int, cfg: Config) -> Verdict:
    if score >= cfg.malicious_threshold:
        return Verdict.MALICIOUS
    if score >= cfg.suspicious_threshold:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_SAFE


def map_techniques(
    email: ParsedEmail, findings: list[Finding], verdict: Verdict, cfg: Config
) -> list[dict]:
    if verdict is Verdict.LIKELY_SAFE:
        return []
    ids: dict[str, list[str]] = {}
    for f in findings:
        if f.weight <= 0:
            continue
        for tid in f.techniques:
            ids.setdefault(tid, []).append(f.rule_id)
    sender = email.from_addr.domain if email.from_addr else ""
    via_service = any(is_same_or_subdomain(sender, d) for d in cfg.service_domains) or any(
        is_same_or_subdomain(url_host(link.href), d)
        for link in email.links
        for d in cfg.service_domains
    )
    if via_service:
        ids.setdefault("T1566.003", []).append("sent through a third-party service")
    return [
        {"id": tid, "name": TECHNIQUES.get(tid, tid), "because": sorted(set(reasons))}
        for tid, reasons in sorted(ids.items())
    ]


def recommend_actions(email: ParsedEmail, findings: list[Finding], verdict: Verdict) -> list[str]:
    rules = {f.rule_id for f in findings if f.weight > 0}
    cats = {f.category for f in findings if f.weight > 0}
    bec = "CONTENT-BEC" in rules
    creds = "CONTENT-CREDENTIALS" in rules or "LINK-HTML-FORM" in rules

    if verdict is Verdict.LIKELY_SAFE:
        return [
            "Thank the reporter and tell them the message looks legitimate.",
            "No containment needed. If they still feel unsure, confirm with the sender "
            "using a contact method you already have.",
        ]

    actions: list[str] = []
    if verdict is Verdict.MALICIOUS:
        actions += [
            "Block the sender address and domain at the mail gateway.",
            "Search all mailboxes for this message (by Message-ID, sender and subject) and "
            "purge every copy.",
        ]
    else:
        actions += [
            "Quarantine or hold this message while an analyst reviews it.",
            "Check whether other users received it (search by sender and subject).",
        ]
    link_risk = (
        Category.LINKS in cats or creds or (Category.LOOKALIKE in cats and bool(email.links))
    )
    if link_risk:
        actions.append("Block the linked domains and URLs at the web proxy / DNS filter.")
        actions.append(
            "Check proxy logs for anyone who visited the links. For each user who clicked: "
            "reset their password, revoke active sessions and tokens, and review MFA "
            "devices and mailbox forwarding rules."
        )
    if Category.ATTACHMENTS in cats:
        actions.append("Add the attachment SHA-256 hashes to the EDR/antivirus block list.")
        actions.append(
            "If anyone opened the attachment: isolate the device from the network and run "
            "a full EDR scan before reconnecting it."
        )
    if bec:
        actions.append(
            "Alert finance/payroll: do not pay, buy gift cards or change bank details based "
            "on this request. Verify by phone using a number already on file."
        )
        actions.append(
            "If money was already sent, contact the bank immediately to request a recall."
        )
    if Category.LOOKALIKE in cats:
        actions.append(
            "Record the lookalike domain and consider a takedown request to its registrar."
        )
    if "HDR-STAFF-IMPERSONATION" in rules:
        actions.append("Warn the impersonated staff member and their team about the attempt.")
    actions.append("Reply to the reporter: thank them and tell them not to interact further.")
    return actions
