"""Orchestration: raw bytes -> ParsedEmail -> findings -> Report."""

from __future__ import annotations

from pea.config import Config
from pea.detectors import ALL_DETECTORS
from pea.domains import defang_email, defang_url
from pea.models import Category, Finding, ParsedEmail, Report
from pea.parser import extract_forwarded_original, parse_message
from pea.scoring import map_techniques, recommend_actions, score_findings, verdict_for


def run_detectors(email: ParsedEmail, cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        findings.extend(detector(email, cfg))
    findings.sort(key=lambda f: (-f.weight, f.rule_id))
    return findings


def analyze_parsed(email: ParsedEmail, cfg: Config) -> Report:
    findings = run_detectors(email, cfg)
    score = score_findings(findings)
    verdict = verdict_for(score, cfg)
    summary = {
        "subject": email.subject,
        "from": (
            f"{email.from_addr.display_name} <{defang_email(email.from_addr.address)}>".strip()
            if email.from_addr
            else ""
        ),
        "reply_to": [defang_email(r.address) for r in email.reply_to],
        "return_path": defang_email(email.return_path),
        "to": [defang_email(t.address) for t in email.to],
        "date": email.date,
        "message_id": email.message_id,
        "links": [
            {
                "url": defang_url(link.href)[:300],
                "text": link.display_text[:200],
                "source": link.source,
            }
            for link in email.links[:100]
        ],
        "attachments": [
            {
                "filename": a.filename,
                "content_type": a.content_type,
                "size": a.size,
                "sha256": a.sha256,
                "detected_type": a.detected_type,
            }
            for a in email.attachments
        ],
        "parse_warnings": list(email.parse_warnings),
        "thresholds": {
            "malicious": cfg.malicious_threshold,
            "suspicious": cfg.suspicious_threshold,
        },
        "categories": sorted({str(f.category) for f in findings if f.weight > 0}),
    }
    return Report(
        verdict=verdict,
        score=score,
        findings=findings,
        techniques=map_techniques(email, findings, verdict, cfg),
        actions=recommend_actions(email, findings, verdict),
        summary=summary,
    )


def analyze_bytes(data: bytes, cfg: Config | None = None, unwrap: bool = True) -> Report:
    """Analyze a raw message. ``unwrap`` analyzes the original inside a report-forward."""
    cfg = cfg or Config()
    note: Finding | None = None
    if unwrap:
        inner = extract_forwarded_original(data)
        if inner:
            data = inner
            note = Finding(
                "META-UNWRAPPED",
                Category.HEADERS,
                "Analyzed the attached original email",
                0,
                "The file was a report/forward wrapper with one attached email, so the "
                "attached original was analyzed instead of the wrapper.",
            )
    report = analyze_parsed(parse_message(data), cfg)
    if note:
        report.findings.append(note)
    return report
