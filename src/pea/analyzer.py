"""Orchestration: raw bytes -> ParsedEmail -> findings -> Report."""

from __future__ import annotations

from dataclasses import replace
from email.errors import MessageError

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
    if email.parse_warnings:
        score = max(score, cfg.suspicious_threshold)
        findings.append(
            Finding(
                "META-INCOMPLETE",
                Category.HEADERS,
                "Manual review required",
                0,
                "Parsing warnings prevent a low-risk verdict.",
                tuple(email.parse_warnings),
            )
        )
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
    try:
        outer = parse_message(data)
        embedded = sum(a.content_type == "message/rfc822" for a in outer.attachments)
        inner = extract_forwarded_original(data) if unwrap and embedded == 1 else None
        if embedded and not inner:
            outer = replace(
                outer, parse_warnings=(*outer.parse_warnings, "Attached mail needs review")
            )
        wrapper = analyze_parsed(outer, cfg)
        if not inner:
            return wrapper
        original = analyze_bytes(inner, cfg, unwrap=False)
    except (RecursionError, LookupError, MessageError, OverflowError) as exc:
        raise ValueError("Cannot parse this message safely") from exc

    report, other, shown = (
        (wrapper, original, "wrapper")
        if wrapper.score > original.score
        else (original, wrapper, "attached message")
    )
    report.summary["other_message"] = other.summary
    report.findings.append(
        Finding(
            "META-UNWRAPPED",
            Category.HEADERS,
            "Wrapper and attached message checked separately",
            0,
            f"Wrapper score {wrapper.score}, attached message score {original.score}. "
            f"Showing the {shown}. Review both before taking action.",
        )
    )
    return report
