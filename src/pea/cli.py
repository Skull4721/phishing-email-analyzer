"""Command line interface: ``pea analyze message.eml --json``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pea import __version__
from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.evaluate import evaluate
from pea.models import Report
from pea.parser import MAX_MESSAGE_BYTES, MessageTooLarge


def format_report(report: Report) -> str:
    s = report.summary
    lines = [
        f"Verdict: {report.verdict}  (score {report.score}/100; "
        f"suspicious >= {s['thresholds']['suspicious']}, "
        f"malicious >= {s['thresholds']['malicious']})",
        f"Subject: {s['subject']}",
        f"From:    {s['from']}",
        "",
        "Findings:",
    ]
    if not report.findings:
        lines.append("  (none)")
    for f in report.findings:
        sign = "+" if f.weight >= 0 else ""
        lines.append(f"  [{f.severity.upper():6}] {sign}{f.weight:<3} {f.title}  ({f.rule_id})")
        lines.append(f"           {f.explanation}")
        lines.extend(f"           - {ev}" for ev in f.evidence)
    if s["attachments"]:
        lines += ["", "Attachments (static inspection):"]
        lines += [
            f"  {a['filename']}  {a['size']} bytes  sha256={a['sha256']}" for a in s["attachments"]
        ]
    if report.techniques:
        lines += ["", "MITRE ATT&CK:"]
        lines += [f"  {t['id']}  {t['name']}" for t in report.techniques]
    lines += ["", "Recommended actions:"]
    lines += [f"  {i}. {a}" for i, a in enumerate(report.actions, 1)]
    if s["parse_warnings"]:
        lines += ["", "Parser warnings:"] + [f"  - {w}" for w in s["parse_warnings"]]
    return "\n".join(lines)


def _cmd_analyze(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    path = Path(args.file)
    if path.stat().st_size > MAX_MESSAGE_BYTES:
        print(f"error: {path} is larger than {MAX_MESSAGE_BYTES} bytes", file=sys.stderr)
        return 2
    try:
        report = analyze_bytes(path.read_bytes(), cfg, unwrap=not args.no_unwrap)
    except MessageTooLarge as exc:  # pragma: no cover - guarded by the stat check
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_report(report))
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    result = evaluate(Path(args.folder), Config.load(args.config))
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    for row in result["rows"]:
        mark = "ok  " if row["correct"] else "MISS"
        print(
            f"{mark} {row['file']:<40} expected={row['expected']:<12} "
            f"got={row['predicted']:<12} score={row['score']}"
        )
    det = result["threat_detection"]
    print()
    print(f"Exact verdict accuracy: {result['exact_accuracy']:.1%} of {result['total']}")
    print(
        f"Threat detection (Malicious or Suspicious vs Likely safe): "
        f"precision {det['precision']:.1%}, recall {det['recall']:.1%}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pea", description="Phishing email analyzer")
    parser.add_argument("--version", action="version", version=f"pea {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyze one .eml file")
    analyze.add_argument("file")
    analyze.add_argument("--json", action="store_true", help="print machine-readable JSON")
    analyze.add_argument("--config", help="TOML config file (default: $PEA_CONFIG or demo)")
    analyze.add_argument(
        "--no-unwrap",
        action="store_true",
        help="analyze a report-forward wrapper itself, not the attached email",
    )
    analyze.set_defaults(func=_cmd_analyze)

    ev = sub.add_parser("evaluate", help="measure accuracy on a labelled folder")
    ev.add_argument("folder")
    ev.add_argument("--json", action="store_true")
    ev.add_argument("--config")
    ev.set_defaults(func=_cmd_evaluate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
