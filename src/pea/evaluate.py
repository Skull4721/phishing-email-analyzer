"""Measure the analyzer against a labelled folder of .eml files.

The folder needs a ``manifest.json``: a list of {"file", "label", "description"}
where label is one of "Malicious", "Suspicious" or "Likely safe".
"""

from __future__ import annotations

import json
from pathlib import Path

from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.models import Verdict

LABELS = [str(v) for v in Verdict]


def load_manifest(folder: Path) -> list[dict]:
    entries = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    for entry in entries:
        if entry["label"] not in LABELS:
            raise ValueError(f"{entry['file']}: unknown label {entry['label']!r}")
    return entries


def evaluate(folder: Path, cfg: Config | None = None) -> dict:
    cfg = cfg or Config()
    rows = []
    for entry in load_manifest(folder):
        report = analyze_bytes((folder / entry["file"]).read_bytes(), cfg)
        rows.append(
            {
                "file": entry["file"],
                "expected": entry["label"],
                "predicted": str(report.verdict),
                "score": report.score,
                "correct": entry["label"] == str(report.verdict),
            }
        )
    confusion = {e: dict.fromkeys(LABELS, 0) for e in LABELS}
    for row in rows:
        confusion[row["expected"]][row["predicted"]] += 1

    def is_threat(label: str) -> bool:
        return label != str(Verdict.LIKELY_SAFE)

    tp = sum(1 for r in rows if is_threat(r["expected"]) and is_threat(r["predicted"]))
    fp = sum(1 for r in rows if not is_threat(r["expected"]) and is_threat(r["predicted"]))
    fn = sum(1 for r in rows if is_threat(r["expected"]) and not is_threat(r["predicted"]))
    total = len(rows)
    return {
        "total": total,
        "exact_accuracy": sum(r["correct"] for r in rows) / total if total else 0.0,
        "threat_detection": {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": tp / (tp + fn) if tp + fn else 0.0,
        },
        "confusion": confusion,
        "rows": rows,
    }
