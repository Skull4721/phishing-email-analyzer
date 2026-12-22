"""Measure the analyzer against a labelled folder of .eml files.

The folder needs a ``manifest.json``: a list of {"file", "label", "description"}
where label is one of "Malicious", "Suspicious" or "Likely safe".
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.models import Verdict
from pea.parser import MAX_MESSAGE_BYTES

LABELS = [str(v) for v in Verdict]


def sample_path(folder: Path, name: str) -> Path:
    if not isinstance(name, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,190}\.eml", name
    ):
        raise ValueError("Invalid sample filename")
    path = folder / name
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_MESSAGE_BYTES:
        raise ValueError("Invalid sample file")
    return path


def read_sample(folder: Path, name: str) -> bytes:
    with sample_path(folder, name).open("rb") as stream:
        return stream.read(MAX_MESSAGE_BYTES + 1)


def load_manifest(folder: Path) -> list[dict]:
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 524288:
        raise ValueError("Invalid sample manifest")
    entries = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or len(entries) > 1000:
        raise ValueError("Expected a list of up to 1000 sample entries")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("label") not in LABELS:
            raise ValueError("unknown label in sample manifest")
        path = sample_path(folder, entry.get("file"))
        if path.name in seen or not isinstance(entry.get("description", ""), str):
            raise ValueError("Invalid or duplicate entry")
        seen.add(path.name)
    return entries


def evaluate(folder: Path, cfg: Config | None = None) -> dict:
    cfg = cfg or Config()
    rows = []
    for entry in load_manifest(folder):
        report = analyze_bytes(read_sample(folder, entry["file"]), cfg)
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
