from __future__ import annotations

import json

import pytest

from conftest import ROOT, SAMPLES
from pea.cli import main
from pea.config import Config
from pea.evaluate import evaluate, load_manifest


def test_analyze_json(capsys):
    assert main(["analyze", str(SAMPLES / "09-credential-harvest.eml"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "Malicious"
    assert {"findings", "mitre_attack", "recommended_actions", "summary"} <= set(data)
    # Nothing clickable leaks into the output.
    blob = json.dumps(data)
    assert "http://203.0.113.45" not in blob
    assert "hxxp://203[.]0[.]113[.]45" in blob


def test_analyze_text(capsys):
    assert main(["analyze", str(SAMPLES / "11-malicious-attachment.eml")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Verdict: Malicious")
    assert "sha256=" in out
    assert "MITRE ATT&CK" in out


def test_analyze_missing_file(capsys):
    assert main(["analyze", "does-not-exist.eml"]) == 2
    assert "error" in capsys.readouterr().err


def test_analyze_too_large(tmp_path, monkeypatch, capsys):
    import pea.cli

    monkeypatch.setattr(pea.cli, "MAX_MESSAGE_BYTES", 10)
    big = tmp_path / "big.eml"
    big.write_bytes(b"x" * 11)
    assert main(["analyze", str(big)]) == 2


def test_evaluate_cli(capsys):
    assert main(["evaluate", str(SAMPLES)]) == 0
    out = capsys.readouterr().out
    assert "Exact verdict accuracy" in out
    assert main(["evaluate", str(SAMPLES), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] >= 15


def test_sample_set_is_large_enough_and_balanced():
    entries = load_manifest(SAMPLES)
    labels = [e["label"] for e in entries]
    assert len(entries) >= 15
    assert labels.count("Likely safe") >= 5
    assert labels.count("Malicious") >= 5


def test_sample_set_regression():
    """Guards the measured numbers in the README. Update both together."""
    result = evaluate(SAMPLES)
    assert result["threat_detection"]["false_positives"] == 0
    assert result["threat_detection"]["false_negatives"] == 0
    misses = {r["file"] for r in result["rows"] if not r["correct"]}
    assert misses == {"14-iso-attachment.eml"}


def test_samples_use_only_fictional_domains():
    import re

    allowed = (".test", ".example", ".invalid")
    for path in SAMPLES.glob("*.eml"):
        text = path.read_bytes().decode("latin-1")
        for domain in re.findall(r"@([a-z0-9.-]+\.[a-z]+)", text, re.I):
            assert domain.lower().endswith(allowed), (path.name, domain)


def test_bad_manifest_label(tmp_path):
    (tmp_path / "manifest.json").write_text('[{"file": "a.eml", "label": "Bad"}]')
    with pytest.raises(ValueError):
        load_manifest(tmp_path)


def test_config_file_loading(tmp_path):
    cfg_file = tmp_path / "pea.toml"
    cfg_file.write_text(
        'internal_domains = ["corp.test"]\nprotected_domains = ["corp.test"]\n'
        'staff_names = ["Alex Boss"]\nmalicious_threshold = 70\n'
        '[brands]\nCorp = ["corp.test"]\n'
    )
    cfg = Config.load(cfg_file)
    assert cfg.internal_domains == ("corp.test",)
    assert cfg.staff_names == ("Alex Boss",)
    assert cfg.brands == {"Corp": ("corp.test",)}
    assert cfg.malicious_threshold == 70


@pytest.mark.parametrize(
    "body",
    [
        "nope = [1]\n",
        'internal_domains = "x"\n',
        'brands = ["x"]\n',
        "suspicious_threshold = 90\nmalicious_threshold = 50\n",
    ],
)
def test_config_rejects_bad_values(tmp_path, body):
    cfg_file = tmp_path / "pea.toml"
    cfg_file.write_text(body)
    with pytest.raises(ValueError):
        Config.load(cfg_file)


def test_example_config_is_valid():
    cfg = Config.load(ROOT / "pea.example.toml")
    assert cfg.protected_domains


def test_config_from_env(tmp_path, monkeypatch):
    cfg_file = tmp_path / "pea.toml"
    cfg_file.write_text('internal_domains = ["env.test"]\n')
    monkeypatch.setenv("PEA_CONFIG", str(cfg_file))
    assert Config.load().internal_domains == ("env.test",)
