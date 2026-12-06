"""Analyzer configuration.

The built-in defaults describe the fictional demo company "Bluepeak Freight"
(bluepeakfreight.test) so the sample dataset works out of the box. A real
deployment passes its own TOML file (``--config`` or ``PEA_CONFIG``); see
``pea.example.toml`` in the repository root.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


@dataclass(frozen=True)
class Config:
    # Domains your organisation sends mail from. Mail from here is "internal".
    internal_domains: tuple[str, ...] = ("bluepeakfreight.test",)
    # Domains attackers are likely to imitate: yours plus key vendors and banks.
    protected_domains: tuple[str, ...] = (
        "bluepeakfreight.test",
        "ledgerlyne.test",
        "cloudnimbus.test",
        "parcelpoint.test",
    )
    # Brand names and the domains that legitimately send mail for them.
    brands: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {
            "Bluepeak": ("bluepeakfreight.test",),
            "Ledgerlyne": ("ledgerlyne.test",),
            "Nimbus": ("cloudnimbus.test",),
            "ParcelPoint": ("parcelpoint.test",),
        }
    )
    # Names of staff an attacker might put in a display name (CEO, CFO, ...).
    staff_names: tuple[str, ...] = ("Dana Whitfield", "Marcus Ortega", "Priya Raman")
    # Domains already seen in normal traffic. Links elsewhere count as "newly seen".
    known_domains: tuple[str, ...] = (
        "bluepeakfreight.test",
        "ledgerlyne.test",
        "cloudnimbus.test",
        "parcelpoint.test",
        "freightweekly.example",
        "example.com",
        "example.org",
    )
    # Third-party messaging/file-sharing services (MITRE T1566.003 "via Service").
    service_domains: tuple[str, ...] = ("sharebox.test", "chatterly.test")
    url_shorteners: tuple[str, ...] = (
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
        "lnk.test",
    )
    suspicious_tlds: tuple[str, ...] = (
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "country",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "work",
        "rest",
        "cam",
        "monster",
        "quest",
        "sbs",
        "cfd",
        "lol",
        "icu",
    )
    # Only trust Authentication-Results headers stamped by these hosts. When
    # empty, the topmost header (added by the last hop, i.e. your gateway) is used.
    trusted_authserv_ids: tuple[str, ...] = ("mx.bluepeakfreight.test",)
    # Verdict thresholds on the 0-100 risk score.
    malicious_threshold: int = 60
    suspicious_threshold: int = 25

    @classmethod
    def from_mapping(cls, data: dict) -> Config:
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"Unknown config keys: {', '.join(sorted(unknown))}")
        kwargs: dict = {}
        for key, value in data.items():
            if key == "brands":
                if not isinstance(value, dict):
                    raise ValueError("brands must be a table of name = [domains]")
                kwargs[key] = {str(k): tuple(d.lower() for d in v) for k, v in value.items()}
            elif key.endswith("_threshold"):
                kwargs[key] = int(value)
            else:
                if not isinstance(value, list):
                    raise ValueError(f"{key} must be a list")
                kwargs[key] = tuple(
                    str(v).lower() if key != "staff_names" else str(v) for v in value
                )
        cfg = cls(**kwargs)
        if not 0 < cfg.suspicious_threshold < cfg.malicious_threshold <= 100:
            raise ValueError("Need 0 < suspicious_threshold < malicious_threshold <= 100")
        return cfg

    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        path = path or os.environ.get("PEA_CONFIG")
        if not path:
            return cls()
        with open(path, "rb") as fh:
            return cls.from_mapping(tomllib.load(fh))
