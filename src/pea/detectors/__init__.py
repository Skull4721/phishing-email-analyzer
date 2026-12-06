"""Detectors: pure functions ``(ParsedEmail, Config) -> list[Finding]``."""

from pea.detectors import attachments, content, headers, links, lookalike

ALL_DETECTORS = (
    *headers.DETECTORS,
    *lookalike.DETECTORS,
    *links.DETECTORS,
    *attachments.DETECTORS,
    *content.DETECTORS,
)

__all__ = ["ALL_DETECTORS"]
