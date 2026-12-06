"""Safe HTML reading with the standard library parser.

Nothing here renders HTML or fetches anything: we only walk the tags to collect
visible text and the destinations of links and forms.
"""

from __future__ import annotations

from html.parser import HTMLParser

from pea.models import Link

_SKIP_TEXT_TAGS = {"script", "style", "head", "title", "noscript"}
_BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "table", "td"}
MAX_LINKS = 500


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text_parts: list[str] = []
        self.links: list[Link] = []
        self._skip_depth = 0
        self._anchor_href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
        if tag in _BLOCK_TAGS:
            self.text_parts.append("\n")
        if tag in ("a", "area") and attr.get("href", "").strip():
            if tag == "a":
                self._close_anchor()
                self._anchor_href = attr["href"].strip()
                self._anchor_text = []
            else:
                self._add(Link(attr["href"].strip(), attr.get("alt", ""), "html"))
        elif tag == "form" and attr.get("action", "").strip():
            self._add(Link(attr["action"].strip(), "", "form"))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _SKIP_TEXT_TAGS and self._skip_depth:
            self._skip_depth -= 1
        if tag == "a":
            self._close_anchor()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self.text_parts.append(data)
        if self._anchor_href is not None:
            self._anchor_text.append(data)

    def _close_anchor(self) -> None:
        if self._anchor_href is not None:
            text = " ".join("".join(self._anchor_text).split())
            self._add(Link(self._anchor_href, text, "html"))
        self._anchor_href = None
        self._anchor_text = []

    def _add(self, link: Link) -> None:
        if len(self.links) < MAX_LINKS:
            self.links.append(link)

    def close(self) -> None:
        super().close()
        self._close_anchor()


def _collect(html: str) -> _Collector:
    collector = _Collector()
    try:
        collector.feed(html)
        collector.close()
    except Exception:  # noqa: S110 - malformed HTML must never crash triage
        pass
    return collector


def html_to_text(html: str) -> str:
    if not html:
        return ""
    text = "".join(_collect(html).text_parts)
    lines = (" ".join(line.split()) for line in text.splitlines())
    return "\n".join(line for line in lines if line)


def html_links(html: str) -> list[Link]:
    if not html:
        return []
    return _collect(html).links
