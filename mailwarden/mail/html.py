"""Split HTML into what a person sees, what is hidden from them, and where links go."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_SKIP = {"script", "style", "template", "title"}
_BLOCK = {"p", "div", "br", "tr", "li", "table", "h1", "h2", "h3", "h4", "section"}
_HIDING = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|(?<![\w.-])opacity\s*:\s*0(?![.\d])"
    r"|font-size\s*:\s*0(?![.\d])|max-height\s*:\s*0(?![.\d])|(?:left|top|text-indent)\s*:\s*-\d{3,}", re.I)
_WHITE_TEXT = re.compile(r"(?<![\w-])color\s*:\s*(?:#fff(?:fff)?(?![0-9a-f])|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", re.I)
_DARK_BACK = re.compile(r"background(?:-color)?\s*:\s*(?!\s*(?:#fff|white|transparent|none))", re.I)


@dataclass
class HtmlContent:
    visible: str = ""
    hidden: list[str] = field(default_factory=list)
    links: list[tuple[str, str]] = field(default_factory=list)  # (address, visible words)
    forms: list[str] = field(default_factory=list)  # where forms would send data


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out = HtmlContent()
        self.visible: list[str] = []
        self.open: list[tuple[str, bool]] = []  # (tag, this element or a parent is hidden)
        self.link: list | None = None

    def _hidden(self) -> bool:
        return bool(self.open) and self.open[-1][1]

    def handle_starttag(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        style = values.get("style", "")
        white = _WHITE_TEXT.search(style) or values.get("color", "").lower() in ("white", "#ffffff", "#fff")
        hidden = (self._hidden() or "hidden" in values or bool(_HIDING.search(style))
                  or bool(white and not _DARK_BACK.search(style) and "bgcolor" not in values))
        for name in ("alt", "title"):
            if values.get(name, "").strip():
                self.out.hidden.append(values[name].strip())
        if tag in ("a", "area") and values.get("href"):
            self._close_link()
            self.link = [values["href"].strip(), []]
        if tag == "form" and values.get("action"):
            self.out.forms.append(values["action"].strip())
        if tag in _BLOCK:
            self.visible.append("\n")
        if tag not in _VOID:
            self.open.append((tag, hidden))

    def handle_endtag(self, tag):
        if tag in ("a", "area"):
            self._close_link()
        for index in range(len(self.open) - 1, -1, -1):
            if self.open[index][0] == tag:
                del self.open[index:]
                break

    def handle_data(self, data):
        if any(tag in _SKIP for tag, _ in self.open):
            return
        if self._hidden():
            if data.strip():
                self.out.hidden.append(data.strip())
            return
        self.visible.append(data)
        if self.link:
            self.link[1].append(data)

    def handle_comment(self, data):
        if data.strip() and not data.lstrip().startswith("[if"):
            self.out.hidden.append(data.strip())

    def _close_link(self):
        if self.link:
            self.out.links.append((self.link[0], " ".join("".join(self.link[1]).split())))
            self.link = None


def read_html(markup: str) -> HtmlContent:
    reader = _Reader()
    try:
        reader.feed(markup)
        reader.close()
    except (AssertionError, ValueError):  # badly broken markup: keep what was read
        pass
    reader._close_link()
    lines = (" ".join(line.split()) for line in "".join(reader.visible).split("\n"))
    reader.out.visible = "\n".join(line for line in lines if line)
    return reader.out
