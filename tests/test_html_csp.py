"""The Content-Security-Policy of report.html, checked against the HTML itself."""

import base64
import hashlib
from html.parser import HTMLParser
from pathlib import Path

from scanfuse.engine import ScanfuseEngine
from scanfuse.models import Evidence, Finding

PAYLOAD = ('<script>alert(1)</script><style>body{display:none}</style>'
           '<img src="https://example.test/t" onerror="alert(2)"><div style="color:red" onclick="alert(3)">x</div>')


class _Report(HTMLParser):
    """Start tags with their attributes, and the text of each inline script and style element."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=False)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.inline: dict[str, list[str]] = {"script": [], "style": []}
        self._open: str | None = None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag in self.inline:
            self._open = tag
            self.inline[tag].append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == self._open:
            self._open = None

    def handle_data(self, data: str) -> None:
        if self._open:
            self.inline[self._open][-1] += data


def _report(tmp_path: Path) -> str:
    ScanfuseEngine(str(tmp_path)).export_findings([
        Finding(title="Unsafe " + PAYLOAD, severity="High", description=PAYLOAD, remediation=PAYLOAD,
                source_tool="test", evidence=[Evidence(type="raw", data=PAYLOAD)]),
        Finding(title="Second", severity="Low", description="Safe", source_tool="test"),
    ], errors=[{"file": "x.xml", "message": PAYLOAD}])
    return (tmp_path / "report.html").read_text(encoding="utf-8")


def _policy(report: _Report) -> dict[str, list[str]]:
    metas = [attrs for tag, attrs in report.tags
             if tag == "meta" and (attrs.get("http-equiv") or "").lower() == "content-security-policy"]
    assert len(metas) == 1
    directives: dict[str, list[str]] = {}
    for part in (metas[0]["content"] or "").split(";"):
        name, *values = part.split()
        assert name not in directives
        directives[name] = values
    return directives


def test_csp_is_strict(tmp_path):
    text = _report(tmp_path)
    report = _Report(text)
    policy = _policy(report)
    assert policy["default-src"] == ["'none'"]
    assert policy["base-uri"] == ["'none'"]
    assert policy["form-action"] == ["'none'"]
    assert set(policy) == {"default-src", "script-src", "style-src", "base-uri", "form-action"}
    for directive in ("script-src", "style-src"):
        assert len(policy[directive]) == 1
        assert policy[directive][0].startswith("'sha256-")
    sources = " ".join(value for values in policy.values() for value in values).lower()
    for forbidden in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'self'", "http:", "https:",
                      "data:", "blob:", "*"):
        assert forbidden not in sources
    # The policy must come before the first element it governs.
    names = [tag for tag, _ in report.tags]
    assert names.index("meta") < names.index("style") < names.index("script")
    assert text.index("Content-Security-Policy") < text.index("<style>")


def test_csp_hashes_match_the_inline_blocks(tmp_path):
    report = _Report(_report(tmp_path))
    policy = _policy(report)
    # Report text is escaped, so the only inline blocks are the report's own.
    assert len(report.inline["script"]) == 1
    assert len(report.inline["style"]) == 1
    for tag, directive in (("script", "script-src"), ("style", "style-src")):
        digest = base64.b64encode(hashlib.sha256(report.inline[tag][0].encode("utf-8")).digest()).decode()
        assert policy[directive] == [f"'sha256-{digest}'"]


def test_report_has_no_inline_handlers_styles_or_external_sources(tmp_path):
    report = _Report(_report(tmp_path))
    for tag, attrs in report.tags:
        assert not any(name.startswith("on") for name in attrs), (tag, attrs)
        assert "style" not in attrs, (tag, attrs)
        assert "src" not in attrs, (tag, attrs)
        assert tag not in {"img", "iframe", "object", "embed", "link", "base", "form"}
