"""Report language support: English (default) and German."""

import base64
import hashlib
import json
from html.parser import HTMLParser
from pathlib import Path

import docx
import pypdf
import pytest
from playwright.sync_api import sync_playwright
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.config import config_fingerprint, validate_config


def _scan(path: Path) -> str:
    path.write_text(
        "\n".join(json.dumps(entry) for entry in (
            {
                "template-id": "sqli",
                "info": {
                    "name": "SQL Injection in login",
                    "severity": "high",
                    "description": "Original scanner text stays English.",
                    "remediation": "Use bound parameters.",
                },
                "host": "192.0.2.1", "ip": "192.0.2.1", "port": "443",
                "matched-at": "https://192.0.2.1/login",
            },
            {
                "template-id": "banner",
                "info": {"name": "Server banner", "severity": "low", "description": "Apache header."},
                "host": "192.0.2.1", "ip": "192.0.2.1", "port": "443",
                "matched-at": "https://192.0.2.1/",
            },
        )) + "\n",
        encoding="utf-8",
    )
    return str(path)


def _run(out: Path, *args: str, fmt: str = "markdown", code: int = 0) -> str:
    result = CliRunner().invoke(app, [*args, "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == code, result.output
    return result.output


def _docx_text(path: Path) -> str:
    document = docx.Document(str(path))
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    return "\n".join([p.text for p in document.paragraphs] + cells)


def test_language_validation_and_fingerprint():
    assert validate_config({"report": {"language": "DE"}})["report"]["language"] == "de"
    assert config_fingerprint({"report": {"language": "de"}}) == config_fingerprint({})
    with pytest.raises(ValueError, match="report.language"):
        validate_config({"report": {"language": "fr"}})


def test_invalid_cli_lang_exits_2(tmp_path):
    _run(tmp_path / "out", _scan(tmp_path / "s.jsonl"), "--lang", "fr", code=2)


def test_german_language_only_config_adds_no_blank_cover_page(tmp_path):
    src = _scan(tmp_path / "s.jsonl")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text("report:\n  language: de\n", encoding="utf-8")

    _run(tmp_path / "pdf", src, "-c", str(cfg), fmt="pdf")
    pages = pypdf.PdfReader(str(tmp_path / "pdf/report.pdf")).pages
    # 1 summary/TOC page + 1 findings page = 2 pages (no empty cover page)
    assert len(pages) == 2
    p0 = pages[0].extract_text()
    assert "scanfuse Sicherheitsbericht" in p0
    assert "Management-Zusammenfassung: 2 Funde (vollständig)" in p0
    assert "Hoch" in p0 and "Niedrig" in p0
    assert "Seite 1/2" in p0
    assert "Original scanner text stays English." in pages[1].extract_text()

    _run(tmp_path / "docx", src, "-c", str(cfg), fmt="docx")
    word = docx.Document(str(tmp_path / "docx/report.docx"))
    headings = [p.text for p in word.paragraphs if p.style.name.startswith("Heading")]
    assert headings[0] == "Management-Zusammenfassung"
    assert "Beschreibung" in headings and "Empfehlung" in headings
    word_text = _docx_text(tmp_path / "docx/report.docx")
    assert "Schweregrad" in word_text and "Hoch" in word_text
    assert "Original scanner text stays English." in word_text


def test_cli_lang_override_and_german_cover_and_retest(tmp_path):
    src1 = _scan(tmp_path / "s1.jsonl")
    src2 = tmp_path / "s2.jsonl"
    src2.write_text(
        json.dumps({
            "template-id": "sqli",
            "info": {"name": "SQL Injection in login", "severity": "high", "description": "Original scanner text."},
            "host": "192.0.2.1", "ip": "192.0.2.1", "port": "443", "matched-at": "https://192.0.2.1/login",
        }) + "\n",
        encoding="utf-8",
    )
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "report:\n  title: Webshop Pentest\n  client: Beispiel GmbH\n  period: Jan 2026\n  language: de\n",
        encoding="utf-8",
    )
    _run(tmp_path / "base", src1, "-c", str(cfg), fmt="json")
    _run(tmp_path / "md", str(src2), "-c", str(cfg), "--baseline", str(tmp_path / "base/report.json"), fmt="markdown")
    index = (tmp_path / "md/index.md").read_text(encoding="utf-8")
    assert "**Kunde**: Beispiel GmbH" in index
    assert "**Zeitraum**: Jan 2026" in index
    assert "## Management-Zusammenfassung" in index
    assert "Funde gesamt: 1" in index
    assert "### Retest-Übersicht" in index
    assert "| Behoben | 1 |" in index
    assert "- [Niedrig] [behoben] Server banner:" in index
    assert "Original scanner text." in (tmp_path / "md/sql-injection-in-login.md").read_text(encoding="utf-8")

    # --lang en overrides report.language: de
    res = CliRunner().invoke(app, [str(src2), "-c", str(cfg), "--lang", "en", "-o", str(tmp_path / "override")])
    assert res.exit_code == 0, res.output
    en_index = (tmp_path / "override/index.md").read_text(encoding="utf-8")
    assert "**Client**: Beispiel GmbH" in en_index
    assert "## Executive Summary" in en_index


class _CSPParser(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=False)
        self.csp = ""
        self.inline: dict[str, list[str]] = {"script": [], "style": []}
        self._open: str | None = None
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = dict(attrs)
        if tag == "meta" and (ad.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp = ad.get("content") or ""
        if tag in self.inline:
            self._open = tag
            self.inline[tag].append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == self._open:
            self._open = None

    def handle_data(self, data: str) -> None:
        if self._open:
            self.inline[self._open][-1] += data


def test_german_html_keeps_strict_csp_and_filters_in_browser(tmp_path):
    src = _scan(tmp_path / "s.jsonl")
    _run(tmp_path / "de", src, "--lang", "de", fmt="markdown")
    html_path = tmp_path / "de/report.html"
    text = html_path.read_text(encoding="utf-8")
    assert "<html lang='de'>" in text
    assert "Alle Schweregrade" in text
    assert '<option value="High">Hoch</option>' in text
    assert "Darstellung" in text

    parsed = _CSPParser(text)
    for tag, directive in (("script", "script-src"), ("style", "style-src")):
        digest = base64.b64encode(hashlib.sha256(parsed.inline[tag][0].encode("utf-8")).digest()).decode()
        assert f"{directive} 'sha256-{digest}'" in parsed.csp

    with sync_playwright() as p:
        edge = Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe")
        browser = p.chromium.launch(executable_path=str(edge) if edge.exists() else None)
        try:
            page = browser.new_page()
            errors: list[str] = []
            violations: list[str] = []
            page.add_init_script(
                "window.v=[];document.addEventListener('securitypolicyviolation',e=>window.v.push(e.violatedDirective));"
            )
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
            page.goto(html_path.as_uri())
            page.select_option("#filterSeverity", "High")
            assert page.locator(".finding-block:visible").count() == 1
            assert page.locator("#filterCount").inner_text() == "1 von 2 Funden"
            violations = page.evaluate("window.v")
            assert errors == [] and violations == []
        finally:
            browser.close()


def test_german_language_survives_cover_logo_error_and_localizes_triaged_port(tmp_path):
    src = _scan(tmp_path / "s.jsonl")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "report:\n  language: de\n  logo: missing.png\n"
        "triage:\n  - title: Server banner\n    status: accepted\n    reason: Bewusst aktiv\n",
        encoding="utf-8",
    )
    _run(tmp_path / "md", src, "-c", str(cfg), fmt="markdown", code=1)
    index = (tmp_path / "md/index.md").read_text(encoding="utf-8")
    assert "## Management-Zusammenfassung" in index
    assert "Port 443" in index and "port 443" not in index
    _run(tmp_path / "pdf", src, "-c", str(cfg), fmt="pdf", code=1)
    pdf_text = "\n".join(p.extract_text() for p in pypdf.PdfReader(str(tmp_path / "pdf/report.pdf")).pages)
    assert "Management-Zusammenfassung" in pdf_text
    assert "Port 443" in pdf_text and "port 443" not in pdf_text
    assert "Datei:" in pdf_text and "Meldung:" in pdf_text


def test_german_localizes_retest_comparison_merge_lines_and_evidence_origin(tmp_path):
    from scanfuse.i18n import localize_baseline_note

    src1 = tmp_path / "a.jsonl"
    src2 = tmp_path / "b.jsonl"
    rec = {
        "template-id": "dup",
        "info": {"name": "Duplicate finding", "severity": "medium", "description": "Original desc."},
        "host": "192.0.2.1", "ip": "192.0.2.1", "port": "443", "matched-at": "https://192.0.2.1/app",
    }
    src1.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    src2.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text("report:\n  language: de\n", encoding="utf-8")

    _run(tmp_path / "base", str(src1), "-c", str(cfg), fmt="json")
    _run(
        tmp_path / "json", str(src1), str(src2), "-c", str(cfg),
        "--baseline", str(tmp_path / "base/report.json"), fmt="json",
    )
    report_json = json.loads((tmp_path / "json/report.json").read_text(encoding="utf-8"))
    assert report_json["baseline_comparison"]["note"] == "The baseline has the same scope as this run."

    _run(
        tmp_path / "md", str(src1), str(src2), "-c", str(cfg),
        "--baseline", str(tmp_path / "base/report.json"), fmt="markdown",
    )
    index_md = (tmp_path / "md/index.md").read_text(encoding="utf-8")
    detail_md = (tmp_path / "md/duplicate-finding.md").read_text(encoding="utf-8")
    assert "Die Baseline hat denselben Scope wie dieser Lauf." in index_md
    assert "The baseline has the same scope" not in index_md
    assert "Regel:" in detail_md and "Abgeglichen über:" in detail_md
    assert "Zusammengeführt aus:" in detail_md and "Beleg 1" in detail_md
    assert "Quelle: nuclei; Hosts:" in detail_md
    assert "Rule:" not in detail_md and "Matched on:" not in detail_md and "Source:" not in detail_md

    _run(
        tmp_path / "pdf", str(src1), str(src2), "-c", str(cfg),
        "--baseline", str(tmp_path / "base/report.json"), fmt="pdf",
    )
    pdf_text = "\n".join(p.extract_text() for p in pypdf.PdfReader(str(tmp_path / "pdf/report.pdf")).pages)
    assert "Die Baseline hat denselben Scope wie dieser Lauf." in pdf_text
    assert "Regel:" in pdf_text and "Quelle: nuclei; Hosts:" in pdf_text
    assert "Rule:" not in pdf_text and "Source:" not in pdf_text

    _run(
        tmp_path / "docx", str(src1), str(src2), "-c", str(cfg),
        "--baseline", str(tmp_path / "base/report.json"), fmt="docx",
    )
    docx_text = _docx_text(tmp_path / "docx/report.docx")
    assert "Die Baseline hat denselben Scope wie dieser Lauf." in docx_text
    assert "Regel:" in docx_text and "Quelle: nuclei; Hosts:" in docx_text
    assert "Rule:" not in docx_text and "Source:" not in docx_text

    _run(
        tmp_path / "csv", str(src1), str(src2), "-c", str(cfg),
        "--baseline", str(tmp_path / "base/report.json"), fmt="csv",
    )
    assert "Source: nuclei; Hosts:" in (tmp_path / "csv/report.csv").read_text(encoding="utf-8")

    mismatch = (
        "Scope mismatch: scanner families (baseline: nmap, this run: nuclei); "
        "configuration (different fingerprint). Findings outside the scope shared by both "
        "runs get no new or resolved status. 2 resolved finding(s) come from a tool that also "
        "reports something new on the same host. Check that it is not the same problem: a newer "
        "scanner version can use another name."
    )
    de_mismatch = localize_baseline_note(mismatch, "de")
    assert "Abweichender Scope: Scanner-Familien (Baseline: nmap, dieser Lauf: nuclei)" in de_mismatch
    assert "Konfiguration (abweichender Fingerabdruck)" in de_mismatch
    assert "2 behobene(r) Fund(e) stammen von einem Tool" in de_mismatch
    assert localize_baseline_note(mismatch, "en") == mismatch
