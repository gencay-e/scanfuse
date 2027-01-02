"""Cover details from the configuration, and the Word report."""

import base64
import json
import re
import zipfile
from io import BytesIO
from pathlib import Path

import docx
import pypdf
import pytest
from PIL import Image
from typer.testing import CliRunner

from scanfuse import publish
from scanfuse.cli import app
from scanfuse.config import config_fingerprint, validate_config
from scanfuse.models import Evidence, Finding, Host
from scanfuse.reporters.docx import export_docx

INFO = {"title": "Webshop <b>pentest</b>", "client": "Example GmbH", "period": "2026-01-05 to 2026-01-16",
        "scope": ["shop.example.test", "192.0.2.0/24"], "summary": "Two *serious* problems.\n\nFix them first."}


def image(fmt: str = "PNG", size: tuple[int, int] = (400, 100)) -> bytes:
    out = BytesIO()
    Image.new("RGB", size, "navy").save(out, fmt)
    return out.getvalue()


def setup(folder: Path, **report: object) -> list[str]:
    folder.mkdir(exist_ok=True)
    (folder / "own.yaml").write_text(json.dumps({"findings": [
        {"title": "SQL injection", "severity": "High", "description": "First.\n\nSecond.", "hosts": ["192.0.2.1"],
         "cvss_score": 8.6, "evidence": ["id=1\x00' OR 1=1"], "remediation": "Bind values."},
        {"title": "Old TLS", "severity": "Low", "description": "TLS 1.0", "hosts": ["192.0.2.2"]},
    ]}), encoding="utf-8")
    (folder / "rules.yaml").write_text(json.dumps({"report": report, "triage": [
        {"title": "old tls", "status": "accepted", "reason": "Gone in March"}]}), encoding="utf-8")
    return [str(folder / "own.yaml"), "-c", str(folder / "rules.yaml")]


def run(out: Path, *args: str, fmt: str, code: int = 0) -> str:
    result = CliRunner().invoke(app, [*args, "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == code, result.output
    return result.output


def word_text(path: Path) -> str:
    document = docx.Document(str(path))
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    return "\n".join([p.text for p in document.paragraphs] + cells)


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_cover_in_every_document(tmp_path, fmt):
    args = setup(tmp_path / "cfg", **INFO, logo="logo.img")
    logo = image(fmt)
    (tmp_path / "cfg/logo.img").write_bytes(logo)  # next to the configuration, not in the working directory
    run(tmp_path / "m", *args, fmt="markdown")
    index = (tmp_path / "m/index.md").read_text(encoding="utf-8")
    assert index.startswith("# Webshop &lt;b&gt;pentest&lt;/b&gt;\n") and "- 192.0.2.0/24" in index
    page = (tmp_path / "m/report.html").read_text(encoding="utf-8")
    assert "<title>Webshop &lt;b&gt;pentest&lt;/b&gt;</title>" in page and "; img-src data:" in page
    assert base64.b64decode(re.search(r'src="data:image/\w+;base64,([^"]+)"', page)[1]) == logo
    run(tmp_path / "p", *args, fmt="pdf")
    pages = pypdf.PdfReader(str(tmp_path / "p/report.pdf")).pages
    cover = pages[0].extract_text()
    assert "Client: Example GmbH" in cover and "shop.example.test" in cover and len(pages[0].images) == 1
    assert "Management Summary: 1 findings" in pages[1].extract_text()
    run(tmp_path / "w", *args, fmt="docx")
    text = word_text(tmp_path / "w/report.docx")
    assert "Webshop <b>pentest</b>" in text and "Period: 2026-01-05 to 2026-01-16" in text and "Fix them first." in text
    with zipfile.ZipFile(tmp_path / "w/report.docx") as archive:
        assert sum(name.startswith("word/media/") for name in archive.namelist()) == 1


def test_without_the_section_nothing_changes(tmp_path):
    args = setup(tmp_path / "cfg")
    run(tmp_path / "m", *args, fmt="markdown")
    assert (tmp_path / "m/index.md").read_text(encoding="utf-8").startswith("# Pentest Report Summary\n\n## Import status\n")
    assert "img-src" not in (tmp_path / "m/report.html").read_text(encoding="utf-8")
    run(tmp_path / "p", *args, fmt="pdf")
    assert "scanfuse Security Report" in pypdf.PdfReader(str(tmp_path / "p/report.pdf")).pages[0].extract_text()
    assert config_fingerprint({"report": INFO}) == config_fingerprint({})


@pytest.mark.parametrize("content", [None, b"", b"<svg/>", image()[:200], image("GIF"), b"\x89PNG" + b"0" * (2 * 1024 * 1024)],
                         ids=["missing", "empty", "svg", "cut", "gif", "large"])
def test_unusable_logo_is_a_configuration_error(tmp_path, content):
    args = setup(tmp_path / "secret-folder", logo="logo.png")
    if content is not None:
        (tmp_path / "secret-folder/logo.png").write_bytes(content)
    run(tmp_path / "o", *args, fmt="json", code=1)
    data = json.loads((tmp_path / "o/report.json").read_text(encoding="utf-8"))
    assert data["complete"] is False and "report.logo" in data["errors"][0]["message"]
    assert "secret-folder" not in data["errors"][0]["message"]


def test_wrong_logo_does_not_switch_off_the_rules(tmp_path):
    run(tmp_path / "o", *setup(tmp_path / "cfg", logo="typo.png"), fmt="json", code=1)
    assert len(json.loads((tmp_path / "o/report.json").read_text(encoding="utf-8"))["triaged"]) == 1


def test_word_takes_every_logo_that_the_configuration_takes(tmp_path):
    jfif = image("JPEG")
    size = int.from_bytes(jfif[4:6], "big")
    cmyk = BytesIO()
    Image.new("CMYK", (300, 100)).save(cmyk, "JPEG")
    transparent = BytesIO()
    Image.new("LA", (30, 10)).save(transparent, "PNG")
    logos = [cmyk.getvalue(), transparent.getvalue(), jfif[:2] + jfif[4 + size:],  # without its JFIF header
             jfif[:14] + b"\0\0\0\0" + jfif[18:]]  # density 0
    for number, logo in enumerate(logos):
        args = setup(tmp_path / f"c{number}", logo="logo")
        (tmp_path / f"c{number}/logo").write_bytes(logo)
        for fmt in ("docx", "pdf"):
            run(tmp_path / f"o{number}{fmt}", *args, fmt=fmt)


def test_yaml_tag_that_does_not_fit_is_a_configuration_error(tmp_path):
    args = setup(tmp_path / "cfg")
    (tmp_path / "cfg/rules.yaml").write_text("report: {title: !!bool foo}", encoding="utf-8")
    run(tmp_path / "o", *args, fmt="json", code=1)


@pytest.mark.parametrize("value", [[], {"titel": "x"}, {"title": ""}, {"scope": [1]}, {"client": ["x"]}, {"summary": 5}])
def test_invalid_section(value):
    with pytest.raises(ValueError, match="report"):
        validate_config({"report": value})


def test_word_report(tmp_path):
    args = setup(tmp_path / "cfg")
    run(tmp_path / "w", *args, fmt="docx")
    document = docx.Document(str(tmp_path / "w/report.docx"))
    text = word_text(tmp_path / "w/report.docx")
    headings = [p.text for p in document.paragraphs if p.style.name.startswith("Heading")]
    assert headings == ["Management Summary", "Accepted and dismissed findings", "Findings", "SQL injection",
                        "Description", "Remediation", "Evidence"]
    assert "Old TLS (Low, accepted risk) | 192.0.2.2\nReason: Gone in March" in text
    assert "CVSS: 8.6" in text and "id=1' OR 1=1" in text and "Second." in text
    assert [cell.text for cell in document.tables[0].rows[2].cells] == ["High", "1"]
    assert document.core_properties.author == "" and document.core_properties.created.year >= 2026
    assert "already exist" in run(tmp_path / "w", *args, fmt="docx", code=2)
    run(tmp_path / "w", *args, "--replace", fmt="docx")
    assert [p.name for p in (tmp_path / "w").iterdir()] == ["report.docx"]


def test_incomplete_word_report_warns_on_every_page(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text('{"bad":', encoding="utf-8")
    run(tmp_path / "w", *setup(tmp_path / "cfg"), str(broken), fmt="docx", code=1)
    document = docx.Document(str(tmp_path / "w/report.docx"))
    assert "INCOMPLETE REPORT" in document.sections[0].header.paragraphs[0].text
    assert "Import errors" in word_text(tmp_path / "w/report.docx")


def test_word_takes_any_scanner_text(tmp_path):
    every = "".join(map(chr, [*range(0x20A0), 0x2028, 0xFFFE, 0xFFFF, 0x1F600]))
    export_docx(tmp_path, [Finding(title=every, severity="Info", description=every, source_tool=every, hosts=[Host(ip=every)],
                                   evidence=[Evidence(type=every, data=every * 3, code="x" * 3000)])])
    assert "Evidence shortened" in word_text(tmp_path / "report.docx")


def test_failed_write_keeps_the_old_word_report(tmp_path, monkeypatch):
    (tmp_path / "report.docx").write_bytes(b"old")

    def locked(*_args):
        raise PermissionError("locked")
    monkeypatch.setattr(publish.os, "replace", locked)
    with pytest.raises(PermissionError):
        export_docx(tmp_path, [], replace=True)
    assert [(p.name, p.read_bytes()) for p in tmp_path.iterdir()] == [("report.docx", b"old")]


def test_word_report_has_page_fields_and_styled_severity(tmp_path):
    args = setup(tmp_path / "cfg")
    run(tmp_path / "w", *args, fmt="docx")
    with zipfile.ZipFile(tmp_path / "w/report.docx") as archive:
        footer_xml = "".join(
            archive.read(name).decode("utf-8")
            for name in archive.namelist()
            if name.startswith("word/footer") and name.endswith(".xml")
        )
    assert "PAGE" in footer_xml and "NUMPAGES" in footer_xml
    document = docx.Document(str(tmp_path / "w/report.docx"))
    assert "w:shd" in document.tables[0].rows[0].cells[0]._tc.xml
    sev_para = next(p for p in document.paragraphs if p.text.startswith("Severity: High"))
    assert sev_para.runs[1].bold is True
    assert str(sev_para.runs[1].font.color.rgb) == "C2410C"
    with zipfile.ZipFile(tmp_path / "w/report.docx") as archive:
        footer_xml = "".join(
            archive.read(name).decode("utf-8")
            for name in archive.namelist()
            if name.startswith("word/footer") and name.endswith(".xml")
        )
    assert footer_xml.count("<w:fldChar ") == 6  # 2 fields x (begin, separate, end)
    assert 'w:sz w:val="16"' in footer_xml
    ev_para = next(p for p in document.paragraphs if "id=1" in p.text)
    tags = [child.tag.rsplit("}", 1)[-1] for child in ev_para._p.pPr]
    assert tags.index("shd") < tags.index("spacing") and tags.index("shd") < tags.index("ind")


def test_pdf_toc_long_title_respects_cell_margin(tmp_path):
    from scanfuse.models import Evidence, Finding, Host
    from scanfuse.reporters.pdf import export_pdf

    long_title = "VeryLongRuleName_" * 16 + "End"
    finding = Finding(
        title=long_title,
        severity="Medium",
        description="desc",
        hosts=[Host(ip="192.0.2.1")],
        evidence=[Evidence(type="test", data="x")],
        source_tool="semgrep",
    )
    export_pdf(tmp_path / "pdf", [finding], replace=True)
    toc_text = pypdf.PdfReader(str(tmp_path / "pdf/report.pdf")).pages[0].extract_text()
    toc_section = toc_text.split("Findings Overview", 1)[1]
    assert "..." in toc_section
    assert "End" not in toc_section
