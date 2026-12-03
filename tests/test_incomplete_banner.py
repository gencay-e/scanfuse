"""An incomplete run shows a warning at the top of every Markdown page, the HTML report and the PDF."""
import json

from pypdf import PdfReader
from typer.testing import CliRunner

from scanfuse.cli import app

HIT = {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
       "type": "http", "host": "alpha.example.test", "ip": "192.0.2.11",
       "matched-at": "https://alpha.example.test/debug"}

MD_INDEX = ("> **WARNING: INCOMPLETE REPORT.** 1 input problem(s). Findings from inputs that could not "
            "be read are missing. See Import status below.\n\n# Pentest Report Summary")
MD_DETAIL = ("> **WARNING: INCOMPLETE REPORT.** 1 input problem(s). Findings from inputs that could not "
             "be read are missing. See Import status in [index.md](index.md).\n\n# Exposed debug page")


def _run(tmp_path, fmt: str, *, broken: bool = True):
    good = tmp_path / "nuclei.jsonl"
    good.write_text(json.dumps(HIT) + "\n", encoding="utf-8")
    args = [str(good)] + ([str(tmp_path / "missing.jsonl")] if broken else [])
    out = tmp_path / fmt
    result = CliRunner().invoke(app, [*args, "-f", "nuclei", "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == (1 if broken else 0), result.output
    return out


def test_markdown_index_and_detail_pages_start_with_warning(tmp_path):
    out = _run(tmp_path, "markdown")
    assert (out / "index.md").read_text(encoding="utf-8").startswith(MD_INDEX)
    assert (out / "exposed-debug-page.md").read_text(encoding="utf-8").startswith(MD_DETAIL)


def test_html_starts_with_warning_banner(tmp_path):
    out = _run(tmp_path, "markdown")
    page = (out / "report.html").read_text(encoding="utf-8")
    body = page.split("<body>\n", 1)[1]
    assert body.startswith(
        '<div class="incomplete-banner" role="alert"><strong>WARNING: INCOMPLETE REPORT.</strong> '
        "1 input problem(s). Findings from inputs that could not be read are missing. "
        "See Import status below.</div>\n"
    )
    assert page.count("WARNING: INCOMPLETE REPORT.") == 1


def test_pdf_pages_start_with_warning(tmp_path):
    out = _run(tmp_path, "pdf")
    pages = [" ".join(page.extract_text().split()) for page in PdfReader(out / "report.pdf").pages]
    assert len(pages) == 2
    for text in pages:
        assert text.startswith(
            "WARNING: INCOMPLETE REPORT. 1 input problem(s). Findings from inputs that could not be read "
            "are missing. See Import errors on page 1."
        ), text
    assert "scanfuse Security Report" in pages[0]
    assert "Exposed debug page" in pages[1]


def test_complete_run_has_no_warning(tmp_path):
    md = _run(tmp_path, "markdown", broken=False)
    assert (md / "index.md").read_text(encoding="utf-8").startswith("# Pentest Report Summary")
    assert (md / "exposed-debug-page.md").read_text(encoding="utf-8").startswith("# Exposed debug page")
    assert "WARNING: INCOMPLETE REPORT." not in (md / "report.html").read_text(encoding="utf-8")
    pdf = _run(tmp_path, "pdf", broken=False)
    text = " ".join(page.extract_text() for page in PdfReader(pdf / "report.pdf").pages)
    assert "INCOMPLETE REPORT" not in text
