"""Metamorphic property: all six exports report the same number of findings for one input.

Each example writes raw scanner files (see tests/scan_inputs.py) and exports them once per
output format, optionally with a --min-severity filter. The finding count must agree across:

* JSON: entries of `findings` in report.json.
* CSV: data rows read with the csv module (without the header), every row with Import Status
  `complete`, and `finding_count` in report.csv.status.json.
* SARIF: entries of `runs[0].results`.
* Markdown: finding pages (every .md except index.md), entries of the Findings Overview list
  in index.md, and its "Total Findings" line.
* HTML: `finding-block` entries of report.html (written by the Markdown export).
* PDF: the "Management Summary: N findings" line, the sum of the severity table, and the
  finding pages, counted by their "<severity> | <tool>" line (text from pypdf, as in the
  other PDF tests).
"""

from __future__ import annotations

import csv
import json
import re
import tempfile
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pypdf import PdfReader
from scan_inputs import FORMATS, SEVERITIES, ScanFile, examples, run_cli, scan_files, write_files

_SEVERITY = "|".join(SEVERITIES)


def _json(out: Path) -> int:
    return len(json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"])


def _csv(out: Path) -> int:
    with open(out / "report.csv", newline="", encoding="utf-8") as handle:
        header, *rows = list(csv.reader(handle))
    status = header.index("Import Status")
    assert all(row[status] == "complete" for row in rows)
    count = json.loads((out / "report.csv.status.json").read_text(encoding="utf-8"))["finding_count"]
    assert count == len(rows)
    return len(rows)


def _sarif(out: Path) -> int:
    (run,) = json.loads((out / "report.sarif").read_text(encoding="utf-8"))["runs"]
    return len(run["results"])


def _markdown(out: Path) -> tuple[int, int]:
    pages = [p for p in out.glob("*.md") if p.name != "index.md"]
    index = (out / "index.md").read_text(encoding="utf-8")
    overview = index.split("## Findings Overview", 1)[1].split("## Affected Hosts", 1)[0]
    entries = re.findall(rf"^- \[({_SEVERITY})\] \[", overview, flags=re.MULTILINE)
    ((total, occ),) = re.findall(r"^Total Findings: (\d+)(?: \((\d+) occurrences\))?$", index, flags=re.MULTILINE)
    assert len(pages) == len(entries) == int(total)
    return int(total), int(occ) if occ else int(total)


def _html(out: Path) -> int:
    return len(re.findall(r'<div id="[^"]+" class="finding-block"', (out / "report.html").read_text(encoding="utf-8")))


def _pdf(out: Path) -> tuple[int, int]:
    texts = [page.extract_text() for page in PdfReader(out / "report.pdf").pages]
    summary_section = texts[0].split("Findings Overview", 1)[0]
    ((summary, occ),) = re.findall(
        r"Management Summary: (\d+) findings \((?:(\d+) occurrences, )?complete\)", summary_section
    )
    table = sum(int(n) for n in re.findall(rf"^(?:{_SEVERITY}) ?(\d+)$", summary_section, flags=re.MULTILINE))
    headers = sum(len(re.findall(rf"^(?:{_SEVERITY}) \| ", text, flags=re.MULTILINE)) for text in texts[1:])
    assert int(summary) == table == headers, (summary, table, headers)
    return headers, int(occ) if occ else headers


def _docx(out: Path) -> tuple[int, int]:
    import docx

    doc = docx.Document(str(out / "report.docx"))
    text = "\n".join(p.text for p in doc.paragraphs)
    ((summary, occ),) = re.findall(r"^(\d+) findings \((?:(\d+) occurrences, )?complete\)$", text, flags=re.MULTILINE)
    table = sum(int(row.cells[1].text) for row in doc.tables[0].rows[1:])
    in_findings = False
    headings = 0
    for p in doc.paragraphs:
        if p.style.name == "Heading 1" and p.text == "Findings":
            in_findings = True
        elif in_findings and p.style.name == "Heading 2":
            headings += 1
    assert int(summary) == table == headings, (summary, table, headings)
    return headings, int(occ) if occ else headings


_COUNTERS = {
    "json": [_json], "csv": [_csv], "sarif": [_sarif],
    "markdown": [_markdown, _html], "pdf": [_pdf], "docx": [_docx],
}


def _assert_same_count(files: list[ScanFile], min_severity: str | None) -> None:
    options = ["--min-severity", min_severity] if min_severity else []
    raw_counts: dict[str, int] = {}
    display_counts: dict[str, int] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs = write_files(root / "in", files)
        for fmt, counters in _COUNTERS.items():
            out = root / fmt
            run_cli(inputs, out, "--format-out", fmt, *options)
            for counter in counters:
                # Nothing is exported when the filter leaves no finding.
                val = counter(out) if out.exists() else (0, 0)
                if isinstance(val, tuple):
                    display_counts[counter.__name__], raw_counts[counter.__name__] = val
                elif counter is _html:
                    display_counts[counter.__name__] = val
                else:
                    raw_counts[counter.__name__] = val
    assert len(set(raw_counts.values())) == 1, raw_counts
    assert len(set(display_counts.values())) == 1, display_counts
    assert next(iter(display_counts.values())) <= next(iter(raw_counts.values()))


_min_severity = st.one_of(st.none(), st.sampled_from(SEVERITIES))


@pytest.mark.parametrize("fmt", FORMATS)
@given(data=st.data(), min_severity=_min_severity)
@examples(10)
def test_all_exports_report_the_same_finding_count(fmt: str, data: st.DataObject, min_severity: str | None) -> None:
    _assert_same_count(data.draw(scan_files((fmt,)), label="files"), min_severity)


@given(files=scan_files(FORMATS, max_files=4), min_severity=_min_severity)
@examples(20)
def test_all_exports_report_the_same_finding_count_for_mixed_formats(
    files: list[ScanFile], min_severity: str | None,
) -> None:
    _assert_same_count(files, min_severity)
