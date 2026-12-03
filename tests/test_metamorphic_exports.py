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


def _markdown(out: Path) -> int:
    pages = [p for p in out.glob("*.md") if p.name != "index.md"]
    index = (out / "index.md").read_text(encoding="utf-8")
    overview = index.split("## Findings Overview", 1)[1].split("## Affected Hosts", 1)[0]
    entries = re.findall(rf"^- \[({_SEVERITY})\] \[", overview, flags=re.MULTILINE)
    (total,) = re.findall(r"^Total Findings: (\d+)$", index, flags=re.MULTILINE)
    assert len(pages) == len(entries) == int(total)
    return len(pages)


def _html(out: Path) -> int:
    return len(re.findall(r'<div id="[^"]+" class="finding-block"', (out / "report.html").read_text(encoding="utf-8")))


def _pdf(out: Path) -> int:
    texts = [page.extract_text() for page in PdfReader(out / "report.pdf").pages]
    (summary,) = re.findall(r"Management Summary: (\d+) findings", texts[0])
    table = sum(int(n) for n in re.findall(rf"^(?:{_SEVERITY}) ?(\d+)$", texts[0], flags=re.MULTILINE))
    headers = sum(len(re.findall(rf"^(?:{_SEVERITY}) \| ", text, flags=re.MULTILINE)) for text in texts[1:])
    assert int(summary) == table == headers, (summary, table, headers)
    return headers


_COUNTERS = {"json": [_json], "csv": [_csv], "sarif": [_sarif], "markdown": [_markdown, _html], "pdf": [_pdf]}


def _assert_same_count(files: list[ScanFile], min_severity: str | None) -> None:
    options = ["--min-severity", min_severity] if min_severity else []
    counts: dict[str, int] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs = write_files(root / "in", files)
        for fmt, counters in _COUNTERS.items():
            out = root / fmt
            run_cli(inputs, out, "--format-out", fmt, *options)
            for counter in counters:
                # Nothing is exported when the filter leaves no finding.
                counts[counter.__name__] = counter(out) if out.exists() else 0
    assert len(set(counts.values())) == 1, counts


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
