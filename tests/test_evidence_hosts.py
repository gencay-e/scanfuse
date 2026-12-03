"""Every export names the tool and the hosts of each evidence item (S10)."""
import csv
import json
import re

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.models import Evidence, Finding, Host

# One Nuclei template matched on two hosts; each host returned its own response.
_HITS = [
    {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
     "type": "http", "host": "alpha.example.test", "ip": "192.0.2.11",
     "matched-at": "https://alpha.example.test/debug", "response": "RESPONSE-ALPHA"},
    {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
     "type": "http", "host": "bravo.example.test", "ip": "192.0.2.12",
     "matched-at": "https://bravo.example.test/debug", "response": "RESPONSE-BRAVO"},
]
ALPHA = "Source: nuclei; Hosts: 192.0.2.11 (alpha.example.test)"
BRAVO = "Source: nuclei; Hosts: 192.0.2.12 (bravo.example.test)"


def _run(tmp_path, fmt: str):
    source = tmp_path / "nuclei.jsonl"
    source.write_text("".join(json.dumps(hit) + "\n" for hit in _HITS), encoding="utf-8")
    out = tmp_path / fmt
    result = CliRunner().invoke(app, [str(source), "-f", "nuclei", "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == 0, result.output
    return out


def _segments(text: str, marker: str) -> list[str]:
    """The text after each marker, whitespace collapsed (the PDF justifies lines), one entry
    per evidence item."""
    return " ".join(text.split()).split(marker)[1:]


def _assert_paired(segments: list[str], pairs: list[tuple[str, str]]) -> None:
    assert len(segments) == len(pairs)
    for segment, (origin, data) in zip(segments, pairs):
        assert segment.startswith(origin) or origin in segment.split(data)[0], segment
        assert data in segment
        others = [other for _o, other in pairs if other != data]
        assert not any(other in segment for other in others), segment


PAIRS = [(ALPHA, "RESPONSE-ALPHA"), (BRAVO, "RESPONSE-BRAVO")]


def test_csv_pairs_each_evidence_with_its_host(tmp_path):
    out = _run(tmp_path, "csv")
    with (out / "report.csv").open(newline="", encoding="utf-8") as handle:
        (row,) = list(csv.DictReader(handle))
    assert row["Evidence"] == (
        f"http-request ({ALPHA}):\nResponse:\nRESPONSE-ALPHA"
        "\n---\n"
        f"http-request ({BRAVO}):\nResponse:\nRESPONSE-BRAVO"
    )


def test_markdown_pairs_each_evidence_with_its_host(tmp_path):
    out = _run(tmp_path, "markdown")
    detail = (out / "exposed-debug-page.md").read_text(encoding="utf-8")
    assert f"{ALPHA}\n\n```\nResponse:\nRESPONSE-ALPHA\n```" in detail
    assert f"{BRAVO}\n\n```\nResponse:\nRESPONSE-BRAVO\n```" in detail


def test_html_pairs_each_evidence_with_its_host(tmp_path):
    out = _run(tmp_path, "markdown")
    html_text = (out / "report.html").read_text(encoding="utf-8")
    evidence_part = html_text.split("<h2>Evidence</h2>", 1)[1]
    segments = [re.sub(r"<[^>]+>", " ", part) for part in evidence_part.split("<h3>")[1:]]
    _assert_paired([" ".join(s.split()) for s in segments], PAIRS)


def test_pdf_pairs_each_evidence_with_its_host(tmp_path):
    out = _run(tmp_path, "pdf")
    text = "\n".join(page.extract_text() for page in PdfReader(out / "report.pdf").pages)
    _assert_paired(_segments(text, "Evidence (http-request; "), PAIRS)


def _shared_and_unknown() -> Finding:
    return Finding(
        title="Telnet banner", severity="Low", description="d", source_tool="nmap, nessus",
        hosts=[Host(ip="192.0.2.11", hostname="alpha.example.test"), Host(ip="192.0.2.12")],
        evidence=[
            Evidence(type="banner", data="SHARED-BANNER", source="nmap, nessus", hosts=["192.0.2.11", "192.0.2.12"]),
            Evidence(type="note", data="UNATTRIBUTED-NOTE", source="nessus"),
        ],
    )


SHARED = "Source: nmap, nessus; Hosts: 192.0.2.11 (alpha.example.test), 192.0.2.12"
UNKNOWN = "Source: nessus; Hosts: unknown"


@pytest.mark.parametrize("fmt", ["csv", "markdown", "pdf"])
def test_shared_and_unknown_origin_are_named(tmp_path, fmt):
    engine = ScanfuseEngine(str(tmp_path))
    if fmt == "csv":
        engine.export_csv([_shared_and_unknown()])
        with (tmp_path / "report.csv").open(newline="", encoding="utf-8") as handle:
            (row,) = list(csv.DictReader(handle))
        assert row["Evidence"] == f"banner ({SHARED}):\nSHARED-BANNER\n---\nnote ({UNKNOWN}):\nUNATTRIBUTED-NOTE"
    elif fmt == "markdown":
        engine.export_findings([_shared_and_unknown()])
        detail = (tmp_path / "telnet-banner.md").read_text(encoding="utf-8")
        assert f"{SHARED}\n\n```\nSHARED-BANNER\n```" in detail
        assert f"{UNKNOWN}\n\n```\nUNATTRIBUTED-NOTE\n```" in detail
        html_text = (tmp_path / "report.html").read_text(encoding="utf-8")
        assert f"<p>{SHARED}</p>" in html_text and f"<p>{UNKNOWN}</p>" in html_text
    else:
        engine.export_pdf([_shared_and_unknown()])
        text = "\n".join(page.extract_text() for page in PdfReader(tmp_path / "report.pdf").pages)
        segments = _segments(text, "Evidence (")
        assert segments[0].startswith(f"banner; {SHARED}): SHARED-BANNER")
        assert segments[1].startswith(f"note; {UNKNOWN}): UNATTRIBUTED-NOTE")
