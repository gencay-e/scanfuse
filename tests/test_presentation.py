"""Display-only grouping of repeated locations, retest overview table, and resolved severities."""

import json
from pathlib import Path

import docx
import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.models import Evidence, Finding, Host, Observation, Triage
from scanfuse.reporters._presentation import group_findings_for_display

ZAP_OLD = Path(__file__).resolve().parent / "fixtures" / "public" / "zaproxy-demo-site_1.4.0.1.xml"


def _run(out: Path, *args: str, fmt: str) -> None:
    result = CliRunner().invoke(app, [*args, "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == 0, result.output


def _docx_text(path: Path) -> str:
    document = docx.Document(str(path))
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    return "\n".join([p.text for p in document.paragraphs] + cells)


def test_zap_old_groups_repeated_locations_only_in_customer_reports(tmp_path):
    _run(tmp_path / "json", str(ZAP_OLD), fmt="json")
    raw = json.loads((tmp_path / "json" / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(raw) == 67

    _run(tmp_path / "md", str(ZAP_OLD), fmt="markdown")
    index = (tmp_path / "md" / "index.md").read_text(encoding="utf-8")
    assert "Total Findings: 9 (67 occurrences)" in index
    assert "Retest Overview" not in index
    assert len([p for p in (tmp_path / "md").glob("*.md") if p.name != "index.md"]) == 9
    html = (tmp_path / "md" / "report.html").read_text(encoding="utf-8")
    assert html.count('class="finding-block"') == 9
    assert "/demo/XPathInjection.php" in html and "/demo/OSCommandInjection2.php" in html

    _run(tmp_path / "pdf", str(ZAP_OLD), fmt="pdf")
    pdf_text = "\n".join(p.extract_text() for p in PdfReader(tmp_path / "pdf" / "report.pdf").pages)
    assert "Management Summary: 9 findings (67 occurrences, complete)" in pdf_text
    assert "Retest Overview" not in pdf_text

    _run(tmp_path / "docx", str(ZAP_OLD), fmt="docx")
    word_text = _docx_text(tmp_path / "docx" / "report.docx")
    assert "9 findings (67 occurrences, complete)" in word_text
    assert "Retest Overview" not in word_text


@pytest.mark.parametrize(
    "override",
    [
        {"severity": "Low"},
        {"identifiers": ["CWE-89"]},
        {"description": "Other description"},
        {"status": "new"},
        {"port": "8443/tcp"},
    ],
)
def test_group_findings_keeps_distinct_metadata_separate(override):
    first = Finding(
        title="Header missing", severity="Medium", description="desc", source_tool="zap", port="80/tcp",
        status="unchanged", identifiers=["CWE-16"],
        hosts=[Host(ip="192.0.2.1")],
        observations=[Observation(host="192.0.2.1", location="/a", source_tool="zap")],
    )
    second = first.model_copy(
        update={"observations": [Observation(host="192.0.2.1", location="/b", source_tool="zap")], **override}
    )
    assert len(group_findings_for_display([first, second])) == 2


def test_group_findings_preserves_evidence_host_attribution():
    a = Finding(
        title="Header missing", severity="Low", description="desc", source_tool="zap",
        hosts=[Host(ip="192.0.2.1")],
        observations=[Observation(host="192.0.2.1", location="/a", source_tool="zap")],
        evidence=[Evidence(type="http-request", data="GET /a")],
    )
    b = Finding(
        title="Header missing", severity="Low", description="desc", source_tool="zap",
        hosts=[Host(ip="192.0.2.2")],
        observations=[Observation(host="192.0.2.2", location="/b", source_tool="zap")],
        evidence=[Evidence(type="http-request", data="GET /b")],
    )
    (grouped,) = group_findings_for_display([a, b])
    assert [grouped.evidence_hosts(ev) for ev in grouped.evidence] == [["192.0.2.1"], ["192.0.2.2"]]
    assert "Hosts: unknown" not in grouped.evidence_origin(grouped.evidence[0])


def test_retest_overview_and_resolved_severity_in_all_human_reports(tmp_path):
    def scan(name: str, items: list[tuple[str, str]]) -> Path:
        path = tmp_path / name
        path.write_text(
            "\n".join(json.dumps({
                "template-id": tid, "info": {"name": title, "severity": sev},
                "host": "192.0.2.1", "ip": "192.0.2.1", "port": "443",
                "matched-at": f"https://192.0.2.1/{tid}",
            }) for tid, (title, sev) in items) + "\n",
            encoding="utf-8",
        )
        return path

    first = scan("first.jsonl", [("keep", ("Keep Issue", "high")), ("gone", ("Gone Issue", "critical")),
                                 ("acc", ("Accepted Issue", "low"))])
    second = scan("second.jsonl", [("keep", ("Keep Issue", "high")), ("added", ("Added Issue", "medium")),
                                   ("acc", ("Accepted Issue", "low"))])
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(json.dumps({"triage": [{"title": "Accepted Issue", "status": "accepted", "reason": "ok"}]}), encoding="utf-8")

    _run(tmp_path / "base", str(first), "-c", str(cfg), fmt="json")
    base = str(tmp_path / "base" / "report.json")
    for fmt in ("markdown", "pdf", "docx"):
        _run(tmp_path / fmt, str(second), "-c", str(cfg), "--baseline", base, fmt=fmt)

    index = (tmp_path / "markdown" / "index.md").read_text(encoding="utf-8")
    assert "### Retest Overview" in index
    for line in ("| New | 1 |", "| Unchanged | 1 |", "| Resolved | 1 |", "| Accepted / dismissed / suppressed | 1 |"):
        assert line in index
    assert "- [Critical] [resolved] Gone Issue:" in index
    html = (tmp_path / "markdown" / "report.html").read_text(encoding="utf-8")
    assert "Retest Overview" in html and "[Critical] [resolved] Gone Issue" in html

    pdf_text = " ".join(" ".join(p.extract_text() for p in PdfReader(tmp_path / "pdf" / "report.pdf").pages).split())
    assert "Retest Overview" in pdf_text
    assert "New 1" in pdf_text and "Unchanged 1" in pdf_text and "Resolved 1" in pdf_text
    assert "Accepted / dismissed / suppressed 1" in pdf_text

    word_text = _docx_text(tmp_path / "docx" / "report.docx")
    assert "Retest Overview" in word_text and "Gone Issue (Critical)" in word_text


def test_group_findings_upgrades_vhost_label_in_existing_evidence_hosts():
    a = Finding(
        title="Header missing", severity="Low", description="desc", source_tool="zap",
        hosts=[Host(ip="192.0.2.1", hostname="a.test")],
        observations=[Observation(host="192.0.2.1", location="/a", source_tool="zap")],
        evidence=[Evidence(type="http-request", data="GET /a", hosts=["192.0.2.1"])],
    )
    b = Finding(
        title="Header missing", severity="Low", description="desc", source_tool="zap",
        hosts=[Host(ip="192.0.2.1", hostname="b.test")],
        observations=[Observation(host="192.0.2.1", location="/b", source_tool="zap")],
        evidence=[Evidence(type="http-request", data="GET /b", hosts=["192.0.2.1"])],
    )
    (grouped,) = group_findings_for_display([a, b])
    assert [ev.hosts for ev in grouped.evidence] == [["192.0.2.1 (a.test)"], ["192.0.2.1 (b.test)"]]


def test_triaged_findings_are_grouped_by_reason(tmp_path):
    def accepted(place: str, reason: str) -> Finding:
        return Finding(title="Header", severity="Info", description="d", source_tool="zap",
                       observations=[Observation(host="192.0.2.1", location=place, source_tool="zap")],
                       triage=Triage(status="accepted", reason=reason))
    items = [accepted(f"/{number}", "one") for number in range(5)] + [accepted("/x", "two")]
    grouped = group_findings_for_display(items)
    assert [(f.triage.reason, len(f.observations)) for f in grouped] == [("one", 5), ("two", 1)]
