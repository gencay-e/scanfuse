"""Merged findings say which rule merged them and where severity, CVSS and evidence come from."""
import json

from pypdf import PdfReader
from typer.testing import CliRunner

from scanfuse.cli import app

NESSUS = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="r">
<ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
<ReportItem port="0" protocol="tcp" severity="2" pluginID="900" pluginName="openssl: buffer overflow">
<description>Nessus text</description>
<cvss3_base_score>9.8</cvss3_base_score>
<cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>
<cve>CVE-2024-0001</cve>
<plugin_output>NESSUS-OUTPUT</plugin_output>
</ReportItem></ReportHost></Report></NessusClientData_v2>
"""

TRIVY = {
    "SchemaVersion": 2, "ArtifactName": "shop:1.0",
    "Results": [{"Target": "shop:1.0 (debian 12)", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.1",
        "Title": "openssl: buffer overflow", "Severity": "CRITICAL",
        "CVSS": {"nvd": {"V3Score": 6.1, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}},
    }]}],
}

RULE = ("same title (ignoring case and surrounding space), same identifiers without a tool prefix "
        "(CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, "
        "and no different ids of the same tool")


def _run(tmp_path, fmt: str):
    nessus = tmp_path / "scan.nessus"
    nessus.write_text(NESSUS, encoding="utf-8")
    trivy = tmp_path / "image.json"
    trivy.write_text(json.dumps(TRIVY), encoding="utf-8")
    out = tmp_path / fmt
    result = CliRunner().invoke(app, [str(nessus), str(trivy), "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == 0, result.output
    return out, nessus.name, trivy.name


def test_json_names_rule_and_origins(tmp_path):
    out, nessus, trivy = _run(tmp_path, "json")
    (finding,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert "input_file" not in finding
    assert finding["merge"] == {
        "rule": RULE,
        "key": {"title": "openssl: buffer overflow", "identifiers": ["CVE-2024-0001"], "port": None, "places": []},
        "merged": [{"source_tool": "nessus", "input_file": nessus}, {"source_tool": "trivy", "input_file": trivy}],
        "severity": {"source_tool": "trivy", "input_file": trivy, "value": "Critical"},
        "cvss": {"source_tool": "nessus", "input_file": nessus, "score": 9.8,
                 "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"},
    }
    assert [(ev["type"], ev["source"], ev["input_files"]) for ev in finding["evidence"]] == [
        ("plugin-output", "nessus", [nessus]),
        ("target", "trivy", [trivy]),
        ("package", "trivy", [trivy]),
    ]
    assert [(s["source_tool"], s["input_file"]) for s in finding["sources"]] == [("nessus", nessus), ("trivy", trivy)]


def test_unmerged_finding_has_input_file_and_no_merge(tmp_path):
    trivy = tmp_path / "image.json"
    trivy.write_text(json.dumps(TRIVY), encoding="utf-8")
    out = tmp_path / "json"
    result = CliRunner().invoke(app, [str(trivy), "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    (finding,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert finding["input_file"] == "image.json"
    assert "merge" not in finding
    # the report names the file, never the folder it was read from
    assert str(tmp_path) not in (out / "report.json").read_text(encoding="utf-8")


def _expected_lines(nessus: str, trivy: str) -> list[str]:
    return [
        f"Rule: {RULE}",
        'Matched on: title "openssl: buffer overflow"; identifiers CVE-2024-0001',
        f"Merged from: nessus ({nessus}), trivy ({trivy})",
        f"Severity: Critical from trivy ({trivy})",
        f"CVSS: 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (v3.1) from nessus ({nessus})",
        f"Evidence 1 (plugin-output): Source: nessus; Input: {nessus}",
        f"Evidence 2 (target): Source: trivy; Input: {trivy}",
        f"Evidence 3 (package): Source: trivy; Input: {trivy}",
    ]


def test_markdown_and_html_show_merge_explanation(tmp_path):
    out, nessus, trivy = _run(tmp_path, "markdown")
    detail = (out / "openssl-buffer-overflow.md").read_text(encoding="utf-8")
    section = detail.split("## Merge explanation\n", 1)[1].split("\n## ", 1)[0]
    lines = [line[2:].replace("\\", "") for line in section.strip().splitlines()]
    assert lines == _expected_lines(nessus, trivy)
    html_text = " ".join((out / "report.html").read_text(encoding="utf-8").split())
    assert "Merge explanation</h2>" in html_text
    assert f"Severity: Critical from trivy ({trivy})" in html_text


def test_pdf_shows_merge_explanation(tmp_path):
    out, nessus, trivy = _run(tmp_path, "pdf")
    text = " ".join(" ".join(page.extract_text() for page in PdfReader(out / "report.pdf").pages).split())
    assert "Merge explanation:" in text
    assert f"Severity: Critical from trivy ({trivy})" in text
    assert f"Evidence 1 (plugin-output): Source: nessus; Input: {nessus}" in text


def test_severity_override_is_named_as_origin(tmp_path):
    config = tmp_path / "rules.yaml"
    config.write_text("overrides:\n  - cve: CVE-2024-0001\n    severity: Low\n", encoding="utf-8")
    nessus = tmp_path / "scan.nessus"
    nessus.write_text(NESSUS, encoding="utf-8")
    trivy = tmp_path / "image.json"
    trivy.write_text(json.dumps(TRIVY), encoding="utf-8")
    out = tmp_path / "json"
    result = CliRunner().invoke(app, [str(nessus), str(trivy), "-c", str(config),
                                      "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    (finding,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert finding["severity"] == "Low"
    assert finding["merge"]["severity"] == {"source_tool": "configuration override", "value": "Low"}


def test_tied_severity_and_cvss_origin_do_not_depend_on_input_order(tmp_path):
    # The same Nessus finding in two files: severity and CVSS tie, so the origin is the first
    # input file by name, whichever order the files are given in.
    for name in ("b.nessus", "a.nessus"):
        (tmp_path / name).write_text(NESSUS, encoding="utf-8")
    origins = []
    for order in (["a.nessus", "b.nessus"], ["b.nessus", "a.nessus"]):
        out = tmp_path / "-".join(order)
        result = CliRunner().invoke(app, [*(str(tmp_path / name) for name in order), "--format-out", "json", "-o", str(out)])
        assert result.exit_code == 0, result.output
        (finding,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
        origins.append((finding["merge"]["severity"], finding["merge"]["cvss"]["input_file"]))
    assert origins == [({"source_tool": "nessus", "input_file": "a.nessus", "value": "Medium"}, "a.nessus")] * 2
