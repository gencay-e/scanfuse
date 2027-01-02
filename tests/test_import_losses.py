"""Data that earlier versions dropped without a message."""
import json

import pytest

from scanfuse.engine import ScanfuseEngine
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.burp import BurpParser
from scanfuse.parsers.grype import GrypeParser
from scanfuse.parsers.nessus import NessusParser
from scanfuse.parsers.nmap import NmapParser
from scanfuse.parsers.nuclei import NucleiParser
from scanfuse.parsers.sarif import SarifParser
from scanfuse.parsers.semgrep import SemgrepParser
from scanfuse.parsers.trivy import TrivyParser
from scanfuse.utils import deduplicate_findings


def _write(tmp_path, data):
    path = tmp_path / "scan"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(path)


def test_nuclei_names_every_match_after_merging(tmp_path):
    base = {"template-id": "headers", "info": {"name": "Missing headers", "severity": "info"},
            "host": "a.example", "matched-at": "https://a.example/", "request": "GET /"}
    lines = [{**base, "matcher-name": "csp"}, {**base, "matcher-name": "hsts"},
             {**base, "extractor-name": "server", "extracted-results": ["nginx", "1.18.0"]}]
    findings = NucleiParser().parse(_write(tmp_path, "\n".join(map(json.dumps, lines))))
    (merged,) = deduplicate_findings(findings)
    assert [e.data for e in merged.evidence if e.type == "matcher"] == [
        "Matcher: csp", "Matcher: hsts", "Extractor: server\nExtracted: nginx, 1.18.0"]


VULN = {"VulnerabilityID": "CVE-2026-9", "PkgName": "openssl", "InstalledVersion": "1", "Severity": "CRITICAL"}


@pytest.mark.parametrize("key", ["Resources", "Findings"])
def test_trivy_kubernetes_reports_are_imported(tmp_path, key):
    report = {"ClusterName": "kind", key: [
        {"Namespace": "default", "Kind": "Deployment", "Name": "app",
         "Results": [{"Target": "nginx:1", "Vulnerabilities": [VULN]}]},
        {"Kind": "Node", "Name": "n1", "Results": [
            {"Target": "Node/n1", "Misconfigurations": [{"ID": "K1", "Title": "Kubelet", "Severity": "HIGH"}]}]},
    ]}
    findings = TrivyParser().parse(_write(tmp_path, report))
    assert [(f.title, f.severity, f.hosts[0].hostname) for f in findings] == [
        ("CVE-2026-9 in openssl", "Critical", "default/Deployment/app"), ("Kubelet", "High", "Node/n1")]


def test_trivy_kubernetes_scan_error_marks_the_report_incomplete(tmp_path):
    report = {"ClusterName": "kind", "Resources": [
        {"Kind": "Pod", "Name": "a", "Error": "image not found"},
        {"Kind": "Pod", "Name": "b", "Results": [{"Target": "x", "Vulnerabilities": [VULN]}]}]}
    with pytest.raises(PartialImportError, match="Pod/a: image not found") as error:
        TrivyParser().parse(_write(tmp_path, report))
    assert len(error.value.findings) == 1


def test_trivy_licenses_are_imported_and_crypto_findings_reported(tmp_path):
    result = {"Target": "OS Packages", "Licenses": [
        {"Severity": "HIGH", "Category": "restricted", "PkgName": "bash", "Name": "GPL-3.0"},
        {"Severity": "UNKNOWN", "FilePath": "/app/LICENSE", "Name": "Custom"}]}
    findings = TrivyParser().parse(_write(tmp_path, {"SchemaVersion": 2, "ArtifactName": "a:1", "Results": [result]}))
    assert [(f.title, f.severity) for f in findings] == [
        ("License GPL-3.0 in bash", "High"), ("License Custom in /app/LICENSE", "Info")]
    result["CryptoFindings"] = [{"x": 1}]
    with pytest.raises(PartialImportError, match="CryptoFindings"):
        TrivyParser().parse(_write(tmp_path, {"SchemaVersion": 2, "ArtifactName": "a:1", "Results": [result]}))


def _nessus(items):
    return ('<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm"><Report name="r"><ReportHost name="192.0.2.5">'
            f"{items}</ReportHost></Report></NessusClientData_v2>")


@pytest.mark.parametrize(("fields", "expected"), [
    ("<cvss_base_score>5.0</cvss_base_score><cvss_vector>V2</cvss_vector>"
     "<cvss3_base_score>9.8</cvss3_base_score><cvss3_vector>V3</cvss3_vector>", (9.8, "V3")),
    ("<cvss3_base_score>9.8</cvss3_base_score><cvss4_base_score>9.3</cvss4_base_score><cvss4_vector>V4</cvss4_vector>", (9.3, "V4")),
    ("<cvss_base_score>5.0</cvss_base_score><cvss3_base_score>x</cvss3_base_score>"
     "<cvss3_vector>V3</cvss3_vector>", (5.0, None)),
    ("<cvss_vector>V2</cvss_vector>", (None, "V2")),
])
def test_nessus_uses_the_newest_cvss_version(tmp_path, fields, expected):
    item = f'<ReportItem port="0" severity="3" pluginID="1" pluginName="P">{fields}</ReportItem>'
    (finding,) = NessusParser().parse(_write(tmp_path, _nessus(item)))
    assert (finding.cvss_score, finding.cvss_vector) == expected


def test_nessus_compliance_checks_stay_separate(tmp_path):
    items = "".join(
        '<ReportItem port="0" severity="3" pluginID="21157" pluginName="Unix Compliance Checks">'
        f"<cm:compliance-check-name>{name}</cm:compliance-check-name><cm:compliance-result>FAILED</cm:compliance-result>"
        "<cm:compliance-actual-value>yes</cm:compliance-actual-value><cm:compliance-solution>Fix it</cm:compliance-solution>"
        "</ReportItem>" for name in ("1.1 cramfs", "5.2 root login"))
    findings = deduplicate_findings(NessusParser().parse(_write(tmp_path, _nessus(items))))
    assert [(f.title, f.remediation, f.evidence[0].data) for f in findings] == [
        ("1.1 cramfs", "Fix it", "Result: FAILED\nActual value: yes"),
        ("5.2 root login", "Fix it", "Result: FAILED\nActual value: yes")]


@pytest.mark.parametrize("key", ["Resources", "Vulnerabilities", "Findings"])
def test_trivy_kubernetes_report_is_detected_without_schema_version(tmp_path, key):
    # Trivy leaves SchemaVersion out of Kubernetes reports (always 0, omitempty).
    report = {"ClusterName": "kind", key: [
        {"Kind": "Pod", "Name": "a", "Results": [{"Target": "x", "Vulnerabilities": [VULN]}]}]}
    engine = ScanfuseEngine(str(tmp_path / "out"))
    (finding,) = engine.process_file(_write(tmp_path, report), "auto")
    assert (finding.title, finding.hosts[0].hostname) == ("CVE-2026-9 in openssl", "Pod/a")


@pytest.mark.parametrize("as_array", [False, True])
def test_nuclei_results_that_did_not_match_are_no_findings(tmp_path, as_array):
    base = {"template-id": "t", "info": {"name": "T", "severity": "high"}, "host": "a", "matched-at": "a"}
    miss, hit = {**base, "matcher-status": False}, {**base, "matcher-status": True}

    def parse(items):
        return NucleiParser().parse(_write(tmp_path, items if as_array else "\n".join(map(json.dumps, items))))

    assert len(parse([miss, hit])) == 1
    assert parse([miss, miss]) == []
    assert NucleiParser().parse(_write(tmp_path, json.dumps(miss, indent=2))) == []


def test_nmap_scripts_of_the_whole_scan_become_findings(tmp_path):
    scan = ('<nmaprun><prescript><script id="broadcast-dhcp-discover" output="DHCP 10.0.0.1"/></prescript>'
            '<host><address addr="10.0.0.5" addrtype="ipv4"/></host>'
            '<postscript><script id="ssh-hostkey" output="same key on 2 hosts"/></postscript></nmaprun>')
    findings = NmapParser().parse(_write(tmp_path, scan))
    assert [(f.title, f.evidence[0].data) for f in findings] == [
        ("Pre-Scan Script: broadcast-dhcp-discover", "DHCP 10.0.0.1"),
        ("Post-Scan Script: ssh-hostkey", "same key on 2 hosts")]


def test_burp_keeps_the_proof_of_out_of_band_issues(tmp_path):
    scan = ('<issues><issue><name>SSRF</name><host ip="192.0.2.1">https://a.example</host><path>/</path>'
            "<severity>High</severity><issueDetailItems><issueDetailItem>Parameter &lt;b&gt;url&lt;/b&gt;</issueDetailItem></issueDetailItems>"
            "<collaboratorEvent><interactionType>DNS</interactionType><originIp>198.51.100.7</originIp>"
            '<requestResponse><request base64="true">R0VUIC8=</request></requestResponse></collaboratorEvent>'
            '<dynamicAnalysis><poc>&lt;script&gt;alert(1)&lt;/script&gt;</poc></dynamicAnalysis></issue></issues>')
    (finding,) = BurpParser().parse(_write(tmp_path, scan))
    assert [e.data for e in finding.evidence if e.type == "burp-details"] == [
        "issueDetailItems:\nissueDetailItem: Parameter url",
        "collaboratorEvent:\ninteractionType: DNS\noriginIp: 198.51.100.7\nrequest: GET /",
        "dynamicAnalysis:\npoc: <script>alert(1)</script>"]


def test_nikto_xml_with_niktoscans_root(tmp_path):
    scan = ('<!DOCTYPE niktoscans SYSTEM "docs/nikto.dtd"><niktoscans><niktoscan><scandetails targetip="192.0.2.1" '
            'targetport="80"><item id="1" method="GET"><description>Old server</description><uri>/</uri></item>'
            "</scandetails></niktoscan></niktoscans>")
    (finding,) = ScanfuseEngine(str(tmp_path / "out")).process_file(_write(tmp_path, scan), "auto")
    assert (finding.title, finding.hosts[0].ip) == ("Old server", "192.0.2.1")


def test_semgrep_partial_parsing_is_no_error_but_a_timeout_is(tmp_path):
    result = {"check_id": "r", "path": "a.py", "start": {"line": 1}, "extra": {"message": "M", "severity": "ERROR"}}
    partial = {"level": "warn", "type": ["PartialParsing", []], "message": "Syntax error at line a.py:3"}
    timeout = {"level": "warn", "type": "Timeout", "message": "Timeout in b.py"}
    parser = SemgrepParser()
    assert len(parser.parse(_write(tmp_path, {"results": [result], "errors": [{**partial, "path": "a.py"}]}))) == 1
    assert parser.notes[0].startswith("Semgrep read 1 file(s) only in part: a.py.")
    with pytest.raises(PartialImportError, match=r"1 error\(s\): Timeout in b.py"):
        SemgrepParser().parse(_write(tmp_path, {"results": [result], "errors": [partial, timeout]}))


def test_sarif_reads_ids_from_tags_and_rule_ids(tmp_path):
    rules = [{"id": "js/xss", "properties": {"tags": ["security", "external/cwe/cwe-079", "CVE-2021-44228"]}},
             {"id": "CVE-2005-2541 (containers)"}]
    results = [{"ruleId": rule["id"], "message": {"text": "m"}} for rule in rules]
    results[1]["properties"] = {"tags": ["CWE-22: Path traversal"]}
    report = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "T", "rules": rules}}, "results": results}]}
    findings = SarifParser().parse(_write(tmp_path, report))
    assert [f.identifiers for f in findings] == [
        ["js/xss", "CVE-2021-44228", "CWE-79"], ["CVE-2005-2541 (containers)", "CVE-2005-2541", "CWE-22"]]


def test_grype_keeps_every_package_path_after_merging(tmp_path):
    matches = [{"vulnerability": {"id": "CVE-2026-1", "severity": "High"},
                "artifact": {"name": "lodash", "version": "3.0", "locations": [{"path": path}]}} for path in ("/a", "/b")]
    (merged,) = deduplicate_findings(GrypeParser().parse(_write(tmp_path, {"matches": matches})))
    assert [e.data for e in merged.evidence] == ["lodash 3.0\nPath: /a", "lodash 3.0\nPath: /b"]


def test_nessus_keeps_every_cwe(tmp_path):
    item = '<ReportItem port="0" severity="3" pluginID="1" pluginName="P"><cwe>20</cwe><cwe>79</cwe></ReportItem>'
    (finding,) = NessusParser().parse(_write(tmp_path, _nessus(item)))
    assert finding.identifiers == ["nessus-plugin:1", "CWE-20", "CWE-79"]


def test_empty_file(tmp_path):
    path, engine = _write(tmp_path, "\n"), ScanfuseEngine(str(tmp_path / "out"))
    assert engine.process_file(path, "nuclei") == []
    with pytest.raises(ValueError, match="is empty"):
        engine.process_file(path, "auto")


@pytest.mark.parametrize("suffix", [".json", ".xml"])
def test_empty_non_jsonl_file_still_errors_under_auto(tmp_path, suffix):
    path = tmp_path / f"empty{suffix}"
    path.write_text(" \n ", encoding="utf-8")
    with pytest.raises(ValueError, match="is empty"):
        ScanfuseEngine(str(tmp_path / "out")).process_file(str(path), "auto")


def test_empty_jsonl_auto_detects_as_zero_nuclei_findings(tmp_path):
    from typer.testing import CliRunner

    from scanfuse.cli import app

    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [str(empty), "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["complete"] is True
    assert data["findings"] == []
    assert data["scope"]["scanner_families"] == ["nuclei"]
    assert any("empty .jsonl file" in note for note in data["notes"])


def test_jsonl_with_over_64k_leading_whitespace_before_data_is_not_auto_empty(tmp_path):
    path = tmp_path / "padded.jsonl"
    path.write_text(" " * 70_000 + '{"other": 1}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="is empty"):
        ScanfuseEngine(str(tmp_path / "out")).process_file(str(path), "auto")
