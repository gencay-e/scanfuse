"""Regression tests for the A-to-Z polish pass across reporters, pipeline, and parsers."""

import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pypdf
import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from scanfuse.baseline import compare_baseline, shifted
from scanfuse.cli import _expand_wildcards, app
from scanfuse.config import (
    apply_overrides,
    config_fingerprint,
    is_excluded,
    validate_config,
)
from scanfuse.html_report import render_report_fragment
from scanfuse.models import (
    Evidence,
    Finding,
    Host,
    Observation,
    PhysicalLocation,
    SourceRecord,
)
from scanfuse.parsers.base import cwe_id, html_to_text
from scanfuse.parsers.burp import BurpParser
from scanfuse.parsers.grype import GrypeParser
from scanfuse.parsers.nessus import NessusParser
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.nmap import NmapParser
from scanfuse.parsers.nuclei import NucleiParser, split_endpoint
from scanfuse.parsers.sarif import SarifParser
from scanfuse.parsers.semgrep import SemgrepParser
from scanfuse.parsers.testssl import TestsslParser
from scanfuse.parsers.zap import ZapParser
from scanfuse.publish import OutputExistsError, publish
from scanfuse.reporters.csv_report import csv_safe, export_csv
from scanfuse.reporters.markdown import md_escape, md_reference, md_text
from scanfuse.reporters.pdf import export_pdf
from scanfuse.reporters.sarif import export_sarif
from scanfuse.utils import _merge_group, deduplicate_findings

SCHEMA = json.loads(
    (Path(__file__).resolve().parent.parent / "schemas" / "report.schema.json").read_text(encoding="utf-8")
)
VALIDATOR = Draft202012Validator(SCHEMA)


# ---------------------------------------------------------------- CSV & publish


@pytest.mark.parametrize(("cell", "separator", "expected"), [
    ("foo,\n=1+1", ",", "foo,\n'=1+1"),
    ("foo,\r\n=1+1", ",", "foo,\r\n'=1+1"),
    ("foo;\n=1+1", ";", "foo;\n'=1+1"),
    ("foo;\r\n=1+1", ";", "foo;\r\n'=1+1"),
    ("foo\n\u200e=1+1", ",", "foo\n\u200e'=1+1"),
    ("foo\n\ufe661+1", ",", "foo\n'\ufe661+1"),
])
def test_csv_safe_neutralizes_formulas_after_separator_and_newline(cell, separator, expected):
    assert csv_safe(cell, separator) == expected


def test_csv_safe_tab_run_is_linear():
    start = time.monotonic()
    out = csv_safe("\t" * 50_000 + "a", ",")
    assert time.monotonic() - start < 1.0
    assert out.startswith("'\t")


def test_csv_other_reports_includes_distinct_source_title(tmp_path):
    finding = Finding(
        title="Merged Title", severity="High", description="d", source_tool="trivy, grype",
        sources=[
            SourceRecord(source_tool="trivy", title="Original Trivy Title", severity="High", description="d1"),
            SourceRecord(source_tool="grype", title="Merged Title", severity="Medium", description="d2"),
        ],
    )
    export_csv(tmp_path, [finding], None, replace=True, excel=False, baseline_comparison=None)
    content = (tmp_path / "report.csv").read_text(encoding="utf-8")
    assert "trivy | Original Trivy Title | High" in content
    assert (tmp_path / "report.csv.status.json").read_bytes().count(b"\r\n") == 0


def test_publish_rollback_only_touches_replaced_files(tmp_path, monkeypatch):
    def write_v1(staging: Path) -> list[str]:
        (staging / "a.txt").write_text("old-a", encoding="utf-8")
        (staging / "b.txt").write_text("old-b", encoding="utf-8")
        return ["a.txt", "b.txt"]

    publish(tmp_path, "test", write_v1, replace=False)

    real_replace = os.replace
    replaced_b_calls = 0

    def fail_on_second(src, dst):
        nonlocal replaced_b_calls
        if Path(dst).name == "b.txt":
            replaced_b_calls += 1
            raise PermissionError("locked by viewer")
        real_replace(src, dst)

    def write_v2(staging: Path) -> list[str]:
        (staging / "a.txt").write_text("new-a", encoding="utf-8")
        (staging / "b.txt").write_text("new-b", encoding="utf-8")
        return ["a.txt", "b.txt"]

    monkeypatch.setattr(os, "replace", fail_on_second)
    with pytest.raises(PermissionError, match="locked by viewer"):
        publish(tmp_path, "test", write_v2, replace=True)

    # b.txt was only attempted once (never retried during rollback).
    assert replaced_b_calls == 1
    assert (tmp_path / "a.txt").read_text(encoding="utf-8") == "old-a"
    assert (tmp_path / "b.txt").read_text(encoding="utf-8") == "old-b"


def test_publish_detects_broken_symlink_without_replace(tmp_path):
    link = tmp_path / "report.txt"
    try:
        os.symlink(tmp_path / "does-not-exist.txt", link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this system")

    def produce(staging: Path) -> list[str]:
        (staging / "report.txt").write_text("x", encoding="utf-8")
        return ["report.txt"]

    with pytest.raises(OutputExistsError):
        publish(tmp_path, "test", produce, replace=False)


# ---------------------------------------------------------------- Markdown, HTML, SARIF


def test_markdown_blocks_table_injection_and_obfuscated_schemes():
    escaped = md_escape("a | b\n---|---\nc | d")
    assert "<table" not in render_report_fragment(escaped)
    assert md_text("[click](java\tscript:alert(1))") == "[click]\\(java\tscript:alert(1))"
    assert md_text("[click](java\nscript:alert(1))") == "[click]\\(java\nscript:alert(1))"
    assert md_text("[click](\x01javascript:alert(1))") == "[click]\\(javascript:alert(1))"
    assert "[docs](https://a.test/x:1)" == md_text("[docs](https://a.test/x:1)")
    assert md_reference(" https://example.com") == "<https://example.com>"
    assert "&#126;" not in md_text("Use `~~~` inline")
    assert "&#126;" not in render_report_fragment(md_text("Use `~~~` inline"))
    assert md_escape("~~~ fence").startswith("&#126;")


def test_sarif_export_filters_help_uri_and_sets_driver_version(tmp_path):
    finding = Finding(
        title="XSS", severity="High", description="d", source_tool="zap",
        references=["javascript:alert(1)", "https://example.test/a\nb", "https://example.test/advisory"],
    )
    export_sarif(tmp_path, [finding], None, replace=True)
    data = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    driver = data["runs"][0]["tool"]["driver"]
    assert driver["version"]
    assert driver["rules"][0]["helpUri"] == "https://example.test/advisory"


# ---------------------------------------------------------------- Config, Merge, Baseline, CLI


def test_config_validation_and_matching_fixes():
    assert config_fingerprint(validate_config(None)) == config_fingerprint({})
    with pytest.raises(ValueError, match="must not be empty"):
        validate_config({"exclusions": [{"title": ""}]})
    with pytest.raises(ValueError, match="must not be empty"):
        validate_config({"exclusions": [{"host": "   "}]})

    f = Finding(
        title="SQL Injection [CWE-89]", severity="High", description="d", source_tool="zap",
        port="443", hosts=[Host(ip="192.0.2.1")],
        observations=[Observation(host="192.0.2.1", method="GET", location="/search?id=1 [id parameter]", source_tool="zap")],
    )
    assert is_excluded(f, validate_config({"exclusions": [{"location": "/search?id=1 [id parameter]"}]}))
    assert is_excluded(f, validate_config({"exclusions": [{"title": "SQL Injection [CWE-89]"}]}))
    assert is_excluded(f, validate_config({"exclusions": [{"port": "443/tcp"}]}))

    f_trivy = Finding(
        title="Secret", severity="High", description="d", source_tool="trivy",
        hosts=[Host(ip="local", hostname="filesystem")],
        observations=[Observation(host="filesystem", source_tool="trivy", physical_location=PhysicalLocation(uri="Dockerfile", start_line=4))],
    )
    assert is_excluded(f_trivy, validate_config({"exclusions": [{"location": "Dockerfile"}]}))
    assert apply_overrides([f], validate_config({"overrides": [{"port": "443/tcp", "severity": "Low"}]}))[0].severity == "Low"


def test_merge_packages_guards_non_package_findings_and_unifies_ghsa_cve():
    # Semgrep findings with "<id> in ..." must never be hijacked by --merge-packages.
    sa = Finding(
        title="CWE-79 in login", severity="High", description="d1", source_tool="semgrep",
        identifiers=["CWE-79", "CVE-2024-1111"], hosts=[Host(ip="local")],
        observations=[Observation(host="local", location="a.py:10", source_tool="semgrep",
                                  physical_location=PhysicalLocation(uri="a.py", start_line=10))],
    )
    sb = Finding(
        title="CWE-79 in login", severity="High", description="d2", source_tool="semgrep",
        identifiers=["CWE-79", "CVE-2024-2222"], hosts=[Host(ip="local")],
        observations=[Observation(host="local", location="a.py:10", source_tool="semgrep",
                                  physical_location=PhysicalLocation(uri="a.py", start_line=50))],
    )
    assert len(deduplicate_findings([sa, sb], packages=True)) == 2

    # Trivy (GHSA only) + Grype (GHSA + CVE) in same package should merge into one finding.
    trivy_f = Finding(
        title="GHSA-aaaa-bbbb-cccc in openssl", severity="High", description="Trivy text",
        source_tool="trivy", identifiers=["GHSA-aaaa-bbbb-cccc"], hosts=[Host(ip="unknown", hostname="app:1")],
    )
    trivy_f._package = "openssl"
    grype_f = Finding(
        title="CVE-2024-1234 in openssl", severity="Critical", description="Grype text",
        source_tool="grype", identifiers=["GHSA-aaaa-bbbb-cccc", "CVE-2024-1234"],
        hosts=[Host(ip="unknown", hostname="app:1")],
    )
    grype_f._package = "openssl"
    merged = deduplicate_findings([trivy_f, grype_f], packages=True)
    assert len(merged) == 1
    assert merged[0].title == "CVE-2024-1234 in openssl"
    assert merged[0].severity == "Critical"


def test_cvss_v4_conflict_detected_and_v32_not_emitted_as_schema_version():
    v4_a = Finding(
        title="X", severity="High", description="d", source_tool="trivy", cvss_score=9.3,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        hosts=[Host(ip="192.0.2.1")],
    )
    v4_b = Finding(
        title="X", severity="High", description="d", source_tool="grype", cvss_score=6.9,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
        hosts=[Host(ip="192.0.2.1")],
    )
    assert _merge_group([v4_a, v4_b]).cvss_merge_conflict is True

    v32_a = Finding(
        title="Y", severity="High", description="d", source_tool="trivy", cvss_score=7.5,
        cvss_vector="CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", hosts=[Host(ip="192.0.2.1")],
    )
    v32_b = v32_a.model_copy(update={"source_tool": "grype"})
    merged = _merge_group([v32_a, v32_b])
    assert merged.merge is not None and merged.merge.cvss is not None
    assert merged.merge.cvss.version is None


def test_baseline_large_bucket_shifted_hosts_and_merged_stable_ids(tmp_path):
    prev51 = [
        Finding(title="Shared", severity="High", description="d", source_tool="nessus",
                identifiers=[f"nessus-plugin:{i}"], hosts=[Host(ip="192.0.2.1")])
        for i in range(51)
    ]
    curr51 = [
        Finding(title="Shared", severity="High", description="d", source_tool="nessus",
                identifiers=[f"nessus-plugin:{i}", "CWE-79"], hosts=[Host(ip="192.0.2.1")])
        for i in range(51)
    ]
    base_json = tmp_path / "base.json"
    base_json.write_text(
        json.dumps({"schema_version": 2, "complete": True, "findings": [f.model_dump() for f in prev51]}),
        encoding="utf-8-sig",
    )
    resolved = compare_baseline(curr51, base_json)
    assert resolved == [] and all(f.status == "unchanged" for f in curr51)

    # Shifted package check respects hosts and case-insensitivity.
    r_pkg = Finding(
        title="GHSA-aaaa-bbbb-cccc in openssl", severity="High", description="d", source_tool="grype",
        identifiers=["GHSA-aaaa-bbbb-cccc"], hosts=[Host(ip="unknown", hostname="api:1")],
    )
    u_other_host = Finding(
        title="CVE-2024-1234 in openssl", severity="High", description="d", source_tool="grype",
        identifiers=["GHSA-aaaa-bbbb-cccc", "CVE-2024-1234"], hosts=[Host(ip="unknown", hostname="shop:1")],
    )
    u_same_host = u_other_host.model_copy(update={"hosts": [Host(ip="unknown", hostname="API:1")]})
    assert shifted([r_pkg], [u_other_host]) == []
    assert len(shifted([r_pkg], [u_same_host])) == 1

    # Shifted file check is case-insensitive on host.
    r_file = Finding(
        title="SQLi", severity="High", description="d", source_tool="semgrep",
        observations=[Observation(host="App.Test", location="a.py:10", source_tool="semgrep",
                                  physical_location=PhysicalLocation(uri="a.py", start_line=10))],
    )
    u_file = Finding(
        title="SQLi", severity="High", description="d", source_tool="semgrep",
        observations=[Observation(host="app.test", location="a.py:11", source_tool="semgrep",
                                  physical_location=PhysicalLocation(uri="a.py", start_line=11))],
    )
    assert len(shifted([r_file], [u_file])) == 1

    # Merged Trivy findings normalize DS002 vs DS-0002.
    old_t = Finding(
        title="Dockerfile rule", severity="Medium", description="d", source_tool="semgrep, trivy",
        identifiers=["trivy-id:DS002"], hosts=[Host(ip="local", hostname="app")],
        observations=[Observation(host="local", location="Dockerfile:1", source_tool="trivy",
                                  physical_location=PhysicalLocation(uri="Dockerfile", start_line=1))],
    )
    new_t = old_t.model_copy(update={"identifiers": ["trivy-id:DS-0002"]})
    b_t = tmp_path / "base_t.json"
    b_t.write_text(json.dumps({"schema_version": 2, "complete": True, "findings": [old_t.model_dump()]}), encoding="utf-8")
    assert compare_baseline([new_t], b_t) == [] and new_t.status == "unchanged"


def test_windows_expand_wildcards_skips_option_values_and_brackets(tmp_path, monkeypatch):
    (tmp_path / "scan1.xml").write_text("x", encoding="utf-8")
    (tmp_path / "scan[1].xml").write_text("x", encoding="utf-8")
    (tmp_path / "out1").mkdir()
    (tmp_path / "out2").mkdir()
    monkeypatch.chdir(tmp_path)
    assert _expand_wildcards(["--host=scan*", "scan1.xml"]) == ["--host=scan*", "scan1.xml"]
    assert _expand_wildcards(["-o", "out*", "scan1.xml"]) == ["-o", "out*", "scan1.xml"]
    assert _expand_wildcards(["scan[1].xml"]) == ["scan[1].xml"]
    assert _expand_wildcards(["scan[0-9].xml"]) == ["scan1.xml"]
    assert sorted(_expand_wildcards(["scan*.xml"])) == ["scan1.xml", "scan[1].xml"]


# ---------------------------------------------------------------- Parsers


def test_base_cwe_id_and_unpaired_script_tag():
    assert cwe_id("CWE-079") == "CWE-79"
    assert cwe_id("CWE-\u00b2") is None
    assert cwe_id("CWE-" + "9" * 5000) is None
    assert "Critical SQLi" in html_to_text("Found <script> tag. Critical SQLi on param id.")
    cleaned = html_to_text("<p>ok</p><script>bad()</script>")
    assert "ok" in cleaned and "bad()" not in cleaned
    start = time.monotonic()
    assert html_to_text("<script>" * 20_000 + "tail") == "tail"
    assert time.monotonic() - start < 0.5


def test_nikto_xml_namespace_and_csv_fixes(tmp_path):
    xml = tmp_path / "n.xml"
    xml.write_text(
        '<niktoscan xmlns="urn:nikto"><scandetails targetip="192.0.2.1" targetport="80">'
        '<item id="1"><description>Test</description></item></scandetails></niktoscan>',
        encoding="utf-8",
    )
    assert [f.title for f in NiktoParser().parse(str(xml))] == ["Test"]

    csv1 = tmp_path / "n1.csv"
    csv1.write_text('hostname,ip,port,id,method,uri,msg\nweb.test,192.0.2.1,80,1,GET,/,"Banner"\n', encoding="utf-8")
    f1 = NiktoParser().parse(str(csv1))[0]
    assert (f1.hosts[0].ip, f1.hosts[0].hostname) == ("192.0.2.1", "web.test")

    csv2 = tmp_path / "n2.csv"
    csv2.write_text(
        '"host","192.0.2.1","80","OSVDB-1","GET","/a","First"\n'
        '"app","192.0.2.2","80","OSVDB-2","GET","/b","Second"\n',
        encoding="utf-8",
    )
    f2 = NiktoParser().parse(str(csv2))
    assert [(f.title, f.hosts[0].ip, f.port) for f in f2] == [
        ("First", "192.0.2.1", "80/tcp"),
        ("Second", "192.0.2.2", "80/tcp"),
    ]

    csv3 = tmp_path / "n3.csv"
    csv3.write_text(
        '"Nikto - v2.5.0"\n'
        '"targethostname","targetip","targetport","id","method","uri","msg"\n'
        '"web.test","192.0.2.1","80","1","GET","/","Real"\n',
        encoding="utf-8",
    )
    assert [f.title for f in NiktoParser().parse(str(csv3))] == ["Real"]


def test_zap_burp_nessus_nmap_testssl_fixes(tmp_path):
    zap_xml = tmp_path / "z.xml"
    zap_xml.write_text(
        '<OWASPZAPReport><site host="[2001:db8::1]" port="443"><alerts><alertitem>'
        '<alert>Old ZAP</alert><riskcode> 3 </riskcode><reliability>0</reliability>'
        '<wascid>\u00b2</wascid><desc>d</desc><reference>https://a.test/?x=1&amp;amp;y=2</reference>'
        '</alertitem></alerts></site></OWASPZAPReport>',
        encoding="utf-8",
    )
    z = ZapParser().parse(str(zap_xml))[0]
    assert z.hosts[0].ip == "2001:db8::1" and z.severity == "Info"
    assert not any(ident.startswith("WASC-") for ident in z.identifiers)
    assert z.references == ["https://a.test/?x=1&y=2"]

    burp_xml = tmp_path / "b.xml"
    burp_xml.write_text(
        '<issues><issue><name>Test</name><severity>False Positive </severity>'
        '<host>https://192.0.2.9:8443</host><path>/login</path></issue></issues>',
        encoding="utf-8",
    )
    b = BurpParser().parse(str(burp_xml))[0]
    assert (b.hosts[0].ip, b.port, b.severity) == ("192.0.2.9", "8443/tcp", "Info")

    nessus_xml = tmp_path / "ns.xml"
    nessus_xml.write_text(
        '<NessusClientData_v2><Report name="r"><ReportHost name="h"><HostProperties>'
        '<tag name="host-ip">192.0.2.5</tag><tag name="host-fqdn">app.test</tag>'
        '<tag name="host-fqdn"></tag></HostProperties>'
        '<ReportItem pluginID="1" pluginName="P" severity="1" port="" protocol="tcp">'
        '<description>d</description></ReportItem></ReportHost></Report></NessusClientData_v2>',
        encoding="utf-8",
    )
    ns = NessusParser().parse(str(nessus_xml))[0]
    assert ns.hosts[0].hostname == "app.test" and ns.port is None

    nmap_xml = tmp_path / "nm.xml"
    nmap_xml.write_text(
        '<nmaprun><host timedout="true"><status state="up"/>'
        '<address addr="00:11:22:33:44:55" addrtype="mac"/>'
        '<address addr="192.0.2.7" addrtype="ipv4"/></host></nmaprun>',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"192\.0\.2\.7"):
        NmapParser().parse(str(nmap_xml))

    ts_json = tmp_path / "ts.json"
    ts_json.write_text(json.dumps({
        "scanResult": [{
            "targetHost": "web.test", "ip": "192.0.2.20", "port": "443",
            "vulnerabilities": [{"id": "heartbleed", "ip": "", "port": None, "severity": " HIGH "}],
        }]
    }), encoding="utf-8")
    ts = TestsslParser().parse(str(ts_json))[0]
    assert (ts.hosts[0].ip, ts.hosts[0].hostname, ts.port, ts.severity) == ("192.0.2.20", "web.test", "443", "High")


def test_grype_sarif_semgrep_nuclei_fixes(tmp_path):
    gr = tmp_path / "grype.json"
    gr.write_text(json.dumps({
        "matches": [{
            "vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High", "cvss": [], "cwes": ["CWE-020"], "urls": []},
            "relatedVulnerabilities": [{
                "id": "CVE-2024-1234", "description": "NVD description",
                "cvssData": [{"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}],
                "cwes": [{"cwe": "CWE-79"}], "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"],
            }],
            "artifact": {"name": "openssl", "version": "1.0", "purl": "pkg:apk/alpine/openssl@1.0"},
        }]
    }), encoding="utf-8")
    gf = GrypeParser().parse(str(gr))[0]
    assert gf.cvss_score == 9.8 and gf.cvss_vector is not None
    assert gf.description == "NVD description"
    assert "CWE-20" in gf.identifiers and "CWE-79" in gf.identifiers
    assert "https://nvd.nist.gov/vuln/detail/CVE-2024-1234" in gf.references

    sf = tmp_path / "s.sarif"
    sf.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL"}},
            "originalUriBaseIds": {"SRCROOT": {"uri": "C:/repo/"}},
            "results": [
                {"ruleId": "r1", "level": "error", "message": {"text": "Suppressed"}, "suppressions": [{"kind": "inSource"}]},
                {"ruleId": "r2", "level": "error", "message": {"text": "Active"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py", "uriBaseId": "SRCROOT"},
                                                     "region": {"startLine": 5}}}]},
            ],
        }],
    }), encoding="utf-8")
    sp = SarifParser()
    s_findings = sp.parse(str(sf))
    assert [f.triage.reason if f.triage else None for f in s_findings] == ["Suppressed in the source code.", None]
    s_findings = s_findings[1:]
    assert s_findings[0].observations[0].physical_location is not None
    assert s_findings[0].observations[0].physical_location.uri_base == "file:///C:/repo/"

    # Nuclei -stats-json is rejected, UDP port is kept, unicode port does not crash.
    nst = tmp_path / "stats.json"
    nst.write_text('{"duration":"0m5s","errors":"0","hosts":"1","matched":"2","percent":"14","requests":"10/20","rps":"102"}\n', encoding="utf-8")
    with pytest.raises(ValueError):
        NucleiParser().parse(str(nst))
    udp_json = tmp_path / "udp.jsonl"
    udp_json.write_text(json.dumps({
        "template-id": "dns-check", "info": {"name": "DNS", "severity": "info"},
        "host": "192.0.2.1", "port": "53/udp", "protocol": "udp",
    }) + "\n", encoding="utf-8")
    assert NucleiParser().parse(str(udp_json))[0].port == "53/udp"
    assert split_endpoint("example.com:\u00b2") == ("example.com:\u00b2", None, False)
    assert split_endpoint("example.com:8080/path") == ("example.com", 8080, False)

    # Semgrep marks is_ignored: true as suppressed and keeps the code snippet.
    sg = tmp_path / "sg.json"
    sg.write_text(json.dumps({
        "results": [
            {"check_id": "py.a", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
             "extra": {"message": "Ignored", "severity": "ERROR", "is_ignored": True}},
            {"check_id": "py.b", "path": "a.py", "start": {"line": 2}, "end": {"line": 2},
             "extra": {"message": "Kept", "severity": "ERROR", "lines": "eval(x)"}},
        ]
    }), encoding="utf-8")
    sgp = SemgrepParser()
    sg_findings = sgp.parse(str(sg))
    assert [(f.title, f.triage is not None) for f in sg_findings] == [("Ignored", True), ("Kept", False)]
    assert sg_findings[1].evidence[0].code == "eval(x)"


# ---------------------------------------------------------------- PDF & Notes across outputs


def test_pdf_fixes_section_sign_resolved_context_cvss_and_code_truncation(tmp_path):
    f = Finding(
        title="Check {\u00a7} rule", severity="High", description="Section {\u00a7} text",
        cvss_score=8.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        source_tool="tool-a, tool-b, tool-c, tool-d, tool-e, tool-f, tool-g",
        hosts=[Host(ip="192.0.2.1", hostname="app.test")],
        evidence=[Evidence(type="log", data="A" * 12_000, code="KEEP_ME_CODE_SNIPPET")],
    )
    resolved = [Finding(
        title="SQL Injection", severity="High", description="d", source_tool="zap", port="443/tcp",
        hosts=[Host(ip="192.0.2.1", hostname="app.test")],
        observations=[Observation(host="192.0.2.1", method="GET", location="/login", source_tool="zap")],
    )]
    with patch("scanfuse.reporters.pdf._unicode_font_path", return_value=None):
        export_pdf(tmp_path, [f], resolved=resolved, notes=["Skipped 1 suppressed finding."])
    text = "\n".join(p.extract_text() or "" for p in pypdf.PdfReader(str(tmp_path / "report.pdf")).pages)
    assert "{\u00a7}" in text
    assert "192.0.2.1 (app.test)" in text and "port 443/tcp" in text and "GET /login" in text
    assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" in text
    assert "KEEP_ME_CODE_SNIPPET" in text
    assert "Evidence shortened; see full text in Markdown/JSON report." in text
    assert "Skipped 1 suppressed finding." in text


def test_notes_written_to_json_and_markdown_and_match_schema(tmp_path):
    sg = tmp_path / "sg.json"
    sg.write_text(json.dumps({
        "results": [
            {"check_id": "py.a", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
             "extra": {"message": "Ignored", "severity": "ERROR", "is_ignored": True}},
            {"check_id": "py.b", "path": "a.py", "start": {"line": 2}, "end": {"line": 2},
             "extra": {"message": "Kept", "severity": "ERROR"}},
        ],
        "errors": [{"type": "PartialParsing", "path": "b.py", "level": "warn"}],
    }), encoding="utf-8")
    runner = CliRunner()
    jout = tmp_path / "json_out"
    res = runner.invoke(app, [str(sg), "--format-out", "json", "-o", str(jout)])
    assert res.exit_code == 0, res.output
    report = json.loads((jout / "report.json").read_text(encoding="utf-8"))
    assert list(VALIDATOR.iter_errors(report)) == []
    assert report["notes"] and "only in part: b.py" in report["notes"][0]

    mout = tmp_path / "md_out"
    res_md = runner.invoke(app, [str(sg), "-o", str(mout)])
    assert res_md.exit_code == 0, res_md.output
    assert "## Notes" in (mout / "index.md").read_text(encoding="utf-8")
    assert "only in part: b.py" in (mout / "report.html").read_text(encoding="utf-8")


# ---------------------------------------------------------------- Round-2 audit regressions


def test_csv_safe_overlapping_whitespace_controls_no_redos():
    for sample in (";" + "\x0b" * 40 + "X", "\n" + "\x85" * 40 + "X", "," + "\x1c" * 40 + "X"):
        start = time.monotonic()
        csv_safe(sample, ",")
        assert time.monotonic() - start < 0.2


def test_config_exact_question_mark_does_not_match_prefix_extension():
    f1 = Finding(
        title="XSS", severity="High", description="d", source_tool="zap",
        hosts=[Host(ip="192.0.2.1")],
        observations=[Observation(host="192.0.2.1", method="GET", location="/search?id=1", source_tool="zap")],
    )
    f10 = Finding(
        title="XSS", severity="High", description="d", source_tool="zap",
        hosts=[Host(ip="192.0.2.1")],
        observations=[Observation(host="192.0.2.1", method="GET", location="/search?id=10", source_tool="zap")],
    )
    cfg = validate_config({"exclusions": [{"location": "/search?id=1"}]})
    assert is_excluded(f1, cfg) is True
    assert is_excluded(f10, cfg) is False


def test_unify_package_titles_guards_distinct_cves_and_conflicts():
    t_ghsa = Finding(
        title="GHSA-1111-2222-3333 in openssl", severity="High", description="t", source_tool="trivy",
        identifiers=["GHSA-1111-2222-3333", "trivy-id:1"], hosts=[Host(ip="unknown", hostname="img:1")],
    )
    t_ghsa._package = "openssl"
    t_cve1 = Finding(
        title="CVE-2024-1111 in openssl", severity="High", description="g1", source_tool="grype",
        identifiers=["GHSA-1111-2222-3333", "CVE-2024-1111"], hosts=[Host(ip="unknown", hostname="img:1")],
    )
    t_cve1._package = "openssl"
    t_cve2 = Finding(
        title="CVE-2024-2222 in openssl", severity="High", description="g2", source_tool="grype",
        identifiers=["GHSA-1111-2222-3333", "CVE-2024-2222"], hosts=[Host(ip="unknown", hostname="img:1")],
    )
    t_cve2._package = "openssl"
    assert len(deduplicate_findings([t_ghsa, t_cve1, t_cve2], packages=True)) == 3

    # Order independence for package display casing.
    a = Finding(title="GHSA-1111-2222-3333 in OpenSSL", severity="High", description="a", source_tool="trivy",
                identifiers=["GHSA-1111-2222-3333"], hosts=[Host(ip="unknown", hostname="img:1")])
    a._package = "OpenSSL"
    b = Finding(title="CVE-2024-1111 in openssl", severity="High", description="b", source_tool="grype",
                identifiers=["GHSA-1111-2222-3333", "CVE-2024-1111"], hosts=[Host(ip="unknown", hostname="img:1")])
    b._package = "openssl"
    assert deduplicate_findings([a, b], packages=True)[0].title == deduplicate_findings([b, a], packages=True)[0].title

    # Conflicting same-tool IDs are not mutated.
    c1 = Finding(title="GHSA-1111-2222-3333 in pkg", severity="High", description="c1", source_tool="trivy",
                 identifiers=["GHSA-1111-2222-3333", "trivy-id:1"], hosts=[Host(ip="unknown", hostname="img:1")])
    c1._package = "pkg"
    c2 = Finding(title="CVE-2024-1111 in pkg", severity="High", description="c2", source_tool="trivy",
                 identifiers=["GHSA-1111-2222-3333", "CVE-2024-1111", "trivy-id:2"], hosts=[Host(ip="unknown", hostname="img:1")])
    c2._package = "pkg"
    res = deduplicate_findings([c1, c2], packages=True)
    assert len(res) == 2 and {f.title for f in res} == {"GHSA-1111-2222-3333 in pkg", "CVE-2024-1111 in pkg"}


def test_baseline_large_bucket_cpe_and_empty_ids(tmp_path):
    prev = [
        Finding(title="Open Port", severity="Info", description="d", source_tool="nmap", port="80/tcp",
                identifiers=[f"cpe:/a:x:y:{i}.0"], hosts=[Host(ip="192.0.2.1")])
        for i in range(51)
    ] + [
        Finding(title="Open Port", severity="Info", description="d", source_tool="nmap", port="80/tcp",
                identifiers=[], hosts=[Host(ip="192.0.2.1")]),
    ]
    curr = [
        Finding(title="Open Port", severity="Info", description="d", source_tool="nmap", port="80/tcp",
                identifiers=[f"cpe:/a:x:y:{i}.1"], hosts=[Host(ip="192.0.2.1")])
        for i in range(51)
    ] + [
        Finding(title="Open Port", severity="Info", description="d", source_tool="zap", port="80/tcp",
                identifiers=["zap-plugin:99"], hosts=[Host(ip="192.0.2.1")]),
    ]
    b = tmp_path / "base.json"
    b.write_text(json.dumps({"schema_version": 2, "complete": True, "findings": [f.model_dump() for f in prev]}), encoding="utf-8")
    resolved = compare_baseline(curr, b)
    assert resolved == [] and all(f.status == "unchanged" for f in curr)


def test_grype_related_preserves_cvss_major_version(tmp_path):
    gr = tmp_path / "g.json"
    gr.write_text(json.dumps({
        "matches": [{
            "vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High", "cvss": []},
            "relatedVulnerabilities": [
                {"id": "CVE-2024-1", "cvss": [{"version": "3.1", "metrics": {"baseScore": 9.8}}]},
                {"id": "CVE-2024-2", "cvss": [{"version": "2.0", "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "metrics": {"baseScore": 5.0}}]},
            ],
            "artifact": {"name": "openssl", "version": "1.0"},
        }]
    }), encoding="utf-8")
    assert GrypeParser().parse(str(gr))[0].cvss_score == 9.8


def test_nikto_round2_banner_header_whitespace_and_scandetails_host(tmp_path):
    csv_bh = tmp_path / "bh.csv"
    csv_bh.write_text(
        '"Nikto - v2.5.0"\n'
        '"targethostname","targetip","targetport","id","method","uri","msg"\n'
        '"web.test","192.0.2.1","80","","","","Apache/2.4"\n'
        '"targethostname","targetip","targetport","id","method","uri","msg"\n'
        '"web.test","192.0.2.1","80","https://ref.test/1","GET","/","Real"\n',
        encoding="utf-8",
    )
    findings = NiktoParser().parse(str(csv_bh))
    assert [f.title for f in findings] == ["Real"]
    assert "https://ref.test/1" in findings[0].references

    j_ws = tmp_path / "ws.json"
    j_ws.write_text(json.dumps({"vulnerabilities": [{"ip": "   ", "targetip": "192.0.2.5", "port": "   ", "targetport": "80", "msg": "ok"}]}), encoding="utf-8")
    f_ws = NiktoParser().parse(str(j_ws))[0]
    assert f_ws.hosts[0].ip == "192.0.2.5" and f_ws.port == "80/tcp"

    x_sd = tmp_path / "sd.xml"
    x_sd.write_text('<niktoscan><scandetails><host>192.0.2.9</host><item id="1"><description>Hit</description></item></scandetails></niktoscan>', encoding="utf-8")
    assert NiktoParser().parse(str(x_sd))[0].hosts[0].ip == "192.0.2.9"


def test_sarif_round2_suppression_status_and_bad_url_port(tmp_path):
    sf = tmp_path / "s2.sarif"
    sf.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "demo"}}, "results": [
            {"ruleId": "r1", "message": {"text": "Keep"}, "suppressions": [{"kind": "inSource", "status": False}],
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://app.test:99999/x"}}}]},
            {"ruleId": "r2", "message": {"text": "Zero"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://app.test:0/x"}}}]},
        ]}],
    }), encoding="utf-8")
    res = SarifParser().parse(str(sf))
    assert len(res) == 2
    assert res[0].hosts[0].ip == "app.test" and res[0].hosts[0].port is None and res[0].port is None
    assert res[1].hosts[0].ip == "app.test" and res[1].hosts[0].port is None and res[1].port is None


def test_pdf_nb_alias_handles_control_chars_inside_token(tmp_path):
    f = Finding(
        title="Token {__NB0\x00__} check", severity="High", description="Body {__NB0__}",
        source_tool="nmap", hosts=[Host(ip="192.0.2.1")],
    )
    with patch("scanfuse.reporters.pdf._unicode_font_path", return_value=None):
        export_pdf(tmp_path, [f])
    text = "\n".join(p.extract_text() or "" for p in pypdf.PdfReader(str(tmp_path / "report.pdf")).pages)
    assert "Token {__NB0__} check" in text and "Body {__NB0__}" in text


def test_sarif_suppression_under_review_or_rejected_stays_active(tmp_path):
    states = {"a": ["accepted"], "b": [None], "c": ["accepted", "rejected"], "d": ["underReview"], "e": []}
    sf = tmp_path / "s3.sarif"
    sf.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo"}}, "results": [
        {"ruleId": rule, "message": {"text": rule},
         "suppressions": [{"kind": "external", **({"status": s} if s else {})} for s in status]}
        for rule, status in states.items()
    ]}]}), encoding="utf-8")
    findings = SarifParser().parse(str(sf))
    assert [f.title for f in findings if f.triage is None] == ["c", "d", "e"]
    assert {f.triage.status for f in findings if f.triage} == {"suppressed"}
