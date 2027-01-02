"""Regression tests for Pass 1 bug-hunt fixes."""

import json
import time
import zipfile
from io import BytesIO
from pathlib import Path

import docx
import pypdf
import pytest
from PIL import Image
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.i18n import localize_baseline_note
from scanfuse.models import Evidence, Finding, Host, Observation, SourceRecord
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.burp import BurpParser
from scanfuse.parsers.csv_input import CsvParser, detect_csv_format
from scanfuse.parsers.manual import ManualParser, _finding
from scanfuse.parsers.nessus import NessusParser
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.nmap import NmapParser
from scanfuse.parsers.nuclei import NucleiParser
from scanfuse.parsers.sarif import SarifParser
from scanfuse.parsers.testssl import TestsslParser
from scanfuse.parsers.zap import ZapParser
from scanfuse.reporters._presentation import group_findings_for_display
from scanfuse.reporters.csv_report import csv_safe
from scanfuse.reporters.docx import _clean as docx_clean
from scanfuse.reporters.docx import export_docx
from scanfuse.reporters.markdown import export_markdown
from scanfuse.reporters.pdf import export_pdf

# ------------------------------------------------------------------ empty / encoding contracts


def test_bom_only_empty_jsonl_detected_as_empty_nuclei(tmp_path: Path):
    path = tmp_path / "utf8.jsonl"
    path.write_bytes(b"\xef\xbb\xbf  \n")
    assert ScanfuseEngine._detect_format(str(path)) == "nuclei"
    assert ScanfuseEngine(str(tmp_path / "out")).process_file(str(path), "auto") == []


def test_invalid_utf8_json_still_rejected(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_bytes(b'{"version":"2.1.0","runs":[]}\xff')
    with pytest.raises(ValueError):
        SarifParser().parse(str(path))


# ------------------------------------------------------------------ csv_input

def test_csv_url_host_propagation_and_conflict(tmp_path: Path):
    only_url = tmp_path / "url.csv"
    only_url.write_text("Title,Severity,URL\nXSS,High,https://shop.test:8443/search?q=1\n", encoding="utf-8")
    (f,) = CsvParser().parse(str(only_url))
    assert [(h.ip, h.hostname, h.port) for h in f.hosts] == [("unknown", "shop.test", 8443)]
    assert f.port == "8443/tcp"
    assert len(ScanfuseEngine.filter_by_host([f], "shop.test")) == 1
    assert f.references == []

    conflict = tmp_path / "conflict.csv"
    conflict.write_text("Title,Severity,Host,Location\nSSRF,High,10.0.0.1,https://other.test:8443/admin\n",
                        encoding="utf-8")
    (fc,) = CsvParser().parse(str(conflict))
    assert {(h.ip, h.hostname) for h in fc.hosts} == {("10.0.0.1", None), ("unknown", "other.test")}
    assert fc.observations[0].host == "other.test"
    assert fc.references == []


def test_csv_ip_plus_host_and_host_port_and_ids(tmp_path: Path):
    path = tmp_path / "misc.csv"
    path.write_text(
        "Title,Severity,IP,Host,Identifiers,Location\n"
        "A,High,10.0.0.1,web.test,cwe-079,SSH banner\n"
        "B,Medium,,10.0.0.2:8080,cve-2025-1234,https://10.0.0.2:0/admin\n",
        encoding="utf-8",
    )
    a, b = CsvParser().parse(str(path))
    assert (a.hosts[0].ip, a.hosts[0].hostname) == ("10.0.0.1", "web.test")
    assert a.identifiers == ["CWE-79"]
    assert (a.observations[0].method, a.observations[0].location) == (None, "SSH banner")
    assert (b.hosts[0].ip, b.port) == ("10.0.0.2", "8080/tcp")
    assert b.identifiers == ["CVE-2025-1234"]
    assert b.observations[0].location == "/admin"


def test_csv_url_port_zero_and_huge_do_not_coerce_or_drop_path(tmp_path: Path):
    path = tmp_path / "ports.csv"
    path.write_text(
        "Title,Severity,Location\n"
        "Zero,Low,https://shop.test:0/admin\n"
        "Huge,Low,https://shop.test:99999/panel\n",
        encoding="utf-8",
    )
    zero, huge = CsvParser().parse(str(path))
    assert zero.port is None and zero.observations[0].location == "/admin"
    assert huge.port is None and huge.observations[0].host == "shop.test" and huge.observations[0].location == "/panel"


def test_csv_cvss_v30_v31_not_mixed(tmp_path: Path):
    path = tmp_path / "cvss.csv"
    path.write_text(
        "Title,Severity,CVSS v3.0 Base Score,CVSS v3.1 Vector\n"
        "Split,High,7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\n",
        encoding="utf-8",
    )
    (f,) = CsvParser().parse(str(path))
    assert (f.cvss_score, f.cvss_vector) == (7.5, None)


@pytest.mark.parametrize(("header", "expected"), [
    ("Titel;Pfad", "csv"),
    ("Title;Evidence", "csv"),
    ("Schwachstelle;Nachweis", "csv"),
    ("Title;CVSS v3.1 Base Score", "csv"),
    ("Summary,Other", None),
    ("targethostname,targetip,targetport,id,method,uri,msg", "nikto"),
    ("host,port,id,method,uri,msg", "nikto"),
])
def test_csv_auto_detect_headers(header: str, expected: str | None):
    assert detect_csv_format(f"{header}\nv1,v2\n") == expected


# ------------------------------------------------------------------ manual

def test_manual_port_zero_ipv6_method_and_alias_limit(tmp_path: Path):
    base = {"title": "T", "severity": "Low", "description": "D"}
    with pytest.raises(ValueError, match="invalid URL"):
        _finding({**base, "locations": ["https://example.com:0/login"]})
    with pytest.raises(ValueError, match="invalid URL"):
        _finding({**base, "locations": ["http://example.com:0/login"]})

    f = _finding({**base, "hosts": ["2001:db8::1"], "locations": ["https://[2001:db8::1]/a"]})
    assert len(f.hosts) == 1 and f.hosts[0].ip == "2001:db8::1"

    m = _finding({**base, "locations": ["SSH banner", "TLS 1.2", "POST /login"]})
    assert [(o.method, o.location) for o in m.observations] == [
        (None, "SSH banner"), (None, "TLS 1.2"), ("POST", "/login"),
    ]

    bomb = tmp_path / "alias.yaml"
    bomb.write_text(
        "findings:\n  - title: T\n    severity: Low\n    description: &d text\n    tags:\n"
        + "      - *d\n" * 205,
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="too many aliases"):
        ManualParser().parse(str(bomb))


# ------------------------------------------------------------------ nuclei

def test_nuclei_url_port_zero_does_not_emit_port_zero(tmp_path: Path):
    path = tmp_path / "n.jsonl"
    path.write_text(json.dumps({
        "template-id": "t", "info": {"name": "N", "severity": "low"},
        "matched-at": "https://example.com:0/a",
    }) + "\n", encoding="utf-8")
    (f,) = NucleiParser().parse(str(path))
    assert f.port is None and f.hosts[0].port is None


# ------------------------------------------------------------------ sarif

def test_sarif_roundtrip_respects_external_fields(tmp_path: Path):
    exported = tmp_path / "report.sarif"
    base_props = {
        "scanfuse-finding-version": 1, "status": None, "title": "T", "severity": "High",
        "cvss_score": None, "cvss_vector": None, "description": "d", "remediation": None,
        "hosts": [], "evidence": [], "source_tool": "demo", "slug": None, "identifiers": [],
        "references": [], "port": None, "observations": [], "sources": [], "tags": [],
        "cvss_merge_conflict": False,
    }
    exported.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "scanfuse"}},
        "results": [
            {"ruleId": "R1", "kind": "pass", "properties": {**base_props, "title": "Pass"}},
            {"ruleId": "R2", "baselineState": "absent", "properties": {**base_props, "title": "Gone"}},
            {"ruleId": "R3", "suppressions": [{"kind": "external", "status": "accepted", "justification": "ok"}],
             "properties": {**base_props, "title": "Sup"}},
            {"ruleId": "R4", "suppressions": [{"kind": "external", "status": "rejected", "justification": "no"}],
             "properties": {**base_props, "title": "Rej", "triage": {"status": "accepted", "reason": "old"}}},
            {"ruleId": "R5", "suppressions": [],
             "properties": {**base_props, "title": "Cleared", "triage": {"status": "accepted", "reason": "old"}}},
        ],
    }]}), encoding="utf-8")
    findings = {f.title: f for f in SarifParser().parse(str(exported))}
    assert "Pass" not in findings
    assert findings["Gone"].status == "resolved"
    assert findings["Sup"].triage is not None and findings["Sup"].triage.status == "suppressed"
    assert findings["Rej"].triage is None
    assert findings["Cleared"].triage is None


def test_sarif_description_only_uri_base_and_cvss_mismatch(tmp_path: Path):
    path = tmp_path / "s.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "demo", "rules": [{
            "id": "R1", "properties": {"security-severity": "9.8"},
        }]}},
        "originalUriBaseIds": {"SRCROOT": {"description": {"text": "Repo root"}}},
        "results": [{
            "ruleId": "R1", "message": {"text": "m"},
            "properties": {"cvss": {"baseScore": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "a.py", "uriBaseId": "SRCROOT"},
                "region": {"startLine": 1},
            }}],
        }],
    }]}), encoding="utf-8")
    (f,) = SarifParser().parse(str(path))
    assert (f.cvss_score, f.cvss_vector) == (9.8, None)
    assert f.observations[0].location == "SRCROOT:a.py:1"


# ------------------------------------------------------------------ nikto

def test_nikto_cross_alias_hostname_dedup_csv_banner_and_autodetect(tmp_path: Path):
    nested = tmp_path / "nested.json"
    nested.write_text(json.dumps({
        "ip": "10.0.0.1", "port": "80", "host": "a.test",
        "vulnerabilities": [{"targetip": "10.0.0.2", "targetport": "443", "id": "1", "msg": "x"}],
    }), encoding="utf-8")
    (fn,) = NiktoParser().parse(str(nested))
    assert (fn.hosts[0].ip, fn.hosts[0].hostname, fn.port) == ("10.0.0.2", "a.test", "443/tcp")

    dict_details = tmp_path / "details.json"
    dict_details.write_text(json.dumps({"host": "10.0.0.1", "scanDetails": {"vulnerabilities": []}}), encoding="utf-8")
    assert ScanfuseEngine._detect_format(str(dict_details)) == "nikto"

    arr_items = tmp_path / "items.json"
    arr_items.write_text(json.dumps([{"targetip": "10.0.0.1", "items": []}]), encoding="utf-8")
    assert ScanfuseEngine._detect_format(str(arr_items)) == "nikto"

    csv7 = tmp_path / "header7.csv"
    csv7.write_text(
        '"targethostname","targetip","targetport","id","method","uri","msg"\n'
        '"web.test","10.0.0.1","80","","","","Apache/2.4.50"\n'
        '"web.test","10.0.0.1","80","1","GET","/","Header missing"\n',
        encoding="utf-8",
    )
    assert ScanfuseEngine._detect_format(str(csv7)) == "nikto"
    findings = NiktoParser().parse(str(csv7))
    assert [f.title for f in findings] == ["Header missing"]

    multiline = tmp_path / "multi.csv"
    multiline.write_text(
        '"Nikto - v2.6.0"\n'
        '"web.test","10.0.0.1","80","1","GET","/","line1 \\"\nline2"\n',
        encoding="utf-8",
    )
    (fm,) = NiktoParser().parse(str(multiline))
    assert 'line1 "\nline2' == fm.title


# ------------------------------------------------------------------ nessus / nmap / burp / zap / testssl

def test_nessus_csv_cvss_dual_stack_ipv6_and_xml_ns(tmp_path: Path):
    csv_path = tmp_path / "n.csv"
    csv_path.write_text(
        "Plugin ID,Name,Risk,Asset IPv4,Asset IPv6,CVSS v3.0 Base Score,CVSS v3.1 Vector\n"
        "10,Dual,High,192.0.2.1,[2001:db8::1],7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\n",
        encoding="utf-8",
    )
    (f,) = NessusParser().parse(str(csv_path))
    assert [h.ip for h in f.hosts] == ["192.0.2.1", "2001:db8::1"]
    assert (f.cvss_score, f.cvss_vector) == (7.5, None)

    xml_path = tmp_path / "ns.nessus"
    xml_path.write_text('<x:NessusClientData_v2 xmlns:x="urn:test"/>', encoding="utf-8")
    assert ScanfuseEngine._detect_format(str(xml_path)) == "nessus"
    assert NessusParser().parse(str(xml_path)) == []


def test_nmap_empty_first_address_timeout_and_ns(tmp_path: Path):
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(
        '<nmaprun><host timedout="true"><status state="up"/>'
        '<address addrtype="ipv4"/><address addrtype="ipv6" addr="2001:db8::1"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>'
        '</host><finished exit="error" errormsg="boom"/></nmaprun>',
        encoding="utf-8",
    )
    with pytest.raises(PartialImportError) as exc:
        NmapParser().parse(str(xml_path))
    assert exc.value.findings[0].hosts[0].ip == "2001:db8::1"
    assert "boom" in str(exc.value) and "timeout" in str(exc.value)

    ns = tmp_path / "ns.xml"
    ns.write_text('<x:nmaprun xmlns:x="urn:test"/>', encoding="utf-8")
    assert NmapParser().parse(str(ns)) == []


def test_burp_zap_port_hostname_ns_and_stopped(tmp_path: Path):
    burp = tmp_path / "burp.xml"
    burp.write_text(
        '<issues><issue><name>XSS</name><severity>High</severity>'
        '<host ip="192.0.2.1">https://192.0.2.1:0</host></issue></issues>',
        encoding="utf-8",
    )
    (fb,) = BurpParser().parse(str(burp))
    assert fb.port is None

    early_bad = tmp_path / "early_bad.xml"
    early_bad.write_text("<OWASPZAPReport><broken", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid XML"):
        ZapParser().parse(str(early_bad))

    zap = tmp_path / "zap.xml"
    zap.write_text(
        '<OWASPZAPReport><stoppingInsight><reason>quota hit</reason></stoppingInsight>'
        '<site host="192.0.2.1" port="99999"><alerts><alertitem><name>A</name><riskcode>2</riskcode>'
        '</alertitem></alerts></site><broken',
        encoding="utf-8",
    )
    with pytest.raises(PartialImportError) as exc:
        ZapParser().parse(str(zap))
    assert exc.value.findings[0].port is None
    assert "quota hit" in str(exc.value)

    for fname, tag, parser in [
        ("b_ns.xml", "issues", BurpParser),
        ("z_ns.xml", "OWASPZAPReport", ZapParser),
    ]:
        p = tmp_path / fname
        p.write_text(f'<x:{tag} xmlns:x="urn:test"/>', encoding="utf-8")
        assert parser().parse(str(p)) == []


def test_testssl_pretty_metadata_url_ip_and_port_proto(tmp_path: Path):
    path = tmp_path / "pretty.json"
    path.write_text(json.dumps({"scanResult": [{
        "targetHost": "https://example.test:8443", "ip": "192.0.2.1",
        "aliases": ["www.example.test"],
        "protocols": [{"id": "TLS1", "severity": "LOW", "finding": "offered", "port": "8443/TCP "}],
    }]}), encoding="utf-8")
    (f,) = TestsslParser().parse(str(path))
    assert (f.hosts[0].ip, f.hosts[0].hostname, f.port) == ("192.0.2.1", "example.test", "8443/tcp")


# ------------------------------------------------------------------ cli

def test_cli_empty_scan_with_broken_logo_writes_incomplete_report(tmp_path: Path):
    empty = tmp_path / "empty.sarif"
    empty.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo"}}, "results": []}]}),
                     encoding="utf-8")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(json.dumps({"report": {"logo": "missing.png"}}), encoding="utf-8")
    out = tmp_path / "out"
    res = CliRunner().invoke(app, [str(empty), "-c", str(cfg), "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 1
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["complete"] is False and "report.logo" in data["errors"][0]["message"]


# ------------------------------------------------------------------ reporters & i18n

@pytest.mark.parametrize("text", [
    "a;\u208c1+1", "a\n\u208c1+1", "a;\u2a751+1", "a;\u2a761+1", "a;\ufb291+1",
    "a;\u2061=1+1", "a\n\u061c=1+1",
])
def test_csv_safe_neutralizes_nfkc_and_cf_inner_formulas(text: str):
    assert "'" in csv_safe(text, ",")


@pytest.mark.parametrize("text", ["a;\x0c=1+1", "a;\u2028=1+1"])
def test_csv_safe_does_not_skip_unicode_line_breaks_after_separator(text: str):
    assert "'" in csv_safe(text, ";")


def test_csv_safe_leading_ctrl_and_linear_tabs():
    assert csv_safe("\x1c=1234").startswith("'")
    start = time.monotonic()
    out = csv_safe("\t" * 50_000 + "a", ",")
    assert time.monotonic() - start < 1.0
    assert out == "'" + "\t" * 50_000 + "a"


def test_docx_clean_surrogates_sources_and_thin_logo(tmp_path: Path):
    assert docx_clean("ok\ud800end") == "okend"

    logo = BytesIO()
    Image.new("RGB", (5000, 1), "navy").save(logo, "PNG")
    from scanfuse.config import ReportInfo

    finding = Finding(
        title="Merged", severity="High", description="Main desc", remediation="Main rem",
        source_tool="zap, nuclei",
        sources=[
            SourceRecord(source_tool="zap", title="Merged", severity="High",
                         description="Main rem", remediation="Alt rem"),
        ],
    )
    export_docx(tmp_path, [finding], info=ReportInfo(title="R", logo=logo.getvalue(), logo_type="png"), replace=True)
    doc = docx.Document(str(tmp_path / "report.docx"))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Description: Main rem" in text
    assert "Remediation: Alt rem" in text
    with zipfile.ZipFile(tmp_path / "report.docx") as archive:
        assert any(name.startswith("word/media/") for name in archive.namelist())


def test_pdf_nb_alias_avoids_source_and_evidence_hosts(tmp_path: Path):
    finding = Finding(
        title="T", severity="Low", description="d", source_tool="zap",
        hosts=[Host(ip="192.0.2.1")],
        sources=[SourceRecord(source_tool="zap", title="T", severity="Low", description="d",
                              hosts=[Host(ip="unknown", hostname="{__NB0__}")])],
        evidence=[Evidence(type="ev", data="x", hosts=["{__NB0__}"])],
    )
    export_pdf(tmp_path / "pdf", [finding], replace=True)
    text = pypdf.PdfReader(str(tmp_path / "pdf/report.pdf")).pages[1].extract_text()
    assert "{__NB0__}" in text


def test_presentation_preserves_sources_and_vhost_ev():
    unmerged = Finding(
        title="Same", severity="Low", description="d", source_tool="zap", input_file="scan1.xml",
        hosts=[Host(ip="unknown", hostname="a.test")],
        observations=[Observation(host="a.test", location="/1", source_tool="zap")],
        evidence=[Evidence(type="e", data="same")],
    )
    merged = Finding(
        title="Same", severity="Low", description="d", source_tool="zap",
        hosts=[Host(ip="10.0.0.1", hostname="a.test")],
        observations=[Observation(host="10.0.0.1", location="/2", source_tool="zap")],
        sources=[SourceRecord(source_tool="zap", title="Same", severity="Low", description="d", input_file="scan2.xml")],
        evidence=[Evidence(type="e", data="same", hosts=["10.0.0.1 (a.test)"])],
    )
    other_vhost = Finding(
        title="Same", severity="Low", description="d", source_tool="zap", input_file="scan3.xml",
        hosts=[Host(ip="10.0.0.1", hostname="b.test")],
        observations=[Observation(host="10.0.0.1", location="/3", source_tool="zap")],
    )
    (grouped,) = group_findings_for_display([unmerged, merged, other_vhost])
    assert {s.input_file for s in grouped.sources} == {"scan1.xml", "scan2.xml", "scan3.xml"}
    assert grouped.evidence[0].hosts == ["10.0.0.1 (a.test)"]


def test_markdown_renders_source_cvss_vector_without_score(tmp_path: Path):
    finding = Finding(
        title="T", severity="High", description="d", source_tool="zap",
        sources=[SourceRecord(source_tool="zap", title="T", severity="High", description="d",
                              cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")],
    )
    export_markdown(
        tmp_path / "md", [finding], [], True, template_dir=None, resolved=[],
        baseline_comparison=None, render_html=lambda *_: "<html/>",
    )
    content = (tmp_path / "md/t.md").read_text(encoding="utf-8")
    assert "CVSS Vector" in content and "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" in content


def test_i18n_localize_baseline_note_severity_and_semicolon_host():
    note = (
        "Scope mismatch: --host (baseline: 10.0.0.1; 10.0.0.2, this run: none); "
        "--min-severity (baseline: Low, this run: High). "
        "Findings outside the scope shared by both runs get no new or resolved status. "
        "2 finding(s) of the baseline still exist, but are now below --min-severity High and are not listed."
    )
    de = localize_baseline_note(note, "de")
    assert "--host (Baseline: 10.0.0.1; 10.0.0.2, dieser Lauf: keine)" in de
    assert "--min-severity (Baseline: Niedrig, dieser Lauf: Hoch)" in de
    assert "unter --min-severity Hoch" in de


# ------------------------------------------------------------------ Pass 2 regressions

def test_namespaced_xml_preserves_findings_compliance_and_abort_markers(tmp_path: Path):
    nmap_xml = tmp_path / "nmap_ns.xml"
    nmap_xml.write_text(
        '<nmaprun xmlns="urn:n"><host><status state="up"/>'
        '<address addrtype="ipv4" addr="192.0.2.1"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports>'
        '</host><finished exit="error" errormsg="aborted"/></nmaprun>',
        encoding="utf-8",
    )
    with pytest.raises(PartialImportError) as exc:
        NmapParser().parse(str(nmap_xml))
    assert len(exc.value.findings) == 1 and "aborted" in str(exc.value)

    burp_xml = tmp_path / "burp_ns.xml"
    burp_xml.write_text(
        '<x:issues xmlns:x="urn:b"><x:issue><x:name>SQLi</x:name><x:severity>High</x:severity>'
        '<x:host ip="192.0.2.2">https://app.test</x:host></x:issue></x:issues>',
        encoding="utf-8",
    )
    assert [f.title for f in BurpParser().parse(str(burp_xml))] == ["SQLi"]

    zap_xml = tmp_path / "zap_ns.xml"
    zap_xml.write_text(
        '<OWASPZAPReport xmlns="urn:z"><stoppingInsight><reason>stopped</reason></stoppingInsight>'
        '<site host="192.0.2.3" port="443"><alerts><alertitem><name>XSS</name><riskcode>3</riskcode>'
        '</alertitem></alerts></site></OWASPZAPReport>',
        encoding="utf-8",
    )
    with pytest.raises(PartialImportError) as exc:
        ZapParser().parse(str(zap_xml))
    assert [f.title for f in exc.value.findings] == ["XSS"] and "stopped" in str(exc.value)

    nessus_xml = tmp_path / "nessus_ns.nessus"
    nessus_xml.write_text(
        '<n:NessusClientData_v2 xmlns:n="urn:nessus" xmlns:cm="http://www.nessus.org/cm">'
        '<n:Report name="r"><n:ReportHost name="192.0.2.4">'
        '<n:ReportItem pluginID="1" pluginName="Compliance" port="0" protocol="tcp" severity="2">'
        '<cm:compliance-result>PASSED</cm:compliance-result></n:ReportItem>'
        '<n:ReportItem pluginID="2" pluginName="Open" port="443" protocol="tcp" severity="3">'
        '<cm:compliance-result>FAILED</cm:compliance-result></n:ReportItem>'
        '</n:ReportHost></n:Report></n:NessusClientData_v2>',
        encoding="utf-8",
    )
    findings = NessusParser().parse(str(nessus_xml))
    assert [f.title for f in findings] == ["Open"]


def test_nikto_csv_backslash_blank_unquoted_merge_target_and_banner_host(tmp_path: Path):
    blank = tmp_path / "blank.csv"
    blank.write_text(
        '"Nikto - v2.6.0"\n'
        '"web.test","10.0.0.1","80","1","GET","/","C:\\"\n'
        '\n'
        '"web.test","10.0.0.1","80","2","GET","/b","next"\n',
        encoding="utf-8",
    )
    assert [f.title for f in NiktoParser().parse(str(blank))] == ["C:\\", "next"]

    unquoted = tmp_path / "unquoted.csv"
    unquoted.write_text(
        '"Nikto - v2.6.0"\n'
        '"web.test","10.0.0.1","80","1","GET","/","C:\\"\n'
        'web.test,10.0.0.1,80,2,GET,/b,next\n',
        encoding="utf-8",
    )
    assert [f.title for f in NiktoParser().parse(str(unquoted))] == ["C:\\", "next"]

    nested = tmp_path / "ws.json"
    nested.write_text(json.dumps([
        {"ip": "10.0.0.1", "port": "80", "vulnerabilities": [{"targetport": "   ", "targetip": False, "id": "1", "msg": "keep"}]},
        {"host": "10.0.0.1", "vulnerabilities": [{"targetip": "10.0.0.2", "id": "2", "msg": "swap"}]},
    ]), encoding="utf-8")
    keep, swap = NiktoParser().parse(str(nested))
    assert (keep.hosts[0].ip, keep.port) == ("10.0.0.1", "80/tcp")
    assert (swap.hosts[0].ip, swap.hosts[0].hostname) == ("10.0.0.2", None)

    banner_host = tmp_path / "banner_host.csv"
    banner_host.write_text(
        '"Nikto - v2.6.0"\n'
        '"host","ip","port","id","method","uri","msg"\n'
        '"web.test","","80","","","","Apache/2.4"\n'
        '"web.test","10.0.0.1","80","1","GET","/","Real"\n',
        encoding="utf-8",
    )
    assert [f.title for f in NiktoParser().parse(str(banner_host))] == ["Real"]


def test_merge_packages_with_triage_and_exclusions_baseline(tmp_path: Path):
    def write_pair(prefix: str, include_trivy: bool = True, include_grype: bool = True) -> list[str]:
        paths: list[str] = []
        if include_trivy:
            trivy = tmp_path / f"{prefix}-trivy.json"
            trivy.write_text(json.dumps({
                "SchemaVersion": 2, "ArtifactName": "app:1",
                "Results": [{"Target": "app:1", "Vulnerabilities": [{
                    "VulnerabilityID": "GHSA-jfh8-c2jp-5v3q", "PkgName": "log4j-core", "Severity": "CRITICAL",
                    "PkgIdentifier": {"PURL": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                }]}],
            }), encoding="utf-8")
            paths.append(str(trivy))
        if include_grype:
            grype = tmp_path / f"{prefix}-grype.json"
            grype.write_text(json.dumps({
                "source": {"type": "image", "target": {"userInput": "app:1"}},
                "matches": [{
                    "vulnerability": {"id": "GHSA-jfh8-c2jp-5v3q", "severity": "Critical"},
                    "relatedVulnerabilities": [{"id": "CVE-2021-44228"}],
                    "artifact": {"name": "log4j-core", "version": "2.14.1", "type": "java-archive",
                                 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                }],
            }), encoding="utf-8")
            paths.append(str(grype))
        return paths

    base = tmp_path / "base"
    res = CliRunner().invoke(app, [*write_pair("b"), "--merge-packages", "--format-out", "json", "-o", str(base)])
    assert res.exit_code == 0, res.output
    cfg_triage = tmp_path / "triage.yaml"
    cfg_triage.write_text(json.dumps({"triage": [
        {"title": "CVE-2021-44228 in org.apache.logging.log4j:log4j-core", "status": "accepted", "reason": "wait"},
    ]}), encoding="utf-8")
    out_triage = tmp_path / "out-triage"
    res = CliRunner().invoke(app, [
        *write_pair("r1"), "--merge-packages", "-c", str(cfg_triage),
        "--baseline", str(base / "report.json"), "--format-out", "json", "-o", str(out_triage),
    ])
    assert res.exit_code == 0, res.output
    data = json.loads((out_triage / "report.json").read_text(encoding="utf-8"))
    assert data["findings"] == [] and data["resolved"] == []
    assert data["triaged"][0]["title"] == "CVE-2021-44228 in org.apache.logging.log4j:log4j-core"

    scopeless_base = tmp_path / "scopeless_base.json"
    base_data = json.loads((base / "report.json").read_text(encoding="utf-8"))
    base_data.pop("scope", None)
    scopeless_base.write_text(json.dumps(base_data), encoding="utf-8")

    cfg_excl = tmp_path / "excl.yaml"
    cfg_excl.write_text(json.dumps({"exclusions": [
        {"title": "CVE-2021-44228 in org.apache.logging.log4j:log4j-core"},
    ]}), encoding="utf-8")
    out_excl = tmp_path / "out-excl"
    res = CliRunner().invoke(app, [
        *write_pair("re"), "--merge-packages", "-c", str(cfg_excl),
        "--baseline", str(scopeless_base), "--format-out", "json", "-o", str(out_excl),
    ])
    assert res.exit_code == 0, res.output
    excl_data = json.loads((out_excl / "report.json").read_text(encoding="utf-8"))
    assert excl_data["findings"] == [] and excl_data["resolved"] == []

    empty_trivy = tmp_path / "empty-trivy.json"
    empty_trivy.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "app:1", "Results": []}), encoding="utf-8")
    empty_grype = tmp_path / "empty-grype.json"
    empty_grype.write_text(json.dumps({"source": {"type": "image", "target": {"userInput": "app:1"}}, "matches": []}), encoding="utf-8")
    out_resolved = tmp_path / "out-resolved"
    res = CliRunner().invoke(app, [
        str(empty_trivy), str(empty_grype), "--merge-packages",
        "--baseline", str(scopeless_base), "--format-out", "json", "-o", str(out_resolved),
    ])
    assert res.exit_code == 0, res.output
    assert len(json.loads((out_resolved / "report.json").read_text(encoding="utf-8"))["resolved"]) == 1

    cfg_excl_grype = tmp_path / "excl-grype.yaml"
    cfg_excl_grype.write_text(json.dumps({"exclusions": [{"source_tool": "grype"}]}), encoding="utf-8")
    out_excl_grype = tmp_path / "out-excl-grype"
    res = CliRunner().invoke(app, [
        *write_pair("re2"), "--merge-packages", "-c", str(cfg_excl_grype),
        "--format-out", "json", "-o", str(out_excl_grype),
    ])
    assert res.exit_code == 0, res.output
    surviving = json.loads((out_excl_grype / "report.json").read_text(encoding="utf-8"))["findings"]
    assert [f["title"] for f in surviving] == ["GHSA-jfh8-c2jp-5v3q in org.apache.logging.log4j:log4j-core"]


def test_manual_multiline_method_and_csv_edge_cases(tmp_path: Path):
    m = _finding({"title": "T", "severity": "Low", "description": "d",
                  "locations": ["POST /api/login\n(param: user)"]})
    assert m.observations[0].method == "POST"
    assert m.observations[0].location == "/api/login\n(param: user)"

    path = tmp_path / "edges.csv"
    path.write_text(
        "Title,Severity,IP,Host,Location\n"
        "Foreign,High,10.0.0.1,,10.0.0.1 https://other.test:8443/admin\n"
        "BadPort,Low,,10.0.0.2:0,\n"
        "Udp,Low,,10.0.0.3:53/udp,\n"
        "Ipv6Zero,Low,,[2001:db8::1]:0,\n"
        "IpPlusPort,Low,10.0.0.4,web.test:8443,\n"
        'Orphan,Low,,,"banner\nhttps://shop.test/a"\n',
        encoding="utf-8",
    )
    foreign, bad_port, udp, ipv6_zero, ip_port, orphan = CsvParser().parse(str(path))
    assert foreign.port is None and "https://other.test:8443/admin" in (foreign.observations[0].location or "")
    assert (bad_port.hosts[0].ip, bad_port.port) == ("10.0.0.2", None)
    assert (udp.hosts[0].ip, udp.port) == ("10.0.0.3", "53/udp")
    assert (ipv6_zero.hosts[0].ip, ipv6_zero.port) == ("2001:db8::1", None)
    assert (ip_port.hosts[0].ip, ip_port.hosts[0].hostname, ip_port.port) == ("10.0.0.4", "web.test", "8443/tcp")
    assert any(h.ip == "unknown" and not h.hostname for h in orphan.hosts)
    assert any(h.hostname == "shop.test" for h in orphan.hosts)


def test_sarif_roundtrip_resolved_and_null_suppressions(tmp_path: Path):
    base_props = {
        "scanfuse-finding-version": 1, "status": None, "title": "T", "severity": "High",
        "cvss_score": None, "cvss_vector": None, "description": "d", "remediation": None,
        "hosts": [], "evidence": [], "source_tool": "demo", "slug": None, "identifiers": [],
        "references": [], "port": None, "observations": [], "sources": [], "tags": [],
        "cvss_merge_conflict": False,
    }
    path = tmp_path / "rt.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "scanfuse"}},
        "results": [
            {"ruleId": "R1", "baselineState": "absent",
             "suppressions": [{"kind": "external", "status": "accepted", "justification": "ok"}],
             "properties": {**base_props, "title": "Resolved"}},
            {"ruleId": "R2", "suppressions": None,
             "properties": {**base_props, "title": "KeepTriage", "triage": {"status": "accepted", "reason": "kept"}}},
        ],
    }]}), encoding="utf-8")
    found = {f.title: f for f in SarifParser().parse(str(path))}
    assert found["Resolved"].status == "resolved" and found["Resolved"].triage is None
    assert found["KeepTriage"].triage is not None and found["KeepTriage"].triage.reason == "kept"


def test_engine_config_publish_utils_and_presentation_pass2(tmp_path: Path):
    from scanfuse.config import _matches, _read_logo, read_yaml
    from scanfuse.models import (
        PACKAGE_MERGE_RULE,
        CvssOrigin,
        MergeExplanation,
        MergeKey,
        MergeOrigin,
        SeverityOrigin,
    )
    from scanfuse.publish import publish
    from scanfuse.utils import deduplicate_findings

    bad_arr = tmp_path / "bad_nikto.json"
    bad_arr.write_text(json.dumps([{"host": "web.test", "items": "not-a-list"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown JSON structure"):
        ScanfuseEngine._detect_format(str(bad_arr))

    surr = tmp_path / "surr.json"
    surr.write_text(json.dumps({
        "results": [{"check_id": "r1", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
                     "extra": {"message": "bad\ud800", "severity": "ERROR"}}], "errors": [],
    }), encoding="utf-8")
    eng = ScanfuseEngine(str(tmp_path / "out"))
    with pytest.raises(ValueError, match="surrogates"):
        eng.process_file(str(surr), "semgrep")
    assert eng.scanner_families == set()

    merged_pkg = Finding(
        title="CVE-2021-36159 in apk-tools", severity="High", description="d", source_tool="trivy, grype",
        hosts=[Host(ip="10.0.0.1"), Host(ip="10.0.0.2")],
        observations=[Observation(host="10.0.0.1", location="/app", source_tool="trivy"),
                      Observation(host="10.0.0.2", location="/other", source_tool="grype")],
        identifiers=["CVE-2021-36159"],
        sources=[SourceRecord(source_tool="trivy", title="orig", severity="High", description="d",
                              hosts=[Host(ip="10.0.0.1")], identifiers=["CVE-2021-36159", "CWE-125"]),
                 SourceRecord(source_tool="grype", title="orig", severity="High", description="d",
                              hosts=[Host(ip="10.0.0.2")], identifiers=["CVE-2021-36159"])],
        merge=MergeExplanation(
            rule=PACKAGE_MERGE_RULE,
            key=MergeKey(title="cve-2021-36159 in apk-tools", identifiers=["CVE-2021-36159"], port=None,
                         places=["/app", "/other"]),
            merged=[MergeOrigin(source_tool="trivy"), MergeOrigin(source_tool="grype")],
            severity=SeverityOrigin(source_tool="trivy", value="High"),
            cvss=CvssOrigin(source_tool="trivy", score=None, vector=None, version=None),
        ),
    )
    (filtered,) = ScanfuseEngine.filter_by_host([merged_pkg], "10.0.0.1")
    assert filtered.merge is not None
    assert filtered.merge.rule == PACKAGE_MERGE_RULE
    assert filtered.merge.key.places == ["/app"]
    assert filtered.merge.key.title == "cve-2021-36159 in apk-tools"
    assert filtered.merge.key.identifiers == ["CVE-2021-36159"]

    portless = Finding(title="T", severity="Low", description="d", source_tool="semgrep",
                       hosts=[Host(ip="unknown")])
    assert not _matches(portless, {"port": "/tcp"})
    assert not _matches(portless, {"host": "*"})
    assert not _matches(portless, {"host": "unknown"})

    huge_logo = tmp_path / "huge.png"
    Image.new("1", (10_001, 1)).save(huge_logo, "PNG")
    with pytest.raises(ValueError, match="dimensions are too large"):
        _read_logo(huge_logo, "huge.png")

    with pytest.raises(ValueError, match="merge keys"):
        read_yaml("base: &b {a: 1}\nchild: {<<: *b}\n")
    with pytest.raises(ValueError, match="too many aliases"):
        read_yaml("a: &a x\nitems:\n" + "  - *a\n" * 205)

    pub_dir = tmp_path / "pub"
    pub_dir.mkdir()
    (pub_dir / ".scanfuse-manifest-json.json").write_text(
        json.dumps({"files": ["a\x00b"], "sha256": {"a\x00b": "0" * 64}}), encoding="utf-8",
    )
    publish(pub_dir, "json", lambda d: [(d / "report.json").write_text("{}", encoding="utf-8") and "report.json"][:1], replace=True)

    f1 = Finding(title="Same", severity="High", description="d", source_tool="a",
                 cvss_score=7.5, cvss_vector="AV:N/AC:L/Au:N/C:P/I:P/A:P")
    f2 = Finding(title="Same", severity="High", description="d", source_tool="b",
                 cvss_score=7.5, cvss_vector="(CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P)")
    assert deduplicate_findings([f1, f2])[0].cvss_merge_conflict is False

    g1 = Finding(title="Dup", severity="Low", description="d", source_tool="zap",
                 hosts=[Host(ip="10.0.0.1")], evidence=[Evidence(type="e", data="x")])
    g2 = Finding(title="Dup", severity="Low", description="d", source_tool="zap",
                 hosts=[Host(ip="10.0.0.1", hostname="a.test")], evidence=[Evidence(type="e", data="y")])
    g3 = Finding(title="Dup", severity="Low", description="d", source_tool="zap",
                 hosts=[Host(ip="unknown", hostname="a.test")], evidence=[Evidence(type="e", data="x")])
    (grouped,) = group_findings_for_display([g1, g2, g3])
    assert grouped.evidence[0].hosts == ["10.0.0.1 (a.test)"]


def test_pass3_regressions_and_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    pretty = tmp_path / "pretty.json"
    pretty.write_text(json.dumps({"scanResult": [
        {"targetHost": "https://example.test:8443", "protocols": [{"id": "TLS1", "severity": "LOW", "finding": "offered"}]},
        {"targetHost": "https://[2001:db8::1]:8443", "protocols": [{"id": "TLS1_1", "severity": "LOW", "finding": "offered"}]},
        {"targetHost": "https://[2001:db8::1]:8443", "ip": "[2001:db8::1]",
         "protocols": [{"id": "TLS1_2", "severity": "LOW", "finding": "offered"}]},
    ]}), encoding="utf-8")
    t1, t2, t3 = TestsslParser().parse(str(pretty))
    assert (t1.hosts[0].ip, t1.hosts[0].hostname, t1.hosts[0].port) == ("unknown", "example.test", 8443)
    assert (t2.hosts[0].ip, t2.hosts[0].hostname, t2.hosts[0].port) == ("2001:db8::1", None, 8443)
    assert (t3.hosts[0].ip, t3.hosts[0].hostname, t3.hosts[0].port) == ("2001:db8::1", None, 8443)

    csv_path = tmp_path / "hosts.csv"
    csv_path.write_text(
        "Title,Severity,IP,Host\n"
        f"HugePort,Low,,app.test:{'9' * 5000}\n"
        "Mismatch,Low,10.0.0.1,10.0.0.2:8443\n"
        "Match,Low,10.0.0.1,10.0.0.1:8443\n",
        encoding="utf-8",
    )
    c1, c2, c3 = CsvParser().parse(str(csv_path))
    assert c1.port is None
    assert c2.port is None
    assert c3.port == "8443/tcp"

    nikto_same_key = tmp_path / "nikto-same-key.json"
    nikto_same_key.write_text(json.dumps([
        {"ip": "10.0.0.1", "port": "80", "vulnerabilities": [{"ip": False, "port": "   ", "id": "1", "msg": "kept"}]},
    ]), encoding="utf-8")
    (nk,) = NiktoParser().parse(str(nikto_same_key))
    assert (nk.hosts[0].ip, nk.port) == ("10.0.0.1", "80/tcp")

    from scanfuse.config import _read_logo
    logo_path = tmp_path / "logo.png"
    Image.new("RGB", (4, 4)).save(logo_path, "PNG")

    def _raise_value_error(*_args, **_kwargs):
        raise ValueError("tile error")

    monkeypatch.setattr(Image, "open", _raise_value_error)
    with pytest.raises(ValueError, match=r"^report\.logo: logo\.png is not a readable PNG or JPEG image$"):
        _read_logo(logo_path, "logo.png")
    monkeypatch.undo()

    huge_logo = tmp_path / "huge-pass3.png"
    Image.new("1", (10_001, 1)).save(huge_logo, "PNG")
    with pytest.raises(ValueError, match=r"^report\.logo: huge-pass3\.png dimensions are too large$"):
        _read_logo(huge_logo, "huge-pass3.png")

    class _SurrogatePartialParser:
        notes = ("partial note",)
        tools = {"fake-tool"}

        def parse(self, _file_path: str) -> list[Finding]:
            bad = Finding(title="bad\ud800", severity="Low", description="d", source_tool="sarif")
            raise PartialImportError("boom", [bad])

    dummy = tmp_path / "dummy.sarif"
    dummy.write_text("{}", encoding="utf-8")
    eng = ScanfuseEngine(str(tmp_path / "out-eng"))
    monkeypatch.setattr("scanfuse.engine.SarifParser", _SurrogatePartialParser)
    with pytest.raises(ValueError, match="surrogates"):
        eng.process_file(str(dummy), "sarif")
    assert eng.scanner_families == set()
    assert eng.sarif_tools == set()

    from scanfuse.models import Triage
    sarif_path = tmp_path / "malformed-suppressions.sarif"
    orig = Finding(
        title="Tracked", severity="Medium", description="d", source_tool="zap",
        triage=Triage(status="accepted", reason="planned"),
    )
    props = {**orig.model_dump(mode="json"), "scanfuse-finding-version": 1}
    sarif_path.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "scanfuse"}},
            "results": [{"ruleId": "r1", "message": {"text": "Tracked"}, "suppressions": "malformed", "properties": props}],
        }],
    }), encoding="utf-8")
    (sf,) = SarifParser().parse(str(sarif_path))
    assert sf.triage is not None
    assert (sf.triage.status, sf.triage.reason) == ("accepted", "planned")


# ------------------------------------------------------------------ Cycle 2 regressions


def test_cycle2_baseline_partial_scope_and_excluded_triaged(tmp_path: Path):
    from scanfuse.baseline import ScopeCheck, compare_baseline
    from scanfuse.models import Triage

    fp = "sha256:" + "0" * 64
    prev = Finding(title="Old", severity="High", description="d", source_tool="nmap",
                   hosts=[Host(ip="10.0.0.1")])
    prev_triaged = Finding(
        title="Kept", severity="Medium", description="d", source_tool="zap",
        hosts=[Host(ip="10.0.0.2")], triage=Triage(status="accepted", reason="wait"),
    )
    base = tmp_path / "base.json"
    base.write_text(json.dumps({
        "schema_version": 2,
        "complete": True,
        "scope": {"scanner_families": ["nmap", "nuclei"], "config_fingerprint": fp},
        "findings": [prev.model_dump(mode="json")],
        "triaged": [prev_triaged.model_dump(mode="json")],
    }), encoding="utf-8")
    curr = Finding(title="New", severity="Low", description="d", source_tool="nmap",
                   hosts=[Host(ip="10.0.0.3")])
    excl = Finding(title="Kept", severity="Medium", description="d", source_tool="zap",
                   hosts=[Host(ip="10.0.0.2")])
    scope = ScopeCheck(current={
        "scanner_families": ["nmap"], "host_filter": None, "min_severity": None, "config_fingerprint": fp,
    })
    resolved = compare_baseline([curr], base, scope=scope, excluded=[excl])
    assert curr.status == "new"
    assert resolved == []

    # Same scanner families so may_resolve is True; excluded must still protect triaged baseline item.
    scope_same = ScopeCheck(current={
        "scanner_families": ["nmap", "nuclei"], "host_filter": None, "min_severity": None, "config_fingerprint": fp,
    })
    resolved_same = compare_baseline([prev], base, scope=scope_same, excluded=[excl])
    assert resolved_same == []


def test_cycle2_filter_by_host_merge_packages_and_detect_huge_int(tmp_path: Path):
    from scanfuse.utils import deduplicate_findings

    f_grype = Finding(
        title="GHSA-1111-2222-3333 in demo-pkg", severity="High", description="g", source_tool="grype",
        identifiers=["GHSA-1111-2222-3333"], hosts=[Host(ip="unknown", hostname="img1:1")],
    )
    f_grype._package = "demo-pkg"
    f_trivy = Finding(
        title="demo-pkg: buffer overflow", severity="High", description="t", source_tool="trivy",
        identifiers=["CVE-2024-1234", "GHSA-1111-2222-3333"], hosts=[Host(ip="unknown", hostname="img2:1")],
    )
    f_trivy._package = "demo-pkg"
    (merged,) = deduplicate_findings([f_grype, f_trivy], packages=True)
    assert merged.title == "CVE-2024-1234 in demo-pkg"

    eng = ScanfuseEngine(str(tmp_path / "out"))
    (only_img1,) = eng.filter_by_host([merged], "  IMG1:1  ")
    assert only_img1.title == "GHSA-1111-2222-3333 in demo-pkg"
    assert only_img1.merge is not None
    assert only_img1.merge.key.title == "ghsa-1111-2222-3333 in demo-pkg"
    assert only_img1.merge.key.identifiers == ["GHSA-1111-2222-3333"]

    (only_img2,) = eng.filter_by_host([merged], "img2:1")
    assert only_img2.title == "CVE-2024-1234 in demo-pkg"
    assert only_img2.merge is not None
    assert only_img2.merge.key.title == "cve-2024-1234 in demo-pkg"
    assert only_img2.merge.key.identifiers == ["CVE-2024-1234"]

    huge = tmp_path / "huge.json"
    huge.write_text('{"matches":[{"x":' + "9" * 4301 + "}]}", encoding="utf-8")
    assert ScanfuseEngine._detect_format(str(huge)) == "nuclei"


def test_cycle2_cli_sarif_reimport_package_exclusion_resets_title(tmp_path: Path):
    trivy_f = Finding(
        title="GHSA-1111-2222-3333 in pkg", severity="High", description="t", source_tool="trivy",
        identifiers=["GHSA-1111-2222-3333"], hosts=[Host(ip="unknown", hostname="img:1")],
    )
    grype_f = Finding(
        title="CVE-2024-9999 in pkg", severity="High", description="g", source_tool="grype",
        identifiers=["GHSA-1111-2222-3333", "CVE-2024-9999"], hosts=[Host(ip="unknown", hostname="img:1")],
    )
    sarif_in = tmp_path / "in.sarif"
    sarif_in.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "scanfuse"}},
            "results": [
                {"ruleId": "r1", "message": {"text": trivy_f.title},
                 "properties": {**trivy_f.model_dump(mode="json"), "scanfuse-finding-version": 1}},
                {"ruleId": "r2", "message": {"text": grype_f.title},
                 "properties": {**grype_f.model_dump(mode="json"), "scanfuse-finding-version": 1}},
            ],
        }],
    }), encoding="utf-8")
    cfg = tmp_path / "excl.yaml"
    cfg.write_text(json.dumps({"exclusions": [{"source_tool": "grype"}]}), encoding="utf-8")
    out = tmp_path / "out"
    res = CliRunner().invoke(app, [
        str(sarif_in), "--merge-packages", "-c", str(cfg), "--format-out", "json", "-o", str(out),
    ])
    assert res.exit_code == 0, res.output
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert [f["title"] for f in data["findings"]] == ["GHSA-1111-2222-3333 in pkg"]


def test_cycle2_merge_group_upgrades_bare_ip_evidence_hosts(tmp_path: Path):
    from scanfuse.utils import deduplicate_findings

    f_a = Finding(
        title="Header Missing", severity="Low", description="d", source_tool="zap",
        hosts=[Host(ip="10.0.0.1", hostname="a.test")],
        evidence=[Evidence(type="http", data="from-a", hosts=["10.0.0.1"])],
    )
    f_b = Finding(
        title="Header Missing", severity="Low", description="d", source_tool="zap",
        hosts=[Host(ip="10.0.0.1", hostname="b.test")],
        evidence=[Evidence(type="http", data="from-b", hosts=["10.0.0.1"])],
    )
    (merged,) = deduplicate_findings([f_a, f_b])
    (only_b,) = ScanfuseEngine(str(tmp_path / "out")).filter_by_host([merged], "b.test")
    assert [e.data for e in only_b.evidence] == ["from-b"]


def test_cycle2_config_surrogates_and_linear_glob():
    from scanfuse.config import glob_match, validate_config

    for bad_cfg in (
        {"ignore_titles": ["bad\ud800"]},
        {"overrides": [{"title": "x", "tags": ["bad\ud800"]}]},
        {"exclusions": [{"title": "bad\ud800"}]},
    ):
        with pytest.raises(ValueError, match="invalid Unicode"):
            validate_config(bad_cfg)

    start = time.monotonic()
    assert glob_match("a" * 100, "*a" * 25 + "b") is False
    assert time.monotonic() - start < 0.05
    assert glob_match("app-01.test", "app-??.test") is True


def test_cycle2_nuclei_jsonl_huge_int_and_deep_nesting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    valid = '{"template-id":"t1","info":{"name":"A","severity":"high"},"host":"https://a.test"}'
    p_int = tmp_path / "huge-int.jsonl"
    p_int.write_text(f'{valid}\n{{"x":' + "9" * 4301 + "}\n", encoding="utf-8")
    with pytest.raises(PartialImportError) as exc_int:
        NucleiParser().parse(str(p_int))
    assert [f.title for f in exc_int.value.findings] == ["A"]

    orig_loads = json.loads
    orig_load = json.load

    def _fake_loads(text: str, *args, **kwargs):
        if text == "DEEP_NEST":
            raise RecursionError("max recursion depth exceeded")
        return orig_loads(text, *args, **kwargs)

    def _fake_load(stream, *args, **kwargs):
        if "DEEP_NEST" in stream.read():
            raise RecursionError("max recursion depth exceeded")
        stream.seek(0)
        return orig_load(stream, *args, **kwargs)

    monkeypatch.setattr("scanfuse.parsers.nuclei.json.loads", _fake_loads)
    monkeypatch.setattr("scanfuse.parsers.nuclei.json.load", _fake_load)

    p_nest = tmp_path / "nest.jsonl"
    p_nest.write_text(f"{valid}\nDEEP_NEST\n", encoding="utf-8")
    with pytest.raises(PartialImportError) as exc_nest:
        NucleiParser().parse(str(p_nest))
    assert [f.title for f in exc_nest.value.findings] == ["A"]

    p_only_nest = tmp_path / "only-nest.jsonl"
    p_only_nest.write_text("DEEP_NEST", encoding="utf-8")
    with pytest.raises(RecursionError):
        NucleiParser().parse(str(p_only_nest))


def test_cycle2_base_html_to_text_and_purl_encoding():
    from scanfuse.parsers.base import html_to_text, package_name

    assert html_to_text("<scr<script></script>ipt>Important details") == "Important details"
    assert html_to_text('<script data-x="a>b">Important details') == "Important details"
    assert package_name("artifact", "pkg:maven/org.example/artifact@1.0%40build") == "org.example:artifact"
    assert package_name("a?b", "pkg:maven/org.example/a%3Fb@1.0") == "org.example:a?b"
    assert package_name("a#b", "pkg:MAVEN/org.example/a%23b@1.0") == "org.example:a#b"
    assert package_name("My_Pkg.Core", "pkg:PYPI/My_Pkg.Core@2.0") == "my-pkg-core"


def test_cycle2_csv_ip_port_with_hostname_and_parsers_huge_int(tmp_path: Path):
    from scanfuse.parsers.grype import GrypeParser
    from scanfuse.parsers.semgrep import SemgrepParser
    from scanfuse.parsers.trivy import TrivyParser

    csv_path = tmp_path / "ip_port.csv"
    csv_path.write_text("Title,Severity,IP,Hostname\nXSS,High,192.0.2.1:8080,app.test\n", encoding="utf-8")
    (item,) = CsvParser().parse(str(csv_path))
    assert (item.hosts[0].ip, item.hosts[0].hostname, item.port) == ("192.0.2.1", "app.test", "8080/tcp")

    huge = tmp_path / "huge.json"
    huge.write_text('{"x":' + "9" * 4301 + "}", encoding="utf-8")
    for parser, match in (
        (GrypeParser(), r"^Invalid Grype/Syft JSON:"),
        (SemgrepParser(), r"^Invalid Semgrep JSON:"),
        (TrivyParser(), r"^Invalid JSON in "),
        (SarifParser(), r"^Invalid SARIF file "),
        (TestsslParser(), r"^Invalid testssl\.sh JSON:"),
        (NiktoParser(), r"^Invalid Nikto JSON:"),
    ):
        with pytest.raises(ValueError, match=match):
            parser.parse(str(huge))


def test_cycle2_trivy_grype_nikto_testssl_edge_cases(tmp_path: Path):
    from scanfuse.parsers.grype import GrypeParser
    from scanfuse.parsers.trivy import TrivyParser

    trivy_k8s = tmp_path / "k8s.json"
    trivy_k8s.write_text(json.dumps({
        "ClusterName": "prod-eu",
        "Results": [{"Target": "deploy.yaml", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2025-1", "PkgName": "pkg", "Severity": "HIGH"},
        ]}],
    }), encoding="utf-8")
    (tf,) = TrivyParser().parse(str(trivy_k8s))
    assert (tf.hosts[0].ip, tf.hosts[0].hostname) == ("unknown", "prod-eu")

    grype_ws = tmp_path / "grype-ws.json"
    grype_ws.write_text(json.dumps({
        "source": {"target": " . "},
        "matches": [{
            "vulnerability": {"id": "CVE-2025-2", "severity": " HIGH ", "fix": {"versions": ["", None, "1.2.3"]}},
            "artifact": {"name": "demo"},
        }],
    }), encoding="utf-8")
    (gf,) = GrypeParser().parse(str(grype_ws))
    assert (gf.hosts[0].ip, gf.hosts[0].hostname, gf.severity) == ("local", "filesystem", "High")
    assert gf.remediation == "Update demo to 1.2.3."

    nikto_iso = tmp_path / "iso.xml"
    nikto_iso.write_bytes(
        b'<?xml version="1.0" encoding="ISO-8859-1"?>'
        b'<niktoscan><scandetails targetip="10.0.0.1" targetport="80">'
        b'<item id="1"><description>Sch\xe4dlich</description></item></scandetails></niktoscan>'
    )
    assert NiktoParser().parse(str(nikto_iso))[0].title == "Schädlich"

    nikto_u16 = tmp_path / "u16.xml"
    nikto_u16.write_bytes(
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<niktoscan><scandetails targetip="10.0.0.1"><item id="1"><description>Ok</description></item>'
        '</scandetails></niktoscan>'.encode("utf-16")
    )
    assert NiktoParser().parse(str(nikto_u16))[0].title == "Ok"

    nikto_big_csv = tmp_path / "big.csv"
    big_msg = "A" * 140_000
    nikto_big_csv.write_text(
        f'"Nikto - v2.6.0"\n"web.test","10.0.0.1","80","1","GET","/","{big_msg}"\n',
        encoding="utf-8",
    )
    assert len(NiktoParser().parse(str(nikto_big_csv))[0].title) == 140_000


def test_cycle2_models_markdown_sarif_and_pdf_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fpdf import FPDF
    from pydantic import ValidationError

    from scanfuse.models import PhysicalLocation, SeverityOrigin, Triage
    from scanfuse.reporters.markdown import md_text
    from scanfuse.reporters.sarif import export_sarif

    with pytest.raises(ValidationError):
        Triage(status="accepted", reason="")
    with pytest.raises(ValidationError):
        SeverityOrigin(source_tool="x", value="Invalid")

    escaped = md_text("[a\nb]: javascript:alert(1)\n\n- [x]: javascript:alert(1)\n\n[ok](https://safe.test)")
    assert "\\[a\nb]:" in escaped
    assert "- \\[x]:" in escaped
    assert "[ok](https://safe.test)" in escaped

    md_out = tmp_path / "md"
    export_markdown(
        md_out,
        [Finding(
            title="H", severity="Low", description="d", source_tool="zap",
            hosts=[Host(ip="unknown"), Host(ip="", hostname="app.example")],
        )],
        [], True, template_dir=None, resolved=[], baseline_comparison=None,
        render_html=lambda *_args: "<html></html>",
    )
    index_text = (md_out / "index.md").read_text(encoding="utf-8")
    assert "- app.example" in index_text
    assert "- unknown" not in index_text
    assert "(app.example)" not in index_text

    sarif_out = tmp_path / "sarif"
    export_sarif(
        sarif_out,
        [Finding(
            status="new",
            title="Rule Title",
            severity="Low",
            cvss_score=1e-5,
            description="d",
            source_tool="semgrep",
            identifiers=["", "   "],
            references=["https://example.test/a{b}"],
            observations=[Observation(
                source_tool="semgrep",
                physical_location=PhysicalLocation(uri=r"src\my file.py", start_column=3),
            ), Observation(
                source_tool="semgrep",
                physical_location=PhysicalLocation(uri="src/b.py", start_line=10, end_line=5, end_column=2),
            )],
        )],
        [],
        True,
    )
    sarif_data = json.loads((sarif_out / "report.sarif").read_text(encoding="utf-8"))
    rule = sarif_data["runs"][0]["tool"]["driver"]["rules"][0]
    result = sarif_data["runs"][0]["results"][0]
    assert rule["id"] == "rule-title"
    assert rule["helpUri"] == "https://example.test/a%7Bb%7D"
    assert rule["properties"]["security-severity"] == "0.00001"
    assert result["properties"]["security-severity"] == "0.00001"
    assert result["baselineState"] == "new"
    loc0, loc1 = result["locations"][0]["physicalLocation"], result["locations"][1]["physicalLocation"]
    assert loc0["artifactLocation"]["uri"] == "src/my%20file.py"
    assert "region" not in loc0
    assert loc1["region"] == {"startLine": 10}

    orig_add_font = FPDF.add_font

    def _wrapped_add_font(self, family, style="", fname=None, *args, **kwargs):
        orig_add_font(self, family, style=style, fname=fname, *args, **kwargs)
        if style == "B" and "reportunicodeB" in self.fonts:
            self.fonts["reportunicodeB"].cmap.pop(ord("§"), None)

    monkeypatch.setattr(FPDF, "add_font", _wrapped_add_font)
    pdf_out = tmp_path / "pdf"
    export_pdf(
        pdf_out,
        [Finding(title="Sym §", severity="Low", description="Keep § char", source_tool="zap")],
        [],
        True,
    )
    reader = pypdf.PdfReader(str(pdf_out / "report.pdf"))
    pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Keep § char" in pdf_text
    assert "Sym ?" in pdf_text


def test_cycle3_low_risk_polish_and_glob_equivalence(tmp_path: Path):
    from fnmatch import fnmatchcase

    from scanfuse.baseline import ScopeCheck, compare_baseline
    from scanfuse.config import glob_match
    from scanfuse.models import Triage

    patterns = ("[]a]", "[!]]", "[-a]", "[a-]", "[0-9]", "[!a-z]", "[z-a]", "[!z-a]", "[]", "[!]", "[]-a]", "[abc", "[a-c-e]", "app*?.test", "**")
    texts = ("a", "]", "-", "5", "[abc", "app12.test", "e", "x", "")
    for pat in patterns:
        for text in texts:
            assert glob_match(text, pat) == fnmatchcase(text, pat), (text, pat)

    start = time.monotonic()
    assert glob_match("a" * 100, "[a]" + "*a" * 25 + "b") is False
    assert glob_match("a", "[" * 50_000) is False
    assert glob_match("a", "[a" * 50_000) is False
    assert time.monotonic() - start < 0.1

    fp = "sha256:" + "0" * 64
    prev_triaged = Finding(
        title="Kept", severity="Medium", description="d", source_tool="zap",
        hosts=[Host(ip="10.0.0.2")], triage=Triage(status="accepted", reason="wait"),
    )
    base = tmp_path / "base-gen.json"
    base.write_text(json.dumps({
        "schema_version": 2,
        "complete": True,
        "scope": {"scanner_families": ["zap"], "host_filter": None, "min_severity": None, "config_fingerprint": fp},
        "findings": [],
        "triaged": [prev_triaged.model_dump(mode="json")],
    }), encoding="utf-8")
    excl = Finding(title="Kept", severity="Medium", description="d", source_tool="zap", hosts=[Host(ip="10.0.0.2")])
    scope = ScopeCheck(current={
        "scanner_families": ["zap"], "host_filter": None, "min_severity": None, "config_fingerprint": fp,
    })
    assert compare_baseline([], base, scope=scope, excluded=(x for x in [excl])) == []

    nikto_port = tmp_path / "nikto-bool-port.json"
    nikto_port.write_text(json.dumps([
        {"ip": "10.0.0.1", "vulnerabilities": [
            {"targetport": "443", "port": False, "ip": True, "targetip": "10.0.0.2",
             "targethostname": True, "hostname": "web.test", "id": "1", "msg": "ok"},
        ]},
    ]), encoding="utf-8")
    (nf,) = NiktoParser().parse(str(nikto_port))
    assert (nf.hosts[0].ip, nf.hosts[0].hostname, nf.port) == ("10.0.0.2", "web.test", "443/tcp")

    csv_ports = tmp_path / "csv-ports.csv"
    csv_ports.write_text(
        "Title,Severity,Host,Location\n"
        "SchemeDefault,Low,web.test:8443,https://web.test/admin\n"
        "ExplicitUrl,Low,web.test:8443,https://web.test:9443/admin\n",
        encoding="utf-8",
    )
    p1, p2 = CsvParser().parse(str(csv_ports))
    assert (p1.port, p2.port) == ("8443/tcp", "9443/tcp")

    ts_ws = tmp_path / "ts-ws-port.json"
    ts_ws.write_text(json.dumps({"scanResult": [
        {"targetHost": "https://example.test:8443", "port": "   ",
         "protocols": [{"id": "TLS1", "severity": "LOW", "finding": "offered"}]},
    ]}), encoding="utf-8")
    assert TestsslParser().parse(str(ts_ws))[0].port == "8443"


def test_testssl_extra_categories_and_extra_http_methods(tmp_path: Path):
    ts_pretty = tmp_path / "ts-extra-cats.json"
    ts_pretty.write_text(json.dumps({"scanResult": [{
        "targetHost": "example.test",
        "ip": "192.0.2.10",
        "port": "443",
        "fs": [
            {"id": "FS_none", "severity": "HIGH", "finding": "No FS"},
            {"note": "missing id"},
        ],
        "customChecks": [
            {"id": "CUSTOM_bad", "severity": "HIGH", "finding": "Custom issue"},
            {"note": "missing id"},
        ],
        "metadataOnly": [{"note": "x"}],
    }]}), encoding="utf-8")
    with pytest.raises(PartialImportError) as exc_info:
        TestsslParser().parse(str(ts_pretty))
    assert "metadataOnly" not in str(exc_info.value)
    assert "fs" in str(exc_info.value)
    assert "customChecks" in str(exc_info.value)
    assert sorted(f.severity for f in exc_info.value.findings) == ["High", "High"]
    assert sorted(f.identifiers[0] for f in exc_info.value.findings) == ["CUSTOM_bad", "FS_none"]

    ts_known_bad = tmp_path / "ts-known-bad.json"
    ts_known_bad.write_text(json.dumps({"scanResult": [{
        "targetHost": "example.test",
        "ip": "192.0.2.10",
        "port": "443",
        "clientSimulations": [{"note": "missing id"}],
        "pfs": [{"note": "missing id"}],
        "singleCipher": [{"note": "missing id"}],
        "rating": "invalid",
    }]}), encoding="utf-8")
    with pytest.raises(ValueError) as bad_exc:
        TestsslParser().parse(str(ts_known_bad))
    bad_msg = str(bad_exc.value)
    for cat in ("clientSimulations", "rating", "pfs", "singleCipher"):
        assert cat in bad_msg

    csv_methods = tmp_path / "methods.csv"
    csv_methods.write_text(
        "Title,Severity,Host,Location\n"
        "M1,Low,web.test,DEBUG /trace\n"
        "M2,Low,web.test,TRACK /\n"
        "M3,Low,web.test,SEARCH /webdav\n"
        "M4,Low,web.test,REPORT /cal\n"
        "M5,Low,,DEBUG https://app.test:8443/x\n",
        encoding="utf-8",
    )
    c_items = CsvParser().parse(str(csv_methods))
    assert [(f.observations[0].method, f.observations[0].location) for f in c_items] == [
        ("DEBUG", "/trace"),
        ("TRACK", "/"),
        ("SEARCH", "/webdav"),
        ("REPORT", "/cal"),
        ("DEBUG", "/x"),
    ]
    assert (c_items[4].hosts[0].hostname, c_items[4].port) == ("app.test", "8443/tcp")

    manual_yaml = tmp_path / "manual.yaml"
    manual_yaml.write_text(
        "findings:\n"
        "  - title: Extra methods\n"
        "    severity: Low\n"
        "    description: Method check\n"
        "    hosts: [web.test]\n"
        "    locations:\n"
        "      - DEBUG /trace\n"
        "      - TRACK /\n"
        "      - SEARCH /webdav\n"
        "      - REPORT /cal\n"
        "      - DEBUG https://app.test:8443/x\n",
        encoding="utf-8",
    )
    (mf,) = ManualParser().parse(str(manual_yaml))
    assert [(o.method, o.location) for o in mf.observations] == [
        ("DEBUG", "/trace"),
        ("TRACK", "/"),
        ("SEARCH", "/webdav"),
        ("REPORT", "/cal"),
        ("DEBUG", "/x"),
    ]
    assert mf.port == "8443/tcp"
    assert any(h.hostname == "app.test" for h in mf.hosts)
