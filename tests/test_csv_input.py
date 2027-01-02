"""Tests for testssl.sh CSV, Nessus/Tenable/WAS CSV, and generic finding CSV import."""

import csv
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.csv_input import CsvParser, detect_csv_format
from scanfuse.parsers.nessus import NessusParser
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.testssl import TestsslParser

ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = Draft202012Validator(json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8")))


def _write(tmp_path: Path, name: str, content: str, encoding: str = "utf-8") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding=encoding)
    return path


def _run_json(tmp_path: Path, out_name: str, *args: str, code: int = 0) -> dict:
    out = tmp_path / out_name
    result = CliRunner().invoke(app, [*args, "--format-out", "json", "-o", str(out)])
    assert result.exit_code == code, result.output
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert [e.message for e in VALIDATOR.iter_errors(data)] == []
    return data


# ----------------------------------------------------------------- testssl.sh CSV

def test_testssl_csv_5_and_7_columns_auto_detected(tmp_path):
    csv5 = _write(
        tmp_path, "t5.csv",
        '"id","fqdn/ip","port","severity","finding"\n'
        '"TLS1","example.test/192.0.2.10","443","HIGH","offered (deprecated)"\n'
        '"TLS1_2","example.test/192.0.2.10","443","OK","offered"\n',
    )
    data5 = _run_json(tmp_path, "o5", str(csv5))
    assert data5["scope"]["scanner_families"] == ["testssl"]
    assert len(data5["findings"]) == 1
    f = data5["findings"][0]
    assert (f["title"], f["severity"], f["port"]) == ("TLS1", "High", "443")
    assert (f["hosts"][0]["ip"], f["hosts"][0]["hostname"]) == ("192.0.2.10", "example.test")

    csv7 = _write(
        tmp_path, "t7.csv",
        '"id","fqdn/ip","port","severity","finding","cve","cwe"\n'
        '"POODLE_SSL","shop.test/192.0.2.20","443","CRITICAL","vulnerable","CVE-2014-3566","CWE-310"\n'
        '"check_warn","shop.test/192.0.2.20","443","WARN","timeout","",""\n'
        '"info_row","shop.test/192.0.2.20","443","INFO","note","",""\n',
    )
    data7 = _run_json(tmp_path, "o7", str(csv7))
    assert data7["scope"]["scanner_families"] == ["testssl"]
    assert len(data7["findings"]) == 1
    assert set(data7["findings"][0]["identifiers"]) == {"POODLE_SSL", "CVE-2014-3566", "CWE-310"}
    assert any("check_warn" in note for note in data7["notes"])


def test_testssl_csv_fatal_scantime_and_bad_row(tmp_path):
    bad = _write(
        tmp_path, "fatal.csv",
        '"id","fqdn/ip","port","severity","finding"\n'
        '"TLS1","192.0.2.1","443","HIGH","offered"\n'
        '"scanTime","192.0.2.1","443","INFO","Scan interrupted"\n'
        '"broken_row","only_two"\n'
        '"err","192.0.2.1","443","FATAL","cannot connect"\n',
    )
    with pytest.raises(PartialImportError) as exc:
        TestsslParser().parse(str(bad))
    assert [f.title for f in exc.value.findings] == ["TLS1"]
    msg = str(exc.value)
    assert "expected 5 columns, got 2" in msg
    assert "interrupted" in msg
    assert "cannot connect" in msg


# ------------------------------------------------------- Nessus / Tenable / WAS CSV

def test_nessus_csv_auto_detect_and_mapping(tmp_path):
    path = _write(
        tmp_path, "tenable.csv",
        "Plugin ID,CVE,CVSS v2.0 Base Score,CVSS v3.0 Base Score,CVSS v3.0 Vector,Risk,Host,Protocol,Port,Name,"
        "Synopsis,Description,Solution,See Also,Plugin Output,XREF,Compliance Result\n"
        '104743,CVE-2024-1111,5.0,7.5,CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N,High,192.0.2.5,tcp,443,'
        'TLS 1.0 Enabled,Deprecated TLS,"Line 1\nLine 2","Disable TLS 1.0",https://example.test/tls,'
        '"Negotiated\nTLSv1.0","CWE:326",\n'
        '11219,,,,,None,192.0.2.5,tcp,0,SYN scanner,Info only,Port scan,n/a,,,,\n'
        '55555,,,,,Medium,192.0.2.5,tcp,0,CIS Rule,s,d,s,,,,PASSED\n',
    )
    data = _run_json(tmp_path, "on", str(path))
    assert data["scope"]["scanner_families"] == ["nessus"]
    assert len(data["findings"]) == 2
    tls = next(f for f in data["findings"] if f["title"] == "TLS 1.0 Enabled")
    assert tls["severity"] == "High"
    assert tls["cvss_score"] == 7.5
    assert tls["cvss_vector"] == "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert tls["port"] == "443/tcp"
    assert "Deprecated TLS\n\nLine 1\nLine 2" == tls["description"]
    assert tls["remediation"] == "Disable TLS 1.0"
    assert {"nessus-plugin:104743", "CVE-2024-1111", "CWE-326"} <= set(tls["identifiers"])
    assert tls["references"] == ["https://example.test/tls"]
    assert any(e["type"] == "plugin-output" and "TLSv1.0" in e["data"] for e in tls["evidence"])
    syn = next(f for f in data["findings"] if f["title"] == "SYN scanner")
    assert syn["severity"] == "Info" and syn["port"] is None and syn["remediation"] is None
    assert any("1 passed compliance check" in note for note in data["notes"])


def test_tenable_vm_and_was_csv_variants(tmp_path):
    vm = _write(
        tmp_path, "vm.csv",
        "Definition ID,Definition Name,Asset.IPv4,Asset.Name,Severity,Port,Protocol\n"
        "12345,OpenSSH Vulnerability,192.0.2.30,srv.test,Critical,22,tcp\n",
    )
    data_vm = _run_json(tmp_path, "ovm", str(vm))
    assert data_vm["scope"]["scanner_families"] == ["nessus"]
    f = data_vm["findings"][0]
    assert (f["title"], f["severity"], f["port"]) == ("OpenSSH Vulnerability", "Critical", "22/tcp")
    assert (f["hosts"][0]["ip"], f["hosts"][0]["hostname"]) == ("192.0.2.30", "srv.test")

    was = _write(
        tmp_path, "was.csv",
        "Scan Name,Target,Risk,Name,URI,Output\n"
        "Web Scan,https://shop.test/app,Medium,Missing Header,https://shop.test/app/login,No CSP header\n",
    )
    data_was = _run_json(tmp_path, "owas", str(was))
    assert data_was["scope"]["scanner_families"] == ["nessus"]
    fw = data_was["findings"][0]
    assert fw["hosts"][0]["hostname"] == "shop.test"
    assert fw["observations"][0]["location"] == "/app/login"
    assert any(e["type"] == "plugin-output" and "No CSP header" in e["data"] for e in fw["evidence"])


def test_nessus_csv_malformed_row_raises_partial_import_error(tmp_path):
    path = _write(
        tmp_path, "bad.csv",
        "Plugin ID,Name,Risk,Host,Port\n"
        "1,Good,High,192.0.2.1,80\n"
        "2,BadRisk,UltraMega,192.0.2.1,80\n"
        "3,Short\n",
    )
    with pytest.raises(PartialImportError) as exc:
        NessusParser().parse(str(path))
    assert [f.title for f in exc.value.findings] == ["Good"]
    assert "unknown risk 'UltraMega'" in str(exc.value)
    assert "expected 5 columns, got 2" in str(exc.value)


# ------------------------------------------------------------------ generic CSV

@pytest.mark.parametrize("delim", [",", ";", "\t"])
def test_generic_csv_delimiters_extra_columns_and_multi_host(tmp_path, delim):
    header = delim.join(["Title", "Severity", "Hosts", "CVSS", "URL", "ExtraNote", "CVE", "CWE", "Tags"])
    row = delim.join([
        "IDOR", "High", '"192.0.2.1 (a.test), 192.0.2.2"' if delim == "," else "192.0.2.1 (a.test), 192.0.2.2",
        "8.2", "https://a.test:8443/invoice?id=1", "ignored", "CVE-2026-0001", "639",
        '"web,auth"' if delim == "," else "web,auth",
    ])
    path = _write(tmp_path, "gen.csv", f"{header}\n{row}\n")
    data = _run_json(tmp_path, f"out-{ord(delim)}", str(path))
    assert data["scope"]["scanner_families"] == ["csv"]
    f = data["findings"][0]
    assert (f["title"], f["severity"], f["cvss_score"], f["port"], f["source_tool"]) == ("IDOR", "High", 8.2, "8443/tcp", "csv")
    assert [(h["ip"], h["hostname"]) for h in f["hosts"]] == [("192.0.2.1", "a.test"), ("192.0.2.2", None)]
    assert f["observations"][0]["location"] == "/invoice?id=1"
    assert {"CVE-2026-0001", "CWE-639"} <= set(f["identifiers"])
    assert f["tags"] == ["web", "auth"]


def test_generic_csv_bom_and_latin1(tmp_path):
    bom_path = tmp_path / "bom.csv"
    bom_path.write_bytes("\ufeffTitle;Severity;Description;CVSS\nGröße;Medium;Prüfung;5,5\n".encode("utf-8"))
    f_bom, = CsvParser().parse(str(bom_path))
    assert (f_bom.title, f_bom.description, f_bom.cvss_score) == ("Größe", "Prüfung", 5.5)

    latin_path = tmp_path / "latin.csv"
    latin_path.write_bytes("Title,Severity,Description\nCafé,Low,Überprüfung\n".encode("latin-1"))
    f_latin, = CsvParser().parse(str(latin_path))
    assert (f_latin.title, f_latin.description) == ("Café", "Überprüfung")


def test_generic_csv_header_only_and_rejections(tmp_path):
    empty_data = _write(tmp_path, "only_header.csv", "Title,Severity,Host\n")
    assert CsvParser().parse(str(empty_data)) == []
    data = _run_json(tmp_path, "oh", str(empty_data))
    assert data["complete"] is True and data["findings"] == []

    non_finding = _write(tmp_path, "other.csv", "foo,bar\n1,2\n")
    assert detect_csv_format("foo,bar\n1,2\n") is None
    with pytest.raises(ValueError, match="Could not detect the format"):
        ScanfuseEngine(str(tmp_path / "x")).process_file(str(non_finding), "auto")
    with pytest.raises(ValueError, match="missing a title column"):
        CsvParser().parse(str(non_finding))


def test_generic_csv_invalid_rows_raise_partial_import_error(tmp_path):
    path = _write(
        tmp_path, "mixed.csv",
        "Title,Severity,CVSS,Host\n"
        "Valid,Low,2.0,192.0.2.1\n"
        ",High,7.0,192.0.2.1\n"
        "BadSev,Urgent,7.0,192.0.2.1\n"
        "BadScore,High,11.5,192.0.2.1\n"
        "Short,High\n",
    )
    with pytest.raises(PartialImportError) as exc:
        CsvParser().parse(str(path))
    assert [f.title for f in exc.value.findings] == ["Valid"]
    msg = str(exc.value)
    assert "title is empty" in msg
    assert "unknown severity 'Urgent'" in msg
    assert "invalid CVSS score '11.5'" in msg
    assert "expected 4 columns, got 2" in msg


@pytest.mark.parametrize("excel", [False, True])
def test_scanfuse_report_csv_round_trip(tmp_path, excel):
    src = Path(__file__).resolve().parent / "fixtures" / "dummy_zap.xml"
    csv_out = tmp_path / "csv"
    args = [str(src), "--format-out", "csv", "-o", str(csv_out)] + (["--csv-excel"] if excel else [])
    res = CliRunner().invoke(app, args)
    assert res.exit_code == 0, res.output
    report_csv = csv_out / "report.csv"
    delim = ";" if excel else ","
    encoding = "utf-8-sig" if excel else "utf-8"
    with report_csv.open(newline="", encoding=encoding) as stream:
        rows = list(csv.DictReader(stream, delimiter=delim))
    assert len(rows) > 0
    reimported = _run_json(tmp_path, "reimport", str(report_csv))
    assert reimported["scope"]["scanner_families"] == ["csv"]
    assert len(reimported["findings"]) == len(rows)
    assert {f["title"] for f in reimported["findings"]} == {r["Title"] for r in rows}


def test_nikto_csv_detection_stays_intact(tmp_path):
    nikto = _write(
        tmp_path, "nikto.csv",
        '"Nikto - v2.6.1/"\n'
        '"example.test","192.0.2.1","80","1","GET","/","Header missing"\n',
    )
    assert ScanfuseEngine._detect_format(str(nikto)) == "nikto"
    assert len(NiktoParser().parse(str(nikto))) == 1


def test_csv_review_regressions(tmp_path):
    import time

    # 1. No ReDoS on whitespace-heavy host token without closing paren.
    redos_host = "a" + " " * 100_000 + "x"
    redos_csv = _write(tmp_path, "redos.csv", f"Title,Severity,Hosts\nTest,Low,{redos_host}\n")
    start = time.monotonic()
    f_redos, = CsvParser().parse(str(redos_csv))
    assert time.monotonic() - start < 2.0
    assert f_redos.hosts[0].ip == "unknown"

    # 2. unknown (hostname) preserves hostname across report.csv round-trip.
    unk_csv = _write(tmp_path, "unk.csv", "Title,Severity,Hosts,Affected\nHostOnly,Medium,unknown (shop.test),shop.test /api\n")
    f_unk, = CsvParser().parse(str(unk_csv))
    assert (f_unk.hosts[0].ip, f_unk.hosts[0].hostname) == ("unknown", "shop.test")
    assert (f_unk.observations[0].host, f_unk.observations[0].location) == ("shop.test", "/api")

    # 3. local prefix stripped for known local host; dotted prose not misread as host.
    obs_csv = _write(
        tmp_path, "obs.csv",
        "Title,Severity,Hosts,Location\n"
        "Code,Low,local,local src/app.py:12\n"
        "Dotted,Low,192.0.2.1,v1.0 deprecated endpoint\n",
    )
    f_code, f_dot = CsvParser().parse(str(obs_csv))
    assert (f_code.observations[0].host, f_code.observations[0].location) == ("local", "src/app.py:12")
    assert (f_dot.observations[0].host, f_dot.observations[0].location) == ("192.0.2.1", "v1.0 deprecated endpoint")

    # 4. Version-paired CVSS does not mix v3 score with v2 vector.
    cvss_csv = _write(
        tmp_path, "cvss.csv",
        "Title,Severity,CVSS3 Score,CVSS2 Vector\n"
        "Mixed,High,7.5,AV:N/AC:L/Au:N/C:P/I:N/A:N\n",
    )
    f_cvss, = CsvParser().parse(str(cvss_csv))
    assert (f_cvss.cvss_score, f_cvss.cvss_vector) == (7.5, None)

    # 5. Fields larger than default 128 KiB import cleanly.
    big_ev = "E" * 200_000
    big_csv = _write(tmp_path, "big.csv", f"Title,Severity,Evidence\nBig,Low,{big_ev}\n")
    f_big, = CsvParser().parse(str(big_csv))
    assert len(f_big.evidence[0].data) == 200_000


def test_openvas_csv_aliases_and_log_severity(tmp_path):
    csv_path = _write(
        tmp_path, "openvas.csv",
        "IP,Hostname,Port,Port Protocol,CVSS,Severity,NVT Name,Summary,Specific Result,NVT OID,CVEs\n"
        '192.0.2.10,host.test,443,tcp,0.0,Log,TLS Certificate Info,Reports certificate details.,Subject: CN=host.test,1.3.6.1.4.1.25623.1.0.100,\n'
        '192.0.2.10,host.test,80,tcp,2.6,Low,TCP Timestamps,Remote host implements TCP timestamps.,Delay 1s,1.3.6.1.4.1.25623.1.0.80091,\n',
    )
    findings = ScanfuseEngine(str(tmp_path / "x")).process_file(str(csv_path), "auto")
    assert [f.title for f in findings] == ["TLS Certificate Info", "TCP Timestamps"]
    assert [f.severity for f in findings] == ["Info", "Low"]
    assert [f.description for f in findings] == [
        "Reports certificate details.",
        "Remote host implements TCP timestamps.",
    ]
    assert [f.port for f in findings] == ["443/tcp", "80/tcp"]
    assert [f.identifiers for f in findings] == [
        ["1.3.6.1.4.1.25623.1.0.100"],
        ["1.3.6.1.4.1.25623.1.0.80091"],
    ]
    assert [f.evidence[0].data for f in findings] == ["Subject: CN=host.test", "Delay 1s"]

    summary_only = _write(
        tmp_path, "summary_only.csv",
        "Summary,Severity\nOnly summary text,Low\n",
    )
    only, = CsvParser().parse(str(summary_only))
    assert (only.title, only.description) == ("Only summary text", "Only summary text")


def test_german_headers_and_severities(tmp_path):
    path = tmp_path / "befunde.csv"
    path.write_bytes(
        "Titel;Schweregrad;Beschreibung;Zielsystem;Port;Maßnahme;Betroffen;Quelle\r\n"
        "SQL-Injection;Hoch;Parameter ungeprüft;192.0.2.1;443;Eingaben binden;/login;Handtest\r\n"
        "Alte Version;gering;Text;app.test;;;;\r\n".encode("cp1252"))
    first, second = ScanfuseEngine("out").process_file(str(path), "auto")
    assert (first.severity, first.port, first.remediation, first.source_tool) == ("High", "443/tcp", "Eingaben binden", "Handtest")
    assert first.hosts[0].ip == "192.0.2.1" and first.observations[0].location == "/login"
    assert second.severity == "Low" and second.hosts[0].hostname == "app.test"
