import json
from pathlib import Path

import pytest

from scanfuse.parsers.testssl import TestsslParser

FIXTURE = Path(__file__).parent / "fixtures" / "testssl.json"


def test_testssl_flat_json_maps_severity_host_port_and_ids():
    findings = TestsslParser().parse(str(FIXTURE))
    by_id = {f.title: f for f in findings}
    # OK, INFO and WARN lines are not findings.
    assert sorted(by_id) == ["BREACH", "SSLv3", "TLS1", "heartbleed"]
    heartbleed = by_id["heartbleed"]
    assert heartbleed.severity == "Critical"
    assert "CVE-2014-0160" in heartbleed.identifiers
    assert "CWE-119" in heartbleed.identifiers
    assert heartbleed.hosts[0].ip == "192.0.2.20"
    assert heartbleed.hosts[0].hostname == "web.test"
    assert heartbleed.port == "443"
    assert "VULNERABLE" in heartbleed.description
    assert by_id["SSLv3"].severity == "High"
    assert by_id["BREACH"].severity == "Medium"
    assert by_id["TLS1"].severity == "Low"


def test_testssl_pretty_json_scan_result(tmp_path):
    path = tmp_path / "pretty.json"
    checks = [{k: v for k, v in c.items() if k not in ("ip", "port")}
              for c in json.loads(FIXTURE.read_text(encoding="utf-8"))]
    path.write_text(json.dumps({"scanResult": [{
        "targetHost": "web.test", "ip": "192.0.2.20", "port": "443", "service": "HTTP",
        "protocols": checks[:4], "vulnerabilities": checks[4:],
    }]}), encoding="utf-8")
    findings = TestsslParser().parse(str(path))
    assert sorted(f.title for f in findings) == ["BREACH", "SSLv3", "TLS1", "heartbleed"]
    assert all(f.hosts[0].ip == "192.0.2.20" and f.port == "443" for f in findings)


def test_testssl_fatal_is_an_error(tmp_path):
    path = tmp_path / "fatal.json"
    path.write_text(json.dumps([{"id": "scanProblem", "ip": "192.0.2.1", "port": "443",
                                 "severity": "FATAL", "finding": "Can't connect"}]), encoding="utf-8")
    with pytest.raises(ValueError):
        TestsslParser().parse(str(path))


@pytest.mark.parametrize("key", ["scanResult", "results", "findResults"])
def test_testssl_rejects_null_result_container(tmp_path, key):
    path = tmp_path / "null.json"
    path.write_text(json.dumps({key: None}), encoding="utf-8")
    with pytest.raises(ValueError, match="must be a list"):
        TestsslParser().parse(str(path))


@pytest.mark.parametrize("bad", [None, {"id": "SSLv3", "severity": "HIGH"}, "bad", 42])
def test_testssl_pretty_rejects_malformed_category(tmp_path, bad):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"scanResult": [{"targetHost": "example.test", "protocols": bad}]}),
                    encoding="utf-8")
    with pytest.raises(ValueError, match="protocols.*must be a list"):
        TestsslParser().parse(str(path))


@pytest.mark.parametrize("bad", [None, {}, "bad", {"severity": "HIGH"}])
def test_testssl_pretty_preserves_findings_on_invalid_nested_check(tmp_path, bad):
    from scanfuse.parsers.base import PartialImportError

    path = tmp_path / "partial.json"
    path.write_text(json.dumps({"scanResult": [{
        "targetHost": "example.test", "port": "443",
        "protocols": [{"id": "SSLv3", "severity": "HIGH", "finding": "enabled"}, bad],
    }]}), encoding="utf-8")
    with pytest.raises(PartialImportError) as exc:
        TestsslParser().parse(str(path))
    assert [f.title for f in exc.value.findings] == ["SSLv3"]


def test_testssl_pretty_preserves_other_categories_on_malformed_category(tmp_path):
    from scanfuse.parsers.base import PartialImportError

    path = tmp_path / "partial.json"
    path.write_text(json.dumps({"scanResult": [{
        "targetHost": "example.test", "protocols": None,
        "vulnerabilities": [{"id": "heartbleed", "severity": "HIGH"}],
    }]}), encoding="utf-8")
    with pytest.raises(PartialImportError) as exc:
        TestsslParser().parse(str(path))
    assert [f.title for f in exc.value.findings] == ["heartbleed"]


@pytest.mark.parametrize("category", ["protocols", "serverDefaults", "vulnerabilities"])
def test_testssl_pretty_accepts_empty_categories_and_target_metadata(tmp_path, category):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"scanResult": [{
        "targetHost": "example.test", "ip": "192.0.2.1", "port": "443",
        "service": "HTTP", "rDNS": "example.test", category: [],
    }]}), encoding="utf-8")
    assert TestsslParser().parse(str(path)) == []


@pytest.mark.parametrize("protocols", [None, {"id": "SSLv3", "severity": "HIGH"}])
def test_testssl_invalid_category_marks_cli_report_incomplete_without_resolving_baseline(
    tmp_path, monkeypatch, protocols,
):
    from typer.testing import CliRunner

    from scanfuse.cli import app
    from scanfuse.engine import ScanfuseEngine

    monkeypatch.chdir(tmp_path)
    old_scan = tmp_path / "old.json"
    old_scan.write_text(json.dumps([{"id": "SSLv3", "severity": "HIGH"}]), encoding="utf-8")
    baseline = tmp_path / "baseline"
    ScanfuseEngine(str(baseline)).export_json(TestsslParser().parse(str(old_scan)))
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"scanResult": [{"targetHost": "example.test", "protocols": protocols}]}),
                    encoding="utf-8")
    output = tmp_path / "out"
    result = CliRunner().invoke(app, [str(scan), "-f", "testssl", "--baseline",
                                    str(baseline / "report.json"), "--format-out", "json", "-o", str(output)])
    assert result.exit_code == 1
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert report["complete"] is False
    assert report["errors"]
    assert report["resolved"] == []


def _parse(tmp_path, data):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return TestsslParser().parse(str(path))


def test_testssl_single_object_report_is_one_finding(tmp_path):
    findings = _parse(tmp_path, {"id": "SSLv3", "ip": "web.test/192.0.2.20", "port": "443",
                                 "severity": "HIGH", "finding": "offered (NOT ok)"})
    assert [(f.title, f.severity, f.description) for f in findings] == [("SSLv3", "High", "offered (NOT ok)")]


def test_testssl_single_object_with_finding_only_uses_finding_as_title(tmp_path):
    findings = _parse(tmp_path, {"finding": "offered", "severity": "LOW"})
    assert [(f.title, f.severity) for f in findings] == [("offered", "Low")]


@pytest.mark.parametrize(("item", "severity"), [
    ({"id": "a", "severity": "CRITICAL"}, "Critical"),
    ({"id": "a", "severity": "medium"}, "Medium"),
    ({"id": "a", "severityLevel": "HIGH"}, "High"),
    ({"id": "a", "findingSeverity": "LOW"}, "Low"),
    ({"id": "a", "severity": "BOGUS"}, "Info"),
])
def test_testssl_severity_keys_and_mapping(tmp_path, item, severity):
    assert [f.severity for f in _parse(tmp_path, [item])] == [severity]


@pytest.mark.parametrize("severity", [None, "OK", "INFO", "DEBUG", "NONE", "WARN", "WARNING", "ok", "info"])
def test_testssl_non_finding_severities_are_skipped(tmp_path, severity):
    item = {"id": "a", "finding": "x"}
    if severity is not None:
        item["severity"] = severity
    assert _parse(tmp_path, [item]) == []


def test_testssl_title_and_description_fallbacks(tmp_path):
    findings = _parse(tmp_path, [
        {"finding": "no id here", "severity": "HIGH"},
        {"id": "desc_only", "desc": "from desc", "severity": "HIGH"},
        {"id": "details_only", "details": "from details", "severity": "HIGH"},
        {"id": "bare", "severity": "HIGH"},
    ])
    assert [(f.title, f.description) for f in findings] == [
        ("no id here", "no id here"),
        ("desc_only", "from desc"),
        ("details_only", "from details"),
        ("bare", "bare"),
    ]
    assert findings[0].identifiers == ["no id here"]


@pytest.mark.parametrize(("item", "ip", "hostname"), [
    ({"ip": "web.test/192.0.2.20"}, "192.0.2.20", "web.test"),
    ({"ip": "192.0.2.21"}, "192.0.2.21", None),
    ({"targetHost": "192.0.2.22"}, "192.0.2.22", None),
    ({"host": "192.0.2.23"}, "192.0.2.23", None),
    ({}, "unknown", None),
])
def test_testssl_host_keys(tmp_path, item, ip, hostname):
    finding, = _parse(tmp_path, [{"id": "a", "severity": "HIGH", **item}])
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == (ip, hostname)


@pytest.mark.parametrize(("port", "host_port", "label"), [
    ("443", 443, "443"),
    ("8443/tcp", 8443, "8443/tcp"),
    (443, 443, "443"),
    (None, None, None),
    ("abc", None, None),
])
def test_testssl_port_values(tmp_path, port, host_port, label):
    item = {"id": "a", "severity": "HIGH"}
    if port is not None:
        item["port"] = port
    finding, = _parse(tmp_path, [item])
    assert (finding.hosts[0].port, finding.port) == (host_port, label)


@pytest.mark.parametrize(("item", "text"), [
    ({"id": "scanProblem", "finding": "Can't connect"}, "testssl.sh scan failed: Can't connect"),
    ({"id": "scanProblem"}, "testssl.sh scan failed: scanProblem"),
])
def test_testssl_fatal_message_names_the_problem(tmp_path, item, text):
    with pytest.raises(ValueError) as exc:
        _parse(tmp_path, [{**item, "severity": "FATAL"}])
    assert str(exc.value) == text


@pytest.mark.parametrize("bad", ["bad", {"severity": "HIGH"}, {"id": "x", "severity": "FATAL"}])
def test_testssl_bad_entry_keeps_the_following_findings(tmp_path, bad):
    from scanfuse.parsers.base import PartialImportError

    with pytest.raises(PartialImportError) as exc:
        _parse(tmp_path, [bad, {"id": "a", "severity": "HIGH"}, {"id": "b", "severity": "LOW"}])
    assert [f.title for f in exc.value.findings] == ["a", "b"]


def test_testssl_entry_errors_name_the_problem(tmp_path):
    with pytest.raises(ValueError) as exc:
        _parse(tmp_path, ["bad", {"severity": "HIGH"}])
    assert str(exc.value) == ("testssl.sh entry must be an object; "
                              "testssl.sh entry must contain an id or finding")


@pytest.mark.parametrize("data", [{"other": []}, "text", 42])
def test_testssl_rejects_unknown_documents(tmp_path, data):
    with pytest.raises(ValueError, match=r"^Not a valid testssl\.sh JSON report$"):
        _parse(tmp_path, data)


def test_testssl_rejects_invalid_json(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match=r"^Invalid testssl\.sh JSON: "):
        TestsslParser().parse(str(path))


@pytest.mark.parametrize(("entry", "ip", "hostname"), [
    ({"targetHost": "web.test", "ip": "192.0.2.20"}, "192.0.2.20", "web.test"),
    ({"targetHost": "192.0.2.20", "ip": "192.0.2.20"}, "192.0.2.20", None),
    ({"targetHost": "192.0.2.24"}, "192.0.2.24", None),
    ({"targetHost": "", "ip": "192.0.2.25"}, "192.0.2.25", None),
])
def test_testssl_pretty_target_and_ip(tmp_path, entry, ip, hostname):
    finding, = _parse(tmp_path, {"scanResult": [{**entry, "port": "443",
                                                  "protocols": [{"id": "SSLv3", "severity": "HIGH"}]}]})
    assert (finding.hosts[0].ip, finding.hosts[0].hostname, finding.port) == (ip, hostname, "443")


@pytest.mark.parametrize("key", ["id", "finding"])
def test_testssl_flat_line_with_target_host_is_not_a_pretty_entry(tmp_path, key):
    finding, = _parse(tmp_path, {"scanResult": [{"targetHost": "192.0.2.26", key: "SSLv3",
                                                  "severity": "HIGH", "protocols": []}]})
    assert (finding.title, finding.hosts[0].ip) == ("SSLv3", "192.0.2.26")


@pytest.mark.parametrize("key", ["severity", "severityLevel", "findingSeverity"])
def test_testssl_flat_line_with_target_host_and_only_severity_is_an_error(tmp_path, key):
    with pytest.raises(ValueError, match="must contain an id or finding"):
        _parse(tmp_path, {"scanResult": [{"targetHost": "192.0.2.26", key: "HIGH"}]})


@pytest.mark.parametrize("category", ["pretest", "protocols", "grease", "ciphers", "serverPreferences",
                                      "serverDefaults", "headerResponse", "vulnerabilities",
                                      "cipherTests", "browserSimulations"])
def test_testssl_pretty_category_must_be_a_list(tmp_path, category):
    with pytest.raises(ValueError) as exc:
        _parse(tmp_path, {"scanResult": [{"targetHost": "example.test", category: "bad"}]})
    assert str(exc.value) == f"testssl.sh category '{category}' must be a list"


def test_testssl_pretty_bad_check_message(tmp_path):
    with pytest.raises(ValueError) as exc:
        _parse(tmp_path, {"scanResult": [{"targetHost": "example.test", "protocols": ["bad"]}]})
    assert str(exc.value) == "testssl.sh category 'protocols' entry must be an object with an id"
