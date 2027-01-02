"""Findings that a tester writes down in a YAML file."""

import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.manual import ManualParser, _finding

FULL = """\
findings:
  - title: SQL injection in login
    severity: high
    description: |
      The user parameter reaches the query.

      Second paragraph.
    remediation: Use prepared statements.
    hosts:
      - ip: 192.0.2.10
        hostname: shop.example.test
    locations:
      - POST https://shop.example.test/login?next=/
    cvss_score: 8.6
    cvss_vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N
    identifiers: [cwe-089, cve-2024-0001]
    references: https://cwe.mitre.org/data/definitions/89.html
    tags: [confirmed]
    evidence:
      - "' OR 1=1 --"
      - {type: http-request, data: POST /login, code: "SELECT 1"}
"""
MINIMAL = {"title": "T", "severity": "Low", "description": "D"}


def parse(tmp_path: Path, text: str):
    path = tmp_path / "own.yaml"
    path.write_text(text, encoding="utf-8")
    return ManualParser().parse(str(path))


def test_all_fields(tmp_path):
    (f,) = parse(tmp_path, FULL)
    assert (f.title, f.severity, f.port, f.source_tool) == ("SQL injection in login", "High", "443/tcp", "manual")
    assert f.description.endswith("Second paragraph.")
    assert [(h.ip, h.hostname) for h in f.hosts] == [("192.0.2.10", "shop.example.test")]
    assert [(o.host, o.method, o.location) for o in f.observations] == [("192.0.2.10", "POST", "/login?next=/")]
    assert f.identifiers == ["CWE-89", "CVE-2024-0001"]
    assert [(e.type, e.code) for e in f.evidence] == [("manual", None), ("http-request", "SELECT 1")]


def test_paths_belong_to_every_host_and_urls_add_theirs():
    f = _finding({**MINIMAL, "hosts": ["192.0.2.1", "[2001:db8::1]", "web.test"], "locations": ["/admin", "http://other.test:8080"]})
    assert [(o.host, o.location) for o in f.observations] == [
        ("192.0.2.1", "/admin"), ("2001:db8::1", "/admin"), ("web.test", "/admin"), ("other.test", "/")]
    assert f.port == "8080/tcp" and len(f.hosts) == 4
    assert _finding({**MINIMAL, "hosts": ["192.0.2.1"], "locations": ["https://b.test/x", "/#/admin"]}).affected() == [
        "b.test /x", "192.0.2.1 /#/admin"]
    assert _finding({**MINIMAL, "locations": ["https://b.test/#/admin"]}).affected() == ["b.test /#/admin"]
    assert _finding({**MINIMAL, "port": "53/UDP"}).port == "53/udp"
    assert _finding({**MINIMAL, "locations": "src/a.py:5"}).observations[0].host is None


@pytest.mark.parametrize(("change", "message"), [
    ({"title": None}, "title"), ({"title": 5}, "title"), ({"description": " "}, "description"),
    ({"severity": "urgent"}, "severity"), ({"port": 0}, "port"), ({"port": True}, "port"), ({"port": "²"}, "port"),
    ({"cvss_score": 11}, "cvss_score"), ({"cvss_score": float("nan")}, "cvss_score"), ({"cvss_vector": "high"}, "cvss_vector"),
    ({"references": ["javascript:alert(1)"]}, "references"), ({"hosts": ["https://a.test/x"]}, "locations"),
    ({"hosts": [{"ip": "a.test"}]}, "IP address"), ({"locations": ["https://a.test:99999/"]}, "invalid URL"),
    ({"evidence": [{"data": "x", "file": "y"}]}, "evidence"), ({"sevrity": "Low"}, "sevrity"), ({"tags": [1]}, "tags"),
    ({"locations": ["https://a.test/", "https://a.test:8443/"]}, "one port"), ({"port": 80, "locations": "https://a.test/"}, "one port"),
    ({"hosts": [{"hostname": "https://a.test/b"}]}, "host name"),
    ({"description": "\ud800"}, "Unicode"),
])
def test_mistakes_are_named(change, message):
    with pytest.raises(ValueError, match=message):
        _finding({**MINIMAL, **change})


def test_one_wrong_finding_keeps_the_others(tmp_path):
    with pytest.raises(PartialImportError, match="Finding 2: severity") as error:
        parse(tmp_path, json.dumps({"findings": [MINIMAL, {**MINIMAL, "severity": "x"}]}))
    assert len(error.value.findings) == 1


@pytest.mark.parametrize("text", [
    "", "a", "[]", "findings:", "findings: {}", "findings: []\nother: 1", "findings: [", "findings: []\nfindings: []",
    "triage: []", "findings: [!!python/object/apply:os.system [x]]", "[" * 5000, "findings: !!bool x",
    "a: &a0 {x: 1}\n" + "".join(f"a{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}]}}\n" for i in range(1, 40)),
])
def test_other_yaml_is_refused(tmp_path, text):
    with pytest.raises(ValueError):
        parse(tmp_path, text)


def test_merges_with_a_scanner_and_counts_in_a_retest(tmp_path):
    nuclei = tmp_path / "n.jsonl"
    nuclei.write_text(json.dumps({"template-id": "x", "info": {"name": "Open admin", "severity": "low"},
                                  "ip": "192.0.2.1", "host": "192.0.2.1", "port": "443",
                                  "matched-at": "https://192.0.2.1/admin"}) + "\n", encoding="utf-8")
    own = tmp_path / "own.yml"
    entry = {**MINIMAL, "title": "Open Admin", "severity": "High", "locations": ["https://192.0.2.1/admin"]}
    fixed = {**MINIMAL, "title": "Fixed", "hosts": ["192.0.2.1"]}

    def run(out: str, *entries: dict, extra: tuple[str, ...] = ()) -> tuple[dict, str]:
        own.write_text(json.dumps({"findings": entries}), encoding="utf-8")
        result = CliRunner().invoke(app, [str(nuclei), str(own), "--format-out", "json", "-o", str(tmp_path / out), *extra])
        assert result.exit_code == 0, result.output
        return json.loads((tmp_path / out / "report.json").read_text(encoding="utf-8")), result.output

    first, _ = run("a", entry, fixed)
    merged = next(f for f in first["findings"] if len(f["sources"]) == 2)
    assert merged["severity"] == "High" and {s["source_tool"] for s in merged["sources"]} == {"nuclei", "manual"}
    second, output = run("b", entry, extra=("--baseline", str(tmp_path / "a/report.json")))
    assert [f["status"] for f in second["findings"]] == ["unchanged"]
    assert [f["title"] for f in second["resolved"]] == ["Fixed"]
    assert "reports nothing more" not in output


_JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(), lambda c: st.lists(c) | st.dictionaries(st.text(), c), max_leaves=8)


@settings(max_examples=150, deadline=None)
@given(st.dictionaries(st.sampled_from(["title", "severity", "description", "hosts", "port", "locations", "evidence",
                                        "references", "identifiers", "cvss_score", "cvss_vector", "tags"]), _JSON))
def test_any_value_gives_a_finding_or_a_value_error(change):
    try:
        _finding({**MINIMAL, **change}).model_dump_json()
    except ValueError:
        pass


def test_auto_detection(tmp_path):
    path = tmp_path / "own.yaml"
    path.write_text(FULL, encoding="utf-8")
    assert len(ScanfuseEngine(str(tmp_path / "o")).process_file(str(path), "auto")) == 1
