import json
from pathlib import Path

import pytest

from scanfuse.parsers.semgrep import SemgrepParser

FIXTURE = Path(__file__).parent / "fixtures" / "semgrep.json"


def test_semgrep_parser_maps_rule_severity_and_location():
    findings = SemgrepParser().parse(str(FIXTURE))
    eval_finding = findings[0]
    assert eval_finding.title == "Detected the use of eval()."
    assert eval_finding.severity == "Medium"  # Semgrep WARNING
    assert eval_finding.evidence[0].data == "app/main.py:12"
    assert "python.lang.security.audit.eval-detected.eval-detected" in eval_finding.identifiers
    assert findings[1].severity == "High"  # Semgrep ERROR

def test_semgrep_accepts_uppercase_severity_and_cwe_metadata(tmp_path):
    source = tmp_path / "semgrep.json"
    source.write_text(json.dumps({"results": [
        {"check_id": "rule", "extra": {"severity": "CRITICAL", "metadata": {"cwe": "CWE-79"}}},
        {"check_id": "rule", "extra": {"severity": "HIGH"}},
        {"check_id": "rule", "extra": {"severity": "LOW"}},
    ]}), encoding="utf-8")
    findings = SemgrepParser().parse(str(source))
    assert [finding.severity for finding in findings] == ["Critical", "High", "Low"]
    assert findings[0].identifiers == ["rule", "CWE-79"]


# Two hits of one rule on line 5 of src/demo.py, starting in column 2 and column 12.
_RULE = "python.lang.security.audit.eval-detected"
_MESSAGE = "Detected the use of eval()."


def _hit(start_col: int, end_col: int) -> dict:
    return {
        "check_id": _RULE, "path": "src/demo.py",
        "start": {"line": 5, "col": start_col, "offset": 40 + start_col},
        "end": {"line": 5, "col": end_col, "offset": 40 + end_col},
        "extra": {"message": _MESSAGE, "severity": "WARNING", "metadata": {}},
    }


def _semgrep_file(path: Path, *hits: dict) -> Path:
    path.write_text(json.dumps({"results": list(hits), "errors": []}), encoding="utf-8")
    return path


def _cli(*args) -> None:
    from typer.testing import CliRunner

    from scanfuse.cli import app
    result = CliRunner().invoke(app, [str(arg) for arg in args])
    assert result.exit_code == 0, result.output


def _report(path: Path) -> dict:
    return json.loads((path / "report.json").read_text(encoding="utf-8"))


def _ranges(finding: dict) -> list[tuple]:
    return [
        (o["location"], o["physical_location"]["start_line"], o["physical_location"]["start_column"],
         o["physical_location"]["end_line"], o["physical_location"]["end_column"])
        for o in finding["observations"] if o.get("physical_location")
    ]


def test_same_rule_same_line_different_columns_stay_separate(tmp_path):
    source = _semgrep_file(tmp_path / "scan.json", _hit(2, 9), _hit(12, 19))
    _cli(source, "--format-out", "json", "-o", tmp_path / "json")
    findings = _report(tmp_path / "json")["findings"]
    assert [_ranges(f) for f in findings] == [
        [("src/demo.py:5", 5, 2, 5, 9)],
        [("src/demo.py:5", 5, 12, 5, 19)],
    ]

    _cli(source, "--format-out", "markdown", "-o", tmp_path / "md")
    details = sorted(p.read_text(encoding="utf-8") for p in (tmp_path / "md").glob("*.md") if p.name != "index.md")
    assert len(details) == 2
    assert "- src/demo.py:5 (line 5, column 2 to line 5, column 9)\n" in details[0] + details[1]
    assert "- src/demo.py:5 (line 5, column 12 to line 5, column 19)\n" in details[0] + details[1]


def test_same_range_imported_twice_is_one_finding(tmp_path):
    first = _semgrep_file(tmp_path / "first.json", _hit(2, 9))
    second = _semgrep_file(tmp_path / "second.json", _hit(2, 9))
    _cli(first, second, "--format-out", "json", "-o", tmp_path / "json")
    (finding,) = _report(tmp_path / "json")["findings"]
    assert _ranges(finding) == [("src/demo.py:5", 5, 2, 5, 9)]


def _old_baseline(path: Path, schema_version: int, scope: bool) -> Path:
    """A report.json as earlier scanfuse versions wrote it for one Semgrep hit: no columns anywhere.
    With `scope`, it also has the 1.3.0 fields; schema_version 3 is what 1.3.0 development builds wrote."""
    finding = {
        "status": None, "title": _MESSAGE, "severity": "Medium", "description": _MESSAGE,
        "hosts": [{"ip": "local", "hostname": "src/demo.py"}],
        "evidence": [{"type": "code-location", "data": "src/demo.py:5"}],
        "source_tool": "semgrep", "identifiers": [_RULE],
        "observations": [
            {"host": None, "method": None, "location": "src/demo.py:5", "source_tool": "semgrep"},
            {"host": "local", "method": None, "location": None, "source_tool": "semgrep"},
        ],
    }
    data: dict = {"schema_version": schema_version, "complete": True, "errors": [], "findings": [finding],
                  "resolved": []}
    if scope:
        data.update({"tool_version": "1.3.0", "baseline_comparison": None, "scope": {
            "scanner_families": ["semgrep"], "host_filter": None, "min_severity": None,
            "config_fingerprint": "sha256:a1395f90557cda8bad07e136a8ec6f0fd9e54291cd43751666eb48163162d04d",
        }})
    path.write_text(json.dumps(data), encoding="utf-8")
    return path



@pytest.mark.parametrize("schema_version,scope", [(2, False), (2, True), (3, True)])
def test_added_columns_alone_keep_old_baseline_finding_unchanged(tmp_path, schema_version, scope):
    baseline = _old_baseline(tmp_path / "baseline.json", schema_version, scope)
    source = _semgrep_file(tmp_path / "retest.json", _hit(2, 9))
    _cli(source, "--baseline", baseline, "--format-out", "json", "-o", tmp_path / "retest")
    report = _report(tmp_path / "retest")
    assert [(f["title"], f["status"]) for f in report["findings"]] == [(_MESSAGE, "unchanged")]
    assert report["resolved"] == []


def test_old_baseline_without_columns_matches_both_column_hits(tmp_path):
    # The old report merged both hits into one finding, so both are the same finding as before.
    baseline = _old_baseline(tmp_path / "baseline.json", 2, True)
    source = _semgrep_file(tmp_path / "retest.json", _hit(2, 9), _hit(12, 19))
    _cli(source, "--baseline", baseline, "--format-out", "json", "-o", tmp_path / "retest")
    report = _report(tmp_path / "retest")
    assert [f["status"] for f in report["findings"]] == ["unchanged", "unchanged"]
    assert report["resolved"] == []


def test_baseline_with_columns_compares_columns(tmp_path):
    _cli(_semgrep_file(tmp_path / "initial.json", _hit(2, 9)), "--format-out", "json", "-o", tmp_path / "initial")
    source = _semgrep_file(tmp_path / "retest.json", _hit(2, 9), _hit(12, 19))
    _cli(source, "--baseline", tmp_path / "initial" / "report.json", "--format-out", "json", "-o", tmp_path / "retest")
    report = _report(tmp_path / "retest")
    assert [(_ranges(f)[0][2], f["status"]) for f in report["findings"]] == [(2, "unchanged"), (12, "new")]
    assert report["resolved"] == []


def _semgrep(tmp_path, data):
    source = tmp_path / "scan.json"
    source.write_text(json.dumps(data), encoding="utf-8")
    return SemgrepParser().parse(str(source))


@pytest.mark.parametrize(("raw", "severity"), [
    ("ERROR", "High"), ("medium", "Medium"), ("warning", "Medium"), ("INFO", "Info"), (None, "Medium"),
    ("bogus", "Medium"),
])
def test_semgrep_severity_mapping(tmp_path, raw, severity):
    extra = {} if raw is None else {"severity": raw}
    assert [f.severity for f in _semgrep(tmp_path, {"results": [{"check_id": "r", "extra": extra}]})] == [severity]


def test_semgrep_field_mapping(tmp_path):
    finding, = _semgrep(tmp_path, {"results": [{
        "check_id": "rule.id", "path": "src/a.py", "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 9},
        "extra": {"message": "Msg", "severity": "ERROR", "metadata": {
            "cve": "CVE-2024-0001", "cwe": ["CWE-89: SQL Injection"], "references": ["https://r.test/1"]}},
    }]})
    assert (finding.title, finding.description, finding.source_tool) == ("Msg", "Msg", "semgrep")
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == ("local", "src/a.py")
    assert [(e.type, e.data) for e in finding.evidence] == [("code-location", "src/a.py:3")]
    assert finding.identifiers == ["rule.id", "CVE-2024-0001", "CWE-89"]
    assert finding.references == ["https://r.test/1"]
    obs, = finding.observations
    assert (obs.location, obs.source_tool) == ("src/a.py:3", "semgrep")


def test_semgrep_defaults(tmp_path):
    finding, = _semgrep(tmp_path, {"results": [{}]})
    assert (finding.title, finding.hosts[0].hostname, finding.evidence[0].data) == (
        "semgrep-rule", "unknown", "unknown")
    assert finding.identifiers == ["semgrep-rule"]


def test_semgrep_bad_result_keeps_the_following_findings(tmp_path):
    from scanfuse.parsers.base import PartialImportError

    with pytest.raises(PartialImportError) as exc:
        _semgrep(tmp_path, {"results": ["bad", {"check_id": "a"}, "bad"]})
    assert str(exc.value) == "Semgrep result entry must be an object"
    assert [f.title for f in exc.value.findings] == ["a"]


@pytest.mark.parametrize("data", [{"other": []}, [], {"results": {}}])
def test_semgrep_rejects_unknown_documents(tmp_path, data):
    with pytest.raises(ValueError) as exc:
        _semgrep(tmp_path, data)
    assert str(exc.value) == "Not a valid Semgrep JSON report"


def test_semgrep_errors_must_be_a_list(tmp_path):
    from scanfuse.parsers.base import PartialImportError

    with pytest.raises(PartialImportError) as exc:
        _semgrep(tmp_path, {"results": [{"check_id": "a"}], "errors": "bad"})
    assert str(exc.value) == "Semgrep 'errors' must be a list"
    assert [f.title for f in exc.value.findings] == ["a"]
    with pytest.raises(ValueError) as error:
        _semgrep(tmp_path, {"results": [], "errors": {}})
    assert not isinstance(error.value, PartialImportError)
    assert str(error.value) == "Semgrep 'errors' must be a list"
    assert _semgrep(tmp_path, {"results": [], "errors": None}) == []


@pytest.mark.parametrize(("first", "detail"), [
    ({"message": " Parse failed ", "short_msg": "s", "type": "t"}, "Parse failed"),
    ({"short_msg": "Short", "type": "t"}, "Short"),
    ({"type": "Timeout"}, "Timeout"),
    ({}, "scan error"),
    (" plain text ", "plain text"),
    ("", "scan error"),
])
def test_semgrep_reported_errors(tmp_path, first, detail):
    from scanfuse.parsers.base import PartialImportError

    with pytest.raises(PartialImportError) as exc:
        _semgrep(tmp_path, {"results": [{"check_id": "a"}], "errors": [first, {"message": "second"}]})
    assert str(exc.value) == f"Semgrep reported 2 error(s): {detail}"
    assert [f.title for f in exc.value.findings] == ["a"]
