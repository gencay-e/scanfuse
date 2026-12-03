"""schemas/report.schema.json checked against real CLI exports and against invalid literals."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from scanfuse.cli import app

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "tests" / "fixtures" / "public"
SCHEMA = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
EMPTY_CONFIG = "sha256:a1395f90557cda8bad07e136a8ec6f0fd9e54291cd43751666eb48163162d04d"


def run(tmp_path: Path, name: str, *args: str, exit_code: int = 0) -> dict:
    out = tmp_path / name
    result = CliRunner().invoke(app, [*args, "--format-out", "json", "-o", str(out)])
    assert result.exit_code == exit_code, result.output
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


def assert_valid(report: dict) -> None:
    errors = [f"{error.json_path}: {error.message}" for error in VALIDATOR.iter_errors(report)]
    assert errors == []


def _sarif_with_locations(path: Path) -> Path:
    """The same result from two tools, so that it merges: a file region under a uriBaseId and a
    logical location."""
    def sarif_run(tool: str) -> dict:
        return {
            "tool": {"driver": {"name": tool}},
            "originalUriBaseIds": {"SRCROOT": {"uri": "file:///src/"}},
            "results": [{
                "ruleId": "R1", "level": "error", "message": {"text": "Bad call"},
                "properties": {"security-severity": "8.1"},
                "locations": [{
                    "physicalLocation": {"artifactLocation": {"uri": "a.py", "uriBaseId": "SRCROOT"},
                                         "region": {"startLine": 5, "startColumn": 2, "endLine": 5, "endColumn": 9}},
                    "logicalLocations": [{"fullyQualifiedName": "pkg.mod.handler", "kind": "function"}],
                }],
            }],
        }

    path.write_text(json.dumps({"version": "2.1.0", "runs": [sarif_run("demo"), sarif_run("other")]}),
                    encoding="utf-8")
    return path


def test_schema_is_valid_draft_2020_12():
    Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_standard_run_with_several_formats_and_merged_findings(tmp_path):
    inputs = [*sorted(PUBLIC.glob("*.xml")), *sorted(PUBLIC.glob("*.json")), *sorted(PUBLIC.glob("*.nessus")),
              PUBLIC / "extended" / "semgrep.json", PUBLIC / "extended" / "nuclei.jsonl",
              _sarif_with_locations(tmp_path / "demo.sarif")]
    report = run(tmp_path, "out", *map(str, inputs))
    assert_valid(report)
    findings = report["findings"]
    assert len(report["scope"]["scanner_families"]) >= 6
    # The optional fields the schema describes are present, so they were checked too.
    assert any(f.get("merge") and f["merge"]["cvss"] for f in findings)
    assert any(len({s["source_tool"] for s in f["sources"]}) > 1 for f in findings)
    assert any("input_file" in f for f in findings)
    assert any("input_files" in e for f in findings for e in f["evidence"])
    observations = [o for f in findings for o in f["observations"]]
    assert any(o.get("physical_location", {}).get("uri_base_id") == "SRCROOT" for o in observations)
    assert any("logical_locations" in o for o in observations)


def test_retest_with_baseline_of_the_same_scope(tmp_path):
    run(tmp_path, "initial", str(PUBLIC / "nmap_v6.40.xml"))
    report = run(tmp_path, "retest", str(PUBLIC / "nmap_output_v7.12.xml"),
                 "--baseline", str(tmp_path / "initial" / "report.json"))
    assert_valid(report)
    assert report["baseline_comparison"]["scope"] == "same"
    assert report["baseline_comparison"]["baseline_scope"] == report["scope"]
    assert {f["status"] for f in report["findings"]} == {"new"}
    assert report["resolved"] and {f["status"] for f in report["resolved"]} == {"resolved"}


def test_retest_with_scope_mismatch(tmp_path):
    run(tmp_path, "initial", str(PUBLIC / "nmap_v6.40.xml"))
    report = run(tmp_path, "retest", str(PUBLIC / "trivy_mix.json"),
                 "--baseline", str(tmp_path / "initial" / "report.json"))
    assert_valid(report)
    assert report["baseline_comparison"]["scope"] == "different"
    assert report["baseline_comparison"]["differences"] == ["scanner_families"]


def test_empty_run(tmp_path):
    report = run(tmp_path, "out", str(ROOT / "tests" / "fixtures" / "real_nmap_closed_ports.xml"), "--replace")
    assert_valid(report)
    assert report["findings"] == [] and report["resolved"] == [] and report["complete"] is True


def test_incomplete_run(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text('{"broken":', encoding="utf-8")
    report = run(tmp_path, "out", str(PUBLIC / "trivy_mix.json"), str(broken), exit_code=1)
    assert_valid(report)
    assert report["complete"] is False
    assert [e["file"] for e in report["errors"]] == [str(broken)]
    assert report["findings"]


# A hand-written report that uses every part of the schema. Each invalid case changes one thing.
VALID: dict = {
    "schema_version": 2,
    "tool_version": "1.3.0",
    "complete": True,
    "scope": {"scanner_families": ["sarif", "zap"], "host_filter": None, "min_severity": "Low",
              "config_fingerprint": EMPTY_CONFIG},
    "baseline_comparison": {
        "scope": "different", "differences": ["min_severity"],
        "baseline_scope": {"scanner_families": ["sarif", "zap"], "host_filter": None, "min_severity": None,
                           "config_fingerprint": EMPTY_CONFIG},
        "note": "Scope mismatch: --min-severity (baseline: none, this run: Low).",
    },
    "errors": [],
    "findings": [{
        "status": "new", "title": "SQL Injection", "severity": "High", "cvss_score": 8.6,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "description": "...", "remediation": None,
        "hosts": [{"ip": "10.0.0.1", "hostname": None, "os": None, "port": None}],
        "evidence": [{"type": "request", "data": "GET /", "code": None, "source": "zap", "hosts": ["10.0.0.1"],
                      "input_files": ["zap.xml"]}],
        "source_tool": "sarif, zap", "slug": None, "identifiers": ["CWE-89"], "references": [], "port": "443/tcp",
        "observations": [
            {"host": "10.0.0.1", "method": "POST", "location": "/account", "source_tool": "zap"},
            {"host": None, "method": None, "location": "a.py:5 [pkg.handler]", "source_tool": "sarif",
             "logical_locations": [{"name": None, "fully_qualified_name": "pkg.handler", "decorated_name": None,
                                    "kind": "function"}],
             "physical_location": {"uri": "a.py", "uri_base_id": "SRCROOT", "uri_base": "file:///src/",
                                   "start_line": 5, "start_column": None, "end_line": None, "end_column": None}},
        ],
        "sources": [{"source_tool": "zap", "title": "SQL Injection", "severity": "High", "cvss_score": 8.6,
                     "cvss_vector": None, "description": "...", "remediation": None, "identifiers": ["CWE-89"],
                     "port": "443/tcp", "hosts": None, "references": [], "tags": [], "cvss_merge_conflict": False,
                     "input_file": "zap.xml"}],
        "tags": [], "cvss_merge_conflict": False,
        "merge": {"rule": "same title", "key": {"title": "sql injection", "identifiers": ["CWE-89"],
                                                "port": "443/tcp", "places": ["POST /account"]},
                  "merged": [{"source_tool": "zap", "input_file": "zap.xml"}, {"source_tool": "sarif"}],
                  "severity": {"source_tool": "zap", "input_file": "zap.xml", "value": "High"},
                  "cvss": {"source_tool": "zap", "input_file": "zap.xml", "score": 8.6, "vector": None,
                           "version": None}},
    }],
    "resolved": [{
        "status": "resolved", "title": "Old", "severity": "Low", "cvss_score": None, "cvss_vector": None,
        "description": "", "remediation": None, "hosts": [], "evidence": [], "source_tool": "zap", "slug": None,
        "identifiers": [], "references": [], "port": None, "observations": [], "sources": [], "tags": [],
        "cvss_merge_conflict": False, "input_file": "old.xml",
    }],
}


def test_hand_written_report_is_valid():
    assert_valid(VALID)


def _finding(report: dict) -> dict:
    return report["findings"][0]


INVALID = {
    "schema_version 1": lambda r: r.update(schema_version=1),
    "missing complete": lambda r: r.pop("complete"),
    "unknown top-level field": lambda r: r.update(extra=True),
    "complete as string": lambda r: r.update(complete="true"),
    "unknown scanner family": lambda r: r["scope"].update(scanner_families=["openvas"]),
    "fingerprint without sha256 prefix": lambda r: r["scope"].update(config_fingerprint="a1395f90"),
    "lower-case min_severity": lambda r: r["scope"].update(min_severity="low"),
    "scope without host_filter": lambda r: r["scope"].pop("host_filter"),
    "baseline scope state": lambda r: r["baseline_comparison"].update(scope="partial"),
    "baseline difference name": lambda r: r["baseline_comparison"].update(differences=["tool_version"]),
    "baseline without note": lambda r: r["baseline_comparison"].pop("note"),
    "error without message": lambda r: r["errors"].append({"file": "x.xml"}),
    "lower-case severity": lambda r: _finding(r).update(severity="high"),
    "cvss above 10": lambda r: _finding(r).update(cvss_score=10.5),
    "unknown status": lambda r: _finding(r).update(status="fixed"),
    "finding without observations": lambda r: _finding(r).pop("observations"),
    "unknown finding field": lambda r: _finding(r).update(confidence="high"),
    "merge set to null": lambda r: _finding(r).update(merge=None),
    "input_file set to null": lambda r: _finding(r).update(input_file=None),
    "host without ip": lambda r: _finding(r)["hosts"][0].pop("ip"),
    "port as number": lambda r: _finding(r).update(port=443),
    "empty evidence input_files": lambda r: _finding(r)["evidence"][0].update(input_files=[]),
    "empty logical_locations": lambda r: _finding(r)["observations"][1].update(logical_locations=[]),
    "region line 0": lambda r: _finding(r)["observations"][1]["physical_location"].update(start_line=0),
    "physical location without uri": lambda r: _finding(r)["observations"][1]["physical_location"].pop("uri"),
    "source severity": lambda r: _finding(r)["sources"][0].update(severity="Severe"),
    "merge without key": lambda r: _finding(r)["merge"].pop("key"),
    "merge severity value": lambda r: _finding(r)["merge"]["severity"].update(value="Unknown"),
    "cvss version": lambda r: _finding(r)["merge"]["cvss"].update(version="3"),
    "merged origin field": lambda r: _finding(r)["merge"]["merged"][0].update(value="High"),
    "resolved finding without title": lambda r: r["resolved"][0].pop("title"),
}


@pytest.mark.parametrize("change", INVALID.values(), ids=INVALID.keys())
def test_schema_rejects_invalid_report(change):
    report = copy.deepcopy(VALID)
    change(report)
    assert not VALIDATOR.is_valid(report)


def test_schema_rejects_schema_version_1_list():
    assert not VALIDATOR.is_valid([copy.deepcopy(_finding(VALID))])
