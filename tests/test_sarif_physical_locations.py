"""SARIF export of file locations (physicalLocation) next to host and logical locations."""
import functools
import hashlib
import json
import urllib.error
import urllib.request

import pytest
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.parsers.sarif import SarifParser

# Official SARIF 2.1.0 schema from the OASIS SARIF TC repository, pinned to a commit.
# The repository is governed by the OASIS IPR policy and has no plain open-source license that
# clearly allows redistributing the file, so it is not stored in this repository. The test
# downloads it and is skipped when the network is not available.
SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    "52fd747fde2bc07d7660650aeb196eefdfd8f1a2/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


@functools.cache
def _download_schema() -> dict | None:
    try:
        with urllib.request.urlopen(SARIF_SCHEMA_URL, timeout=20) as response:  # noqa: S310 (fixed https URL)
            raw = response.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        return None
    assert hashlib.sha256(raw).hexdigest() == SARIF_SCHEMA_SHA256, "pinned SARIF schema changed"
    return json.loads(raw)


def sarif_schema() -> dict:
    schema = _download_schema()
    if schema is None:
        pytest.skip(f"SARIF schema not reachable (offline?): {SARIF_SCHEMA_URL}")
    return schema


def assert_valid_sarif(log: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = sarif_schema()
    validator_class = jsonschema.validators.validator_for(schema)
    validator_class.check_schema(schema)
    errors = sorted(validator_class(schema).iter_errors(log), key=lambda error: list(error.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors)


SEMGREP = {"results": [{
    "check_id": "python.lang.security.audit.eval-detected",
    "path": "src/demo.py",
    "start": {"line": 12, "col": 5, "offset": 200},
    "end": {"line": 12, "col": 20, "offset": 215},
    "extra": {"message": "Detected the use of eval().", "severity": "WARNING", "metadata": {}},
}], "errors": []}

SARIF_WITH_BASE = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "name": "SQL injection"}]}},
        "originalUriBaseIds": {"SRCROOT": {"uri": "file:///work/shop/"}},
        "results": [{
            "ruleId": "py/sql-injection", "level": "error", "message": {"text": "Query built from user input"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/cart.py", "uriBaseId": "SRCROOT"},
                    "region": {"startLine": 42, "startColumn": 9, "endLine": 44, "endColumn": 3},
                },
                "logicalLocations": [{"fullyQualifiedName": "shop.cart.Cart.checkout", "kind": "function"}],
            }],
        }],
    }],
}

TRIVY = {
    "SchemaVersion": 2,
    "ArtifactName": ".",
    "ArtifactType": "filesystem",
    "Results": [{
        "Target": "deploy/Dockerfile",
        "Class": "config",
        "Type": "dockerfile",
        "Misconfigurations": [{
            "ID": "DS002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL",
            "CauseMetadata": {"Provider": "Dockerfile", "Service": "general", "StartLine": 3, "EndLine": 5},
        }],
    }, {
        "Target": "config/settings.py",
        "Class": "secret",
        "Secrets": [{
            "RuleID": "aws-access-key-id", "Title": "AWS Access Key ID", "Severity": "CRITICAL",
            "StartLine": 7, "EndLine": 7, "Match": "AWS_KEY=****",
        }],
    }],
}

NUCLEI = {
    "template-id": "tech-detect", "info": {"name": "Technology detection", "severity": "info"},
    "type": "http", "host": "web.example.test", "ip": "192.0.2.20",
    "matched-at": "https://web.example.test:443/login",
}


def _write(tmp_path, name: str, data) -> str:
    path = tmp_path / name
    text = data if isinstance(data, str) else json.dumps(data)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _export(tmp_path, *inputs: tuple[str, str]) -> dict:
    engine = ScanfuseEngine(str(tmp_path / "report"))
    findings = [f for path, fmt in inputs for f in engine.process_file(path, fmt)]
    engine.export_sarif(findings)
    return json.loads((tmp_path / "report" / "report.sarif").read_text(encoding="utf-8"))


def _physical(result: dict) -> list[dict]:
    return [loc["physicalLocation"] for loc in result.get("locations", []) if "physicalLocation" in loc]


def test_semgrep_finding_exports_file_and_region(tmp_path):
    log = _export(tmp_path, (_write(tmp_path, "semgrep.json", SEMGREP), "semgrep"))
    (result,) = log["runs"][0]["results"]
    assert result["locations"][0] == {"physicalLocation": {
        "artifactLocation": {"uri": "src/demo.py"},
        "region": {"startLine": 12, "startColumn": 5, "endLine": 12, "endColumn": 20},
    }}
    assert "originalUriBaseIds" not in log["runs"][0]


def test_sarif_input_keeps_uri_base_region_and_logical_location(tmp_path):
    log = _export(tmp_path, (_write(tmp_path, "codeql.sarif", SARIF_WITH_BASE), "sarif"))
    run = log["runs"][0]
    assert run["originalUriBaseIds"] == {"SRCROOT": {"uri": "file:///work/shop/"}}
    (result,) = run["results"]
    assert result["locations"][0] == {
        "physicalLocation": {
            "artifactLocation": {"uri": "src/cart.py", "uriBaseId": "SRCROOT"},
            "region": {"startLine": 42, "startColumn": 9, "endLine": 44, "endColumn": 3},
        },
        "logicalLocations": [{"fullyQualifiedName": "shop.cart.Cart.checkout", "kind": "function"}],
    }


def test_trivy_misconfiguration_and_secret_export_file_lines(tmp_path):
    log = _export(tmp_path, (_write(tmp_path, "trivy.json", TRIVY), "trivy"))
    by_rule = {r["ruleId"]: _physical(r) for r in log["runs"][0]["results"]}
    assert by_rule == {
        "trivy-id:DS002": [{"artifactLocation": {"uri": "deploy/Dockerfile"},
                            "region": {"startLine": 3, "endLine": 5}}],
        "trivy-rule:aws-access-key-id": [{"artifactLocation": {"uri": "config/settings.py"},
                                          "region": {"startLine": 7, "endLine": 7}}],
    }


def test_network_finding_keeps_logical_locations_only(tmp_path):
    log = _export(tmp_path, (_write(tmp_path, "nuclei.jsonl", json.dumps(NUCLEI) + "\n"), "nuclei"))
    (result,) = log["runs"][0]["results"]
    assert _physical(result) == []
    assert result["locations"] == [
        {"logicalLocations": [{"name": "192.0.2.20 (web.example.test)", "kind": "resource"}]},
    ]


def test_same_base_id_with_different_base_uris_gets_distinct_names(tmp_path):
    other = json.loads(json.dumps(SARIF_WITH_BASE))
    other["runs"][0]["originalUriBaseIds"] = {"SRCROOT": {"uri": "file:///work/billing/"}}
    other["runs"][0]["results"][0]["ruleId"] = "py/sql-injection"
    other["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/invoice.py"
    log = _export(
        tmp_path,
        (_write(tmp_path, "shop.sarif", SARIF_WITH_BASE), "sarif"),
        (_write(tmp_path, "billing.sarif", other), "sarif"),
    )
    run = log["runs"][0]
    assert run["originalUriBaseIds"] == {
        "SRCROOT": {"uri": "file:///work/shop/"},
        "SRCROOT_2": {"uri": "file:///work/billing/"},
    }
    artifacts = sorted(
        (p["artifactLocation"]["uri"], p["artifactLocation"]["uriBaseId"])
        for r in run["results"] for p in _physical(r)
    )
    assert artifacts == [("src/cart.py", "SRCROOT"), ("src/invoice.py", "SRCROOT_2")]


def test_sarif_url_artifact_is_not_a_physical_location(tmp_path):
    data = json.loads(json.dumps(SARIF_WITH_BASE))
    run = data["runs"][0]
    del run["originalUriBaseIds"]
    run["results"][0]["locations"] = [{"physicalLocation": {
        "artifactLocation": {"uri": "https://shop.example.test/cart"}, "region": {"startLine": 1},
    }}]
    log = _export(tmp_path, (_write(tmp_path, "dast.sarif", data), "sarif"))
    (result,) = log["runs"][0]["results"]
    assert _physical(result) == []
    assert result["locations"] == [{"logicalLocations": [{"name": "shop.example.test", "kind": "resource"}]}]


def test_reimport_of_export_keeps_physical_location(tmp_path):
    first = tmp_path / "first"
    source = _write(tmp_path, "semgrep.json", SEMGREP)
    result = CliRunner().invoke(app, [source, "-f", "semgrep", "--format-out", "sarif", "-o", str(first)])
    assert result.exit_code == 0, result.stdout
    (finding,) = SarifParser().parse(str(first / "report.sarif"))
    (physical,) = [o.physical_location for o in finding.observations if o.physical_location]
    assert physical.model_dump() == {
        "uri": "src/demo.py", "uri_base_id": None, "uri_base": None,
        "start_line": 12, "start_column": 5, "end_line": 12, "end_column": 20,
    }


def test_export_validates_against_official_sarif_schema(tmp_path):
    log = _export(
        tmp_path,
        (_write(tmp_path, "semgrep.json", SEMGREP), "semgrep"),
        (_write(tmp_path, "codeql.sarif", SARIF_WITH_BASE), "sarif"),
        (_write(tmp_path, "trivy.json", TRIVY), "trivy"),
        (_write(tmp_path, "nuclei.jsonl", json.dumps(NUCLEI) + "\n"), "nuclei"),
    )
    assert sum(len(_physical(r)) for r in log["runs"][0]["results"]) == 4
    assert_valid_sarif(log)


def test_reimport_merged_sarif_preserves_evidence_inputs_and_omits_input_file(tmp_path):
    sarif_a = _write(tmp_path, "alpha.sarif", {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "tool-a"}}, "results": [
            {"ruleId": "Shared Finding", "level": "error", "message": {"text": "First msg"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://a.test/1"}}}]}
        ]}],
    })
    sarif_b = _write(tmp_path, "beta.sarif", {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "tool-b"}}, "results": [
            {"ruleId": "Shared Finding", "level": "note", "message": {"text": "Second msg"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://a.test/1"}}}]}
        ]}],
    })
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"

    r1 = CliRunner().invoke(app, [sarif_a, sarif_b, "-f", "sarif", "--format-out", "sarif", "-o", str(out1)])
    assert r1.exit_code == 0, r1.stdout

    r2 = CliRunner().invoke(app, [str(out1 / "report.sarif"), "-f", "sarif", "--format-out", "json", "-o", str(out2)])
    assert r2.exit_code == 0, r2.stdout

    reimported = json.loads((out2 / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(reimported) == 1
    finding = reimported[0]
    assert "input_file" not in finding
    assert finding["merge"]["severity"]["input_file"] == "alpha.sarif"
    ev_inputs = {tuple(ev["input_files"]) for ev in finding["evidence"]}
    assert ev_inputs == {("alpha.sarif", "beta.sarif")}
