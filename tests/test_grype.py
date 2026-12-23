import json

import pytest

from scanfuse.parsers.grype import GrypeParser


def test_grype_parser(tmp_path):
    path = tmp_path / "grype.json"
    path.write_text(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2024-1234", "severity": "High",
                          "description": "A package issue", "fix": {"versions": ["2.0"]}},
        "artifact": {"name": "demo", "version": "1.0"},
    }]}), encoding="utf-8")
    finding = GrypeParser().parse(str(path))[0]
    assert finding.title == "CVE-2024-1234 in demo"
    assert finding.severity == "High"
    assert finding.remediation == "Update demo from 1.0 to 2.0."


def test_grype_fixture_reads_cvss_and_target():
    path = __import__("pathlib").Path(__file__).parent / "fixtures" / "grype.json"
    findings = GrypeParser().parse(str(path))
    grpc = findings[0]
    assert grpc.title == "CVE-2023-44487 in google.golang.org/grpc"
    assert grpc.cvss_score == 7.5
    assert grpc.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    assert grpc.remediation == "Update google.golang.org/grpc from 1.56.0 to 1.58.3."
    assert grpc.hosts[0].hostname == "alpine:3.18"
    assert findings[1].severity == "Info"  # Grype Negligible
    assert findings[1].cvss_score is None


def _grype(tmp_path, data):
    path = tmp_path / "grype.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return GrypeParser().parse(str(path))


def _match(vulnerability=None, artifact=None):
    return {"vulnerability": {"id": "CVE-2024-1234", **(vulnerability or {})},
            "artifact": artifact if artifact is not None else {"name": "demo", "version": "1.0"}}


@pytest.mark.parametrize(("raw", "severity"), [
    ("Critical", "Critical"), ("HIGH", "High"), ("medium", "Medium"), ("Low", "Low"),
    ("Negligible", "Info"), ("Unknown", "Info"), (None, "Info"), ("bogus", "Info"),
])
def test_grype_severity_mapping(tmp_path, raw, severity):
    vulnerability = {} if raw is None else {"severity": raw}
    assert [f.severity for f in _grype(tmp_path, {"matches": [_match(vulnerability)]})] == [severity]


def test_grype_field_mapping(tmp_path):
    finding, = _grype(tmp_path, {"source": {"target": {"userInput": "alpine:3.18"}}, "matches": [{
        "vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High", "description": "Bad",
                          "urls": ["https://u.test/1"], "links": ["https://l.test/2"]},
        "relatedVulnerabilities": [{"id": "CVE-2024-0001"}, "skip"],
        "artifact": {"name": "demo", "version": "1.0"},
    }]})
    assert (finding.title, finding.description, finding.source_tool) == ("GHSA-aaaa-bbbb-cccc in demo", "Bad", "grype")
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == ("unknown", "alpine:3.18")
    assert [(e.type, e.data) for e in finding.evidence] == [("package", "demo 1.0")]
    assert finding.identifiers == ["GHSA-aaaa-bbbb-cccc", "CVE-2024-0001"]
    assert finding.references == ["https://u.test/1", "https://l.test/2"]


def test_grype_defaults(tmp_path):
    finding, = _grype(tmp_path, {"matches": [{"vulnerability": {}, "artifact": {}}]})
    assert (finding.title, finding.description) == (
        "grype-vulnerability in unknown package", "grype-vulnerability affects unknown package")
    assert finding.hosts[0].hostname == "image"
    assert [(e.type, e.data) for e in finding.evidence] == [("package", "unknown package")]


def test_grype_numeric_version_is_kept(tmp_path):
    finding, = _grype(tmp_path, {"matches": [_match(artifact={"name": "demo", "version": 2})]})
    assert finding.evidence[0].data == "demo 2"


@pytest.mark.parametrize(("data", "hostname"), [
    ({"source": {"target": {"imageID": "sha256:abc"}}}, "sha256:abc"),
    ({"source": {"target": {"path": "/src"}}}, "/src"),
    ({"source": {"target": "dir:/app"}}, "dir:/app"),
    ({"source": {"name": "named"}}, "named"),
    ({"source": {"imageName": "img:1"}}, "img:1"),
    ({"context": {"source": {"target": {"userInput": "ctx:1"}}}}, "ctx:1"),
])
def test_grype_target_name(tmp_path, data, hostname):
    finding, = _grype(tmp_path, {**data, "matches": [_match()]})
    assert finding.hosts[0].hostname == hostname


def test_grype_bad_matches_keep_the_following_findings(tmp_path):
    from scanfuse.parsers.base import PartialImportError

    with pytest.raises(PartialImportError) as exc:
        _grype(tmp_path, {"matches": ["bad", {"vulnerability": "bad"}, _match(), "bad"]})
    assert str(exc.value) == "Grype match entry must be an object; Grype match vulnerability must be an object"
    assert [f.title for f in exc.value.findings] == ["CVE-2024-1234 in demo"]


@pytest.mark.parametrize("data", [{"other": []}, [], {"matches": {}}])
def test_grype_rejects_unknown_documents(tmp_path, data):
    with pytest.raises(ValueError) as exc:
        _grype(tmp_path, data)
    assert str(exc.value) == "Not a valid Grype JSON report"
