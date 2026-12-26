"""Field mapping, host assignment and error handling of the Trivy parser, checked on raw input."""
import json

import pytest

from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.trivy import TrivyParser


def _parse(tmp_path, data):
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return TrivyParser().parse(str(path))


def _report(results, **extra):
    return {"SchemaVersion": 2, "ArtifactName": "registry.test/app:1.0", "ArtifactType": "container_image",
            "Results": results, **extra}


def test_vulnerability_field_mapping(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "app (alpine 3.18)", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.1.0",
        "FixedVersion": "3.1.4", "Severity": "HIGH", "Description": "  Buffer overflow.  ",
        "CweIDs": ["CWE-120", "NVD-CWE-noinfo"], "PrimaryURL": "https://avd.test/CVE-2024-0001",
        "References": ["https://ref.test/a", "https://ref.test/a"],
        "CVSS": {"nvd": {"V3Score": 8.1, "V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
    }]}]))
    assert finding.title == "CVE-2024-0001 in openssl"
    assert finding.severity == "High"
    assert finding.description == "Buffer overflow."
    assert finding.remediation == "Update openssl from 3.1.0 to 3.1.4."
    assert finding.identifiers == ["CVE-2024-0001", "CWE-120"]
    assert finding.references == ["https://avd.test/CVE-2024-0001", "https://ref.test/a"]
    assert finding.cvss_score == 8.1
    assert finding.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert finding.source_tool == "trivy"
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("unknown", "registry.test/app:1.0")]
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "app (alpine 3.18)"), ("package", "Package: openssl\nInstalled: 3.1.0"),
    ]


def test_vulnerability_without_fixed_version_has_no_remediation(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.2"}]}]))
    assert finding.remediation is None
    assert finding.description == ""
    assert finding.severity == "Info"


def test_vulnerability_without_an_id_gets_no_placeholder_identifier(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Vulnerabilities": [{"PkgName": "zlib"}]}]))
    assert finding.title == "Unknown ID in zlib"
    assert finding.identifiers == []


def test_vulnerability_id_in_lower_case_gives_the_upper_case_cve(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Vulnerabilities": [
        {"VulnerabilityID": "cve-2024-0003", "PkgName": "zlib"}]}]))
    assert finding.identifiers == ["CVE-2024-0003"]


def test_artifact_evidence_names_image_id_and_digests(tmp_path):
    finding, = _parse(tmp_path, _report(
        [{"Target": "t", "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0004", "PkgName": "zlib"}]}],
        Metadata={"ImageID": "sha256:abc", "RepoDigests": ["app@sha256:1", "app@sha256:2"]},
    ))
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "t"),
        ("artifact", "Artifact: registry.test/app:1.0\nType: container_image\nImage ID: sha256:abc\n"
                     "Repo digests: app@sha256:1, app@sha256:2"),
        ("package", "Package: zlib\nInstalled: "),
    ]


def test_artifact_evidence_with_digests_but_no_image_id(tmp_path):
    finding, = _parse(tmp_path, _report(
        [{"Target": "t", "Misconfigurations": [{"ID": "DS001", "Status": "FAIL"}]}],
        Metadata={"RepoDigests": ["app@sha256:1"]},
    ))
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "t"),
        ("artifact", "Artifact: registry.test/app:1.0\nType: container_image\nRepo digests: app@sha256:1"),
    ]


@pytest.mark.parametrize(("cvss", "score", "vector"), [
    # Highest score of the newest version, not the first provider in name order.
    ({"ghsa": {"V3Score": 5.0, "V3Vector": "G"}, "redhat": {"V3Score": 7.0, "V3Vector": "R"}}, 7.0, "R"),
    # Equal scores: provider name order decides, not the order in the input.
    ({"redhat": {"V3Score": 6.0, "V3Vector": "R"}, "ghsa": {"V3Score": 6.0, "V3Vector": "G"}}, 6.0, "G"),
    # No valid score: the vector of the first provider in name order.
    ({"redhat": {"V3Vector": "CVSS:3.1/AV:L"}, "ghsa": {"V3Vector": "CVSS:3.1/AV:N"}}, None, "CVSS:3.1/AV:N"),
    ({"nvd": {"V3Score": 0.0, "V3Vector": "Z"}}, 0.0, "Z"),
    ({"nvd": {"V3Score": True, "V3Vector": "B"}, "ghsa": {"V3Score": 4.0, "V3Vector": "G"}}, 4.0, "G"),
])
def test_cvss_selection(tmp_path, cvss, score, vector):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-0005", "PkgName": "p", "CVSS": cvss}]}]))
    assert (finding.cvss_score, finding.cvss_vector) == (score, vector)


def test_misconfiguration_field_mapping(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "deploy/Dockerfile", "Misconfigurations": [{
        "ID": "DS002", "Title": "Image user should not be root", "Description": " Runs as root. ",
        "Severity": "MEDIUM", "Resolution": " Add USER. ", "Status": "FAIL",
        "PrimaryURL": "https://avd.test/ds002", "References": ["https://ref.test/ds002"],
        "CauseMetadata": {"Provider": "Dockerfile", "Service": "general", "StartLine": 3, "EndLine": 4,
                          "Code": {"Lines": [{"Number": 3, "Content": "FROM alpine"}, {"Number": 4}, "junk"]}},
    }]}]))
    assert finding.title == "Image user should not be root"
    assert finding.description == "Runs as root."
    assert finding.severity == "Medium"
    assert finding.remediation == "Add USER."
    assert finding.identifiers == ["trivy-id:DS002"]
    assert finding.references == ["https://avd.test/ds002", "https://ref.test/ds002"]
    assert finding.source_tool == "trivy"
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "deploy/Dockerfile"),
        ("cause", "Provider: Dockerfile\nService: general\nCode snippet:\nFROM alpine"),
    ]
    observation, = finding.observations
    assert observation.host == "registry.test/app:1.0"
    assert observation.source_tool == "trivy"
    assert observation.physical_location is not None
    assert (observation.physical_location.uri, observation.physical_location.start_line,
            observation.physical_location.end_line) == ("deploy/Dockerfile", 3, 4)


def test_misconfiguration_cause_without_provider_and_with_text_code(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "main.tf", "Misconfigurations": [{
        "ID": "AVD-1", "Status": "FAIL", "CauseMetadata": {"Code": "resource x {}"}}]}]))
    assert [(e.type, e.data) for e in finding.evidence][1:] == [
        ("cause", "Provider: \nService: \nCode snippet:\nresource x {}"),
    ]
    assert [(o.location, o.physical_location.uri, o.region()) for o in finding.observations] == [(None, "main.tf", None)]
    assert finding.remediation is None


def test_misconfiguration_cause_that_is_not_an_object_is_kept_as_text(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "main.tf", "Misconfigurations": [{
        "ID": "AVD-2", "Status": "FAIL", "CauseMetadata": "line 7"}]}]))
    assert [(e.type, e.data) for e in finding.evidence][1:] == [("cause", "line 7")]


def test_misconfiguration_without_id_or_title(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Misconfigurations": [{"Status": "FAIL"}]}]))
    assert finding.title == "Unknown ID"
    assert finding.identifiers == []
    assert finding.description == ""


@pytest.mark.parametrize("status", ["PASS", "OK", "EXCEPTION", "SKIP", "NOT_APPLICABLE", " pass "])
def test_misconfiguration_that_is_not_a_failure_is_skipped(tmp_path, status):
    findings = _parse(tmp_path, _report([{"Target": "t", "Misconfigurations": [
        {"ID": "DS1", "Status": status}, {"ID": "DS2", "Status": "FAIL"}]}]))
    assert [f.identifiers for f in findings] == [["trivy-id:DS2"]]


def test_secret_field_mapping(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "config/.env", "Secrets": [{
        "RuleID": "aws-access-key-id", "Title": "AWS Access Key", "Severity": "HIGH",
        "Match": "AWS_KEY=AKIA****", "StartLine": 2, "EndLine": 2,
    }]}]))
    assert finding.title == "AWS Access Key"
    assert finding.severity == "High"
    assert finding.description == "Secret detected: aws-access-key-id"
    assert finding.identifiers == ["trivy-rule:aws-access-key-id"]
    assert finding.source_tool == "trivy"
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "config/.env"), ("match", "Match: AWS_KEY=AKIA****"),
    ]
    location = finding.observations[0].physical_location
    assert location is not None
    assert (location.uri, location.start_line, location.end_line) == ("config/.env", 2, 2)


def test_secret_without_rule_id_or_severity(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Secrets": [{"Title": "Key"}]}]))
    assert finding.severity == "Critical"
    assert finding.identifiers == []
    assert [e.type for e in finding.evidence] == ["target"]


def test_secret_carries_the_artifact_evidence(tmp_path):
    finding, = _parse(tmp_path, _report([{"Target": "t", "Secrets": [{"RuleID": "r"}]}],
                                        Metadata={"ImageID": "sha256:abc"}))
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("target", "t"), ("artifact", "Artifact: registry.test/app:1.0\nType: container_image\nImage ID: sha256:abc"),
    ]


def test_wrong_typed_entries_are_reported_and_later_entries_kept(tmp_path):
    with pytest.raises(PartialImportError) as excinfo:
        _parse(tmp_path, _report([
            "junk",
            {"Target": "t", "Vulnerabilities": ["junk", {"VulnerabilityID": "CVE-2024-0006", "PkgName": "p"}],
             "Misconfigurations": ["junk", {"ID": "DS3", "Status": "FAIL"}],
             "Secrets": ["junk", {"RuleID": "r1"}]},
        ]))
    assert str(excinfo.value) == (
        "Trivy result entry must be an object; Trivy vulnerability entry for t must be an object; "
        "Trivy misconfiguration entry for t must be an object; Trivy secret entry for t must be an object"
    )
    assert [f.identifiers for f in excinfo.value.findings] == [
        ["CVE-2024-0006"], ["trivy-id:DS3"], ["trivy-rule:r1"],
    ]


def test_secrets_that_are_not_a_list_are_reported(tmp_path):
    with pytest.raises(PartialImportError) as excinfo:
        _parse(tmp_path, _report([{"Target": "t", "Secrets": {"RuleID": "r"},
                                   "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0007"}]}]))
    assert str(excinfo.value) == "Trivy 'Secrets' for t must be a list"
    assert len(excinfo.value.findings) == 1


def test_secrets_null_is_not_an_error(tmp_path):
    assert _parse(tmp_path, _report([{"Target": "t", "Secrets": None}])) == []


def test_only_errors_raise_value_error_with_the_message(tmp_path):
    with pytest.raises(ValueError, match=r"^Trivy result entry must be an object$"):
        _parse(tmp_path, _report(["junk"]))


def test_legacy_list_assigns_language_packages_to_the_preceding_image(tmp_path):
    def result(target, vuln_id, **kind):
        return {"Target": target, **kind, "Vulnerabilities": [{"VulnerabilityID": vuln_id, "PkgName": "p"}]}

    findings = _parse(tmp_path, [
        result("img:1 (debian 12)", "CVE-2024-1001", Class="os-pkgs"),
        result("lock:json", "CVE-2024-1002", Class="lang-pkgs", Type="custom"),
        result("C:pkg", "CVE-2024-1003", Type="npm"),
        result("usr/lib/go.sum", "CVE-2024-1004"),
        result("other:2", "CVE-2024-1005", Type="Alpine"),
        result("srv/x:y", "CVE-2024-1006"),
        result("lib/a.jar", "CVE-2024-1007", Class="lang-pkgs"),
        result(".", "CVE-2024-1008"),
        result("", "CVE-2024-1009"),
        result("./", "CVE-2024-1010"),
        result(".\\", "CVE-2024-1011"),
    ])
    assert [(f.identifiers[0], f.hosts[0].ip, f.hosts[0].hostname) for f in findings] == [
        ("CVE-2024-1001", "unknown", "img:1 (debian 12)"),
        ("CVE-2024-1002", "unknown", "img:1 (debian 12)"),
        ("CVE-2024-1003", "unknown", "img:1 (debian 12)"),
        ("CVE-2024-1004", "unknown", "img:1 (debian 12)"),
        ("CVE-2024-1005", "unknown", "other:2"),
        ("CVE-2024-1006", "unknown", "srv/x:y"),
        ("CVE-2024-1007", "unknown", "lib/a.jar"),
        ("CVE-2024-1008", "local", "artifact"),
        ("CVE-2024-1009", "local", "artifact"),
        ("CVE-2024-1010", "local", "artifact"),
        ("CVE-2024-1011", "local", "artifact"),
    ]
