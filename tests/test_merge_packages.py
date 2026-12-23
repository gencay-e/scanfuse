"""--merge-packages: Trivy and Grype findings for one vulnerability in one package."""
import json

import pytest
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.parsers.base import package_name

IMAGE = "alpine:3.10"


def _trivy(*vulnerabilities, image=IMAGE):
    return {"SchemaVersion": 2, "ArtifactName": image, "ArtifactType": "container_image",
            "Results": [{"Target": image, "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": list(vulnerabilities)}]}


def _trivy_vuln(vuln_id, package, version, title, severity="HIGH", purl=None, **extra):
    return {"VulnerabilityID": vuln_id, "PkgName": package, "InstalledVersion": version, "Title": title,
            "Severity": severity, "Description": f"Long text of Trivy about {title}.",
            "PkgIdentifier": {"PURL": purl or f"pkg:apk/alpine/{package}@{version}"}, **extra}


def _grype(*matches, image=IMAGE):
    return {"matches": list(matches), "source": {"type": "image", "target": {"userInput": image}},
            "descriptor": {"name": "grype"}}


def _grype_match(vuln_id, package, version, severity="Critical", related=(), purl=None):
    return {"vulnerability": {"id": vuln_id, "severity": severity, "fix": {"versions": []}},
            "relatedVulnerabilities": [{"id": item} for item in related],
            "artifact": {"name": package, "version": version, "type": "apk",
                         "purl": purl or f"pkg:apk/alpine/{package}@{version}"}}


APK_TRIVY = _trivy_vuln("CVE-2021-36159", "apk-tools", "2.10.6-r0", "libfetch: out of bounds read", CweIDs=["CWE-125"])
APK_GRYPE = _grype_match("CVE-2021-36159", "apk-tools", "2.10.6-r0")


@pytest.fixture
def run(tmp_path):
    def _run(*reports, options=("--merge-packages",), name="out"):
        files = []
        for index, report in enumerate(reports):
            path = tmp_path / f"{name}-{index}.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            files.append(str(path))
        out = tmp_path / name
        result = CliRunner().invoke(app, [*files, "--format-out", "json", "-o", str(out), *options])
        assert result.exit_code == 0, result.output
        return json.loads((out / "report.json").read_text(encoding="utf-8"))
    return _run


def test_one_finding_with_the_data_of_both_tools(run):
    (finding,) = run(_trivy(APK_TRIVY), _grype(APK_GRYPE))["findings"]
    assert finding["title"] == "CVE-2021-36159 in apk-tools"
    assert finding["source_tool"] == "trivy, grype"
    assert finding["severity"] == "Critical"
    assert finding["identifiers"] == ["CVE-2021-36159", "CWE-125"]
    assert [host["hostname"] for host in finding["hosts"]] == [IMAGE]
    assert [s["title"] for s in finding["sources"]] == ["libfetch: out of bounds read", "CVE-2021-36159 in apk-tools"]
    assert finding["description"].startswith("Long text of Trivy")
    assert finding["merge"]["rule"] == "same vulnerability in the same package (--merge-packages)"
    assert finding["merge"]["key"]["identifiers"] == ["CVE-2021-36159"]


def test_markdown_shows_the_title_of_each_tool(run, tmp_path):
    run(_trivy(APK_TRIVY), _grype(APK_GRYPE))
    files = [str(tmp_path / f"out-{i}.json") for i in (0, 1)]
    result = CliRunner().invoke(app, [*files, "--merge-packages", "-o", str(tmp_path / "md")])
    assert result.exit_code == 0, result.output
    text = (tmp_path / "md" / "cve-2021-36159-in-apk-tools.md").read_text(encoding="utf-8")
    assert "### trivy\n\n**Title**: libfetch: out of bounds read\n\n**Severity**: High" in text
    assert text.count("**Title**") == 1


def test_off_by_default(run):
    findings = run(_trivy(APK_TRIVY), _grype(APK_GRYPE), options=())["findings"]
    assert [f["title"] for f in findings] == ["libfetch: out of bounds read", "CVE-2021-36159 in apk-tools"]


def test_input_order_only_changes_the_order_of_the_tools(run):
    one = run(_trivy(APK_TRIVY), _grype(APK_GRYPE), name="a")["findings"][0]
    two = run(_grype(APK_GRYPE), _trivy(APK_TRIVY), name="b")["findings"][0]
    for field in ("title", "severity", "description", "remediation", "cvss_score"):
        assert one[field] == two[field]


def test_other_package_or_other_cve_stays_separate(run):
    trivy = _trivy(APK_TRIVY, _trivy_vuln("CVE-2020-1", "a", "1", "x"), _trivy_vuln("CVE-2020-28928", "musl", "1.1", "musl: overflow"))
    grype = _grype(_grype_match("CVE-2021-30139", "apk-tools", "2.10.6-r0"), _grype_match("CVE-2020-28928", "musl-utils", "1.1"))
    findings = run(trivy, grype)["findings"]
    assert len(findings) == 5
    assert all("merge" not in f for f in findings)
    # The title that Trivy gave is not lost.
    assert "libfetch: out of bounds read" in findings[0]["description"]


def test_ghsa_of_grype_matches_the_cve_of_trivy(run):
    trivy = _trivy(_trivy_vuln("CVE-2021-44228", "org.apache.logging.log4j:log4j-core", "2.14.1", "log4j-core: RCE",
                               purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))
    grype = _grype(_grype_match("GHSA-jfh8-c2jp-5v3q", "log4j-core", "2.14.1", related=["CVE-2021-44228"],
                                purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))
    (finding,) = run(trivy, grype)["findings"]
    assert finding["title"] == "CVE-2021-44228 in org.apache.logging.log4j:log4j-core"
    assert "GHSA-jfh8-c2jp-5v3q" in finding["identifiers"]


def test_advisory_with_several_cves_keeps_its_own_id(run):
    match = _grype_match("ELSA-2021-1", "openssl", "1", related=["CVE-2021-3449", "CVE-2021-3450"])
    (finding,) = run(_grype(match))["findings"]
    assert finding["title"] == "ELSA-2021-1 in openssl"


def test_every_image_and_version_is_listed(run):
    other = _grype(_grype_match("CVE-2021-36159", "apk-tools", "2.10.4-r0"), image="alpine:3.9")
    (finding,) = run(_trivy(APK_TRIVY), _grype(APK_GRYPE), other)["findings"]
    assert [host["hostname"] for host in finding["hosts"]] == [IMAGE, "alpine:3.9"]
    assert {(e["data"].splitlines()[0], tuple(e["hosts"])) for e in finding["evidence"] if e["source"] == "grype"} == {
        ("apk-tools 2.10.6-r0", (IMAGE,)), ("apk-tools 2.10.4-r0", ("alpine:3.9",))}


def test_baseline_stays_unchanged_when_one_tool_stops_reporting(run, tmp_path):
    run(_trivy(APK_TRIVY), _grype(APK_GRYPE), name="before")
    baseline = ("--merge-packages", "--baseline", str(tmp_path / "before" / "report.json"))
    after = run(_trivy(), _grype(APK_GRYPE), name="after", options=baseline)
    assert [f["status"] for f in after["findings"]] == ["unchanged"]
    assert after["resolved"] == []
    fixed = run(_trivy(), _grype(), name="fixed", options=baseline)
    assert [f["title"] for f in fixed["resolved"]] == ["CVE-2021-36159 in apk-tools"]


def test_baseline_without_the_option_has_another_scope(run, tmp_path):
    run(_trivy(APK_TRIVY), _grype(APK_GRYPE), name="before", options=())
    after = run(_trivy(APK_TRIVY), _grype(APK_GRYPE), name="after",
                options=("--merge-packages", "--baseline", str(tmp_path / "before" / "report.json")))
    assert after["baseline_comparison"]["scope"] == "different"
    assert after["resolved"] == []


@pytest.mark.parametrize("name, purl, expected", [
    ("log4j-core", "pkg:maven/org.apache/log4j-core@1?type=jar", "org.apache:log4j-core"),
    ("log4j-core", "pkg:maven/log4j-core@1", "log4j-core"),
    ("My_Pkg", "pkg:pypi/my-pkg@1", "my-pkg"),
    ("@angular/core", "pkg:npm/%40angular/core@1", "@angular/core"),
    ("libssl1.1", None, "libssl1.1"),
    ("x", 5, "x"),
])
def test_package_name(name, purl, expected):
    assert package_name(name, purl) == expected
