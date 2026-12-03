"""CVSS version precedence when findings of several tools are merged: v4.0 > v3 > v2 > unknown.

Expected values are literals copied from the input written in each test.
"""
import json

from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.models import Finding
from scanfuse.utils import cvss_version, deduplicate_findings

V2_VEC = "CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P"
V3_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
V4_VEC = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"

NESSUS_V2 = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="r">
<ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
<ReportItem port="0" protocol="tcp" severity="3" pluginID="900" pluginName="openssl: buffer overflow">
<description>Nessus text</description>
<cvss_base_score>7.5</cvss_base_score>
<cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P</cvss_vector>
<cve>CVE-2024-0001</cve>
</ReportItem></ReportHost></Report></NessusClientData_v2>
"""

TRIVY_V3 = {
    "SchemaVersion": 2, "ArtifactName": "shop:1.0",
    "Results": [{"Target": "shop:1.0 (debian 12)", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.1",
        "Title": "openssl: buffer overflow", "Severity": "MEDIUM",
        "CVSS": {"nvd": {"V3Score": 6.1, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}},
    }]}],
}


def _finding(tool: str, score: float | None, vector: str | None) -> Finding:
    return Finding(title="Same issue", severity="High", description=f"{tool} text", source_tool=tool,
                   identifiers=["CVE-2024-0001"], cvss_score=score, cvss_vector=vector)


def test_nessus_v2_7_5_loses_to_trivy_v3_6_1(tmp_path):
    nessus = tmp_path / "scan.nessus"
    nessus.write_text(NESSUS_V2, encoding="utf-8")
    trivy = tmp_path / "image.json"
    trivy.write_text(json.dumps(TRIVY_V3), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [str(nessus), str(trivy), "--format-out", "markdown", "-o", str(out)])
    assert result.exit_code == 0, result.output
    detail = (out / "openssl-buffer-overflow.md").read_text(encoding="utf-8").replace("\\", "")
    assert "**CVSS Score**: 6.1 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)" in detail
    assert "- CVSS: 6.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (v3.1) from trivy (image.json)" in detail
    # The severity still is the highest reported one.
    assert "- Severity: High from nessus (scan.nessus)" in detail


def test_merge_json_names_cvss_version_and_source(tmp_path):
    nessus = tmp_path / "scan.nessus"
    nessus.write_text(NESSUS_V2, encoding="utf-8")
    trivy = tmp_path / "image.json"
    trivy.write_text(json.dumps(TRIVY_V3), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [str(nessus), str(trivy), "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    (finding,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert (finding["cvss_score"], finding["cvss_vector"]) == (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert finding["merge"]["cvss"] == {"source_tool": "trivy", "input_file": "image.json", "score": 6.1,
                                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "version": "3.1"}


def test_v4_beats_higher_v3_and_v2():
    (merged,) = deduplicate_findings([
        _finding("nessus", 9.8, V2_VEC), _finding("trivy", 8.8, V3_VEC), _finding("grype", 5.3, V4_VEC),
    ])
    assert (merged.cvss_score, merged.cvss_vector) == (5.3, V4_VEC)
    assert merged.merge is not None and merged.merge.cvss is not None
    assert (merged.merge.cvss.source_tool, merged.merge.cvss.version) == ("grype", "4.0")


def test_highest_score_wins_within_one_version():
    (merged,) = deduplicate_findings([
        _finding("trivy", 6.1, V3_VEC),
        _finding("grype", 7.2, "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    ])
    assert (merged.cvss_score, merged.cvss_vector) == (7.2, "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")


def test_unknown_version_ranks_below_v2():
    (merged,) = deduplicate_findings([_finding("nuclei", 9.9, None), _finding("nessus", 5.0, "AV:N/AC:L/Au:N/C:P/I:N/A:N")])
    assert (merged.cvss_score, merged.cvss_vector) == (5.0, "AV:N/AC:L/Au:N/C:P/I:N/A:N")
    assert merged.merge is not None and merged.merge.cvss is not None
    assert merged.merge.cvss.version == "2.0"


def test_without_scores_the_newest_vector_is_kept():
    (merged,) = deduplicate_findings([_finding("nessus", None, V2_VEC), _finding("trivy", None, V3_VEC)])
    assert (merged.cvss_score, merged.cvss_vector) == (None, V3_VEC)


def test_cvss_version_from_vector_prefix():
    assert [cvss_version(v) for v in (
        V4_VEC, V3_VEC, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", V2_VEC,
        "AV:N/AC:L/Au:N/C:P/I:P/A:P", "(AV:N/AC:M/Au:S/C:N/I:P/A:N)", "AV:N/AC:L/PR:N", None,
    )] == ["4.0", "3.1", "3.0", "2.0", "2.0", "2.0", None, None]
