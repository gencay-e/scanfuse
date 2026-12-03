"""CVSS version precedence for Grype and Trivy: V4 > V3 > V2, score and vector from one entry.

Expected values are literals copied from the input written in each test.
"""
import json
from pathlib import Path
from typing import Any

from scanfuse.parsers.grype import GrypeParser
from scanfuse.parsers.trivy import TrivyParser

V2_VEC = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
V3_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
V30_VEC = "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
V4_VEC = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"


def _trivy(tmp_path: Path, cvss: dict[str, Any]) -> tuple[float | None, str | None]:
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "demo", "Results": [{
        "Target": "demo", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2025-0001", "PkgName": "demo", "Severity": "HIGH", "CVSS": cvss},
        ],
    }]}), encoding="utf-8")
    (finding,) = TrivyParser().parse(str(path))
    return finding.cvss_score, finding.cvss_vector


def _grype(tmp_path: Path, vulnerability: dict[str, Any]) -> tuple[float | None, str | None]:
    path = tmp_path / "grype.json"
    path.write_text(json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2025-0001", "severity": "High", **vulnerability},
        "artifact": {"name": "demo", "version": "1.0"},
    }]}), encoding="utf-8")
    (finding,) = GrypeParser().parse(str(path))
    return finding.cvss_score, finding.cvss_vector


# Trivy


def test_trivy_v3_beats_higher_v2(tmp_path: Path) -> None:
    cvss = {"nvd": {"V2Score": 7.5, "V2Vector": V2_VEC, "V3Score": 6.1, "V3Vector": V3_VEC}}
    assert _trivy(tmp_path, cvss) == (6.1, V3_VEC)


def test_trivy_v4_beats_higher_v3_and_v2(tmp_path: Path) -> None:
    cvss = {"nvd": {
        "V2Score": 7.5, "V2Vector": V2_VEC,
        "V3Score": 6.1, "V3Vector": V3_VEC,
        "V40Score": 5.3, "V40Vector": V4_VEC,
    }}
    assert _trivy(tmp_path, cvss) == (5.3, V4_VEC)


def test_trivy_version_precedes_vendor(tmp_path: Path) -> None:
    # NVD only has V3 and V2; a V4 score of another vendor still wins.
    cvss = {
        "nvd": {"V2Score": 9.3, "V2Vector": V2_VEC, "V3Score": 9.8, "V3Vector": V3_VEC},
        "redhat": {"V40Score": 5.3, "V40Vector": V4_VEC},
    }
    assert _trivy(tmp_path, cvss) == (5.3, V4_VEC)


def test_trivy_nvd_preferred_within_same_version(tmp_path: Path) -> None:
    cvss = {
        "ghsa": {"V3Score": 8.8, "V3Vector": V30_VEC},
        "nvd": {"V3Score": 6.1, "V3Vector": V3_VEC},
        "redhat": {"V2Score": 10.0, "V2Vector": V2_VEC},
    }
    assert _trivy(tmp_path, cvss) == (6.1, V3_VEC)


def test_trivy_mixed_vendors_highest_score_in_best_version(tmp_path: Path) -> None:
    cvss = {
        "redhat": {"V3Score": 6.1, "V3Vector": V3_VEC, "V2Score": 9.0, "V2Vector": V2_VEC},
        "ghsa": {"V3Score": 6.5, "V3Vector": V30_VEC},
        "bitnami": {"V2Score": 10.0, "V2Vector": V2_VEC},
    }
    assert _trivy(tmp_path, cvss) == (6.5, V30_VEC)


def test_trivy_equal_scores_tie_broken_alphabetically(tmp_path: Path) -> None:
    cvss = {
        "redhat": {"V3Score": 6.1, "V3Vector": V3_VEC},
        "ghsa": {"V3Score": 6.1, "V3Vector": V30_VEC},
    }
    assert _trivy(tmp_path, cvss) == (6.1, V30_VEC)


def test_trivy_v2_only_fallback(tmp_path: Path) -> None:
    cvss = {"nvd": {"V2Score": 7.5, "V2Vector": V2_VEC}, "redhat": {"V2Score": 4.3, "V2Vector": "AV:N/AC:M/Au:N/C:N/I:P/A:N"}}
    assert _trivy(tmp_path, cvss) == (7.5, V2_VEC)


def test_trivy_invalid_v3_and_v4_fall_back_to_v2(tmp_path: Path) -> None:
    cvss = {"nvd": {
        "V40Score": 11.0, "V40Vector": V4_VEC,
        "V3Score": "N/A", "V3Vector": V3_VEC,
        "V2Score": 7.5, "V2Vector": V2_VEC,
    }}
    assert _trivy(tmp_path, cvss) == (7.5, V2_VEC)


def test_trivy_invalid_scores_keep_newest_vector_only(tmp_path: Path) -> None:
    cvss = {"nvd": {"V3Score": -1, "V3Vector": V3_VEC, "V2Score": "high", "V2Vector": V2_VEC}}
    assert _trivy(tmp_path, cvss) == (None, V3_VEC)


# Grype


def test_grype_v3_beats_higher_v2(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"version": "2.0", "vector": V2_VEC, "metrics": {"baseScore": 7.5}},
        {"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": 6.1}},
    ]}
    assert _grype(tmp_path, vuln) == (6.1, V3_VEC)


def test_grype_v4_beats_higher_v3_and_v2(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"version": "2.0", "vector": V2_VEC, "metrics": {"baseScore": 7.5}},
        {"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": 6.1}},
        {"version": "4.0", "vector": V4_VEC, "metrics": {"baseScore": 5.3}},
    ]}
    assert _grype(tmp_path, vuln) == (5.3, V4_VEC)


def test_grype_legacy_v3_object_beats_higher_legacy_v2_object(tmp_path: Path) -> None:
    vuln = {
        "cvssV2": {"baseScore": 7.5, "vector": V2_VEC},
        "cvssV3": {"baseScore": 6.1, "vector": V3_VEC},
    }
    assert _grype(tmp_path, vuln) == (6.1, V3_VEC)


def test_grype_mixed_forms_and_vendors(tmp_path: Path) -> None:
    vuln = {
        "cvss": [
            {"source": "nvd@nist.gov", "type": "Primary", "version": "3.1", "vector": V3_VEC,
             "metrics": {"baseScore": 6.1}},
            {"source": "ghsa", "type": "Secondary", "version": "3.0", "vector": V30_VEC,
             "metrics": {"baseScore": 6.5}},
            {"source": "nvd@nist.gov", "type": "Primary", "version": "2.0", "vector": V2_VEC,
             "metrics": {"baseScore": 10.0}},
        ],
        "cvssV2": {"baseScore": 9.0, "vector": V2_VEC},
    }
    assert _grype(tmp_path, vuln) == (6.5, V30_VEC)


def test_grype_version_from_vector_prefix(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"vector": V2_VEC, "metrics": {"baseScore": 7.5}},
        {"vector": V3_VEC, "metrics": {"baseScore": 6.1}},
    ]}
    assert _grype(tmp_path, vuln) == (6.1, V3_VEC)


def test_grype_equal_scores_first_entry_wins(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"version": "3.0", "vector": V30_VEC, "metrics": {"baseScore": 6.1}},
        {"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": 6.1}},
    ]}
    assert _grype(tmp_path, vuln) == (6.1, V30_VEC)


def test_grype_invalid_v4_and_v3_fall_back_to_v2(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"version": "4.0", "vector": V4_VEC, "metrics": {"baseScore": 10.5}},
        {"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": "6.1"}},
        {"version": "2.0", "vector": V2_VEC, "metrics": {"baseScore": 7.5}},
    ]}
    assert _grype(tmp_path, vuln) == (7.5, V2_VEC)


def test_grype_score_without_vector_is_not_paired_with_other_vector(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"version": "3.1", "metrics": {"baseScore": 6.1}},
        {"version": "2.0", "vector": V2_VEC, "metrics": {"baseScore": 7.5}},
    ]}
    assert _grype(tmp_path, vuln) == (6.1, None)


def test_grype_v2_vector_without_version_ranks_above_unknown(tmp_path: Path) -> None:
    vuln = {"cvss": [
        {"vector": V2_VEC, "metrics": {"baseScore": 7.5}},
        {"metrics": {"baseScore": 9.5}},
    ]}
    assert _grype(tmp_path, vuln) == (7.5, V2_VEC)


def test_grype_v4_entry_beats_higher_legacy_v3_object(tmp_path: Path) -> None:
    vuln = {"cvss": [{"version": "4.0", "vector": V4_VEC, "metrics": {"baseScore": 5.3}}],
            "cvssV3": {"baseScore": 9.8, "vector": V3_VEC}}
    assert _grype(tmp_path, vuln) == (5.3, V4_VEC)


def test_grype_cvss_data_key_is_read(tmp_path: Path) -> None:
    vuln = {"cvssData": [{"version": "3.1", "vector": V3_VEC, "baseScore": 6.1}]}
    assert _grype(tmp_path, vuln) == (6.1, V3_VEC)


def test_grype_vector_string_does_not_hide_later_entries(tmp_path: Path) -> None:
    vuln = {"cvss": V30_VEC, "cvssData": V4_VEC, "cvssV3": {"baseScore": 6.1, "vector": V3_VEC}}
    assert _grype(tmp_path, vuln) == (6.1, V3_VEC)


def test_grype_vector_strings_without_scores_keep_the_highest_version(tmp_path: Path) -> None:
    assert _grype(tmp_path, {"cvss": V30_VEC, "cvssData": V4_VEC}) == (None, V4_VEC)
    assert _grype(tmp_path, {"cvss": [{"version": "3.1", "vector": V3_VEC},
                                      {"version": "3.0", "vector": V30_VEC}]}) == (None, V3_VEC)


def test_grype_score_bounds(tmp_path: Path) -> None:
    assert _grype(tmp_path, {"cvss": [{"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": 0.0}}]}) \
        == (0.0, V3_VEC)
    assert _grype(tmp_path, {"cvss": [{"version": "3.1", "vector": V3_VEC, "metrics": {"baseScore": 10.0}}]}) \
        == (10.0, V3_VEC)
