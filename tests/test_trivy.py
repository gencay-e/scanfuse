"""Asset identity of Trivy findings: ArtifactName and report metadata, not Target paths."""
import json
from pathlib import Path

import pytest

from scanfuse.parsers.trivy import TrivyParser


def _parse(tmp_path: Path, payload: object):
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return TrivyParser().parse(str(path))


def _vuln(vuln_id: str) -> dict:
    return {"VulnerabilityID": vuln_id, "PkgName": "pkg", "InstalledVersion": "1.0", "Severity": "HIGH"}


def _hosts(findings) -> list[tuple[str, str | None]]:
    return [(f.hosts[0].ip, f.hosts[0].hostname) for f in findings]


def test_container_image_asset_is_artifact_name_not_target(tmp_path):
    findings = _parse(tmp_path, {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example/shop/web:1.4",
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "RepoTags": ["registry.example/shop/web:1.4"],
            "RepoDigests": ["registry.example/shop/web@sha256:2222222222222222222222222222222222222222222222222222222222222222"],
        },
        "Results": [
            {"Target": "registry.example/shop/web:1.4 (debian 12.5)", "Class": "os-pkgs", "Type": "debian",
             "Vulnerabilities": [_vuln("CVE-2025-1001")]},
            {"Target": "srv/app/package-lock.json", "Class": "lang-pkgs", "Type": "npm",
             "Vulnerabilities": [_vuln("CVE-2025-1002")]},
            {"Target": "srv/app/.env", "Class": "secret",
             "Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL"}]},
        ],
    })

    assert _hosts(findings) == [("unknown", "registry.example/shop/web:1.4")] * 3
    assert [f.evidence[0].data for f in findings] == [
        "registry.example/shop/web:1.4 (debian 12.5)",
        "srv/app/package-lock.json",
        "srv/app/.env",
    ]
    artifact = [e.data for e in findings[1].evidence if e.type == "artifact"]
    assert artifact == [
        "Artifact: registry.example/shop/web:1.4\n"
        "Type: container_image\n"
        "Image ID: sha256:1111111111111111111111111111111111111111111111111111111111111111\n"
        "Repo digests: registry.example/shop/web@sha256:2222222222222222222222222222222222222222222222222222222222222222"
    ]


@pytest.mark.parametrize(("artifact_type", "artifact_name"), [
    ("filesystem", "/home/ci/shop"),
    ("repository", "https://git.example/shop.git"),
])
def test_filesystem_and_repository_asset_is_artifact_name(tmp_path, artifact_type, artifact_name):
    findings = _parse(tmp_path, {
        "SchemaVersion": 2,
        "ArtifactName": artifact_name,
        "ArtifactType": artifact_type,
        "Results": [
            {"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip", "Vulnerabilities": [_vuln("CVE-2025-2001")]},
            {"Target": "deploy/Dockerfile", "Class": "config", "Type": "dockerfile",
             "Misconfigurations": [{"ID": "DS002", "Title": "Image user should not be root", "Severity": "HIGH", "Status": "FAIL"}]},
        ],
    })

    assert _hosts(findings) == [("unknown", artifact_name)] * 2
    assert [f.evidence[0].data for f in findings] == ["requirements.txt", "deploy/Dockerfile"]
    assert all(e.type != "artifact" for f in findings for e in f.evidence)


def test_filesystem_scan_of_current_directory_is_local_asset(tmp_path):
    (finding,) = _parse(tmp_path, {
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "ArtifactType": "filesystem",
        "Results": [{"Target": "go.sum", "Vulnerabilities": [_vuln("CVE-2025-2002")]}],
    })
    assert _hosts([finding]) == [("local", "filesystem")]


def test_legacy_list_still_separates_independent_targets(tmp_path):
    findings = _parse(tmp_path, [
        {"Target": "shop-web:1.4 (alpine 3.19.1)", "Class": "os-pkgs", "Type": "alpine",
         "Vulnerabilities": [_vuln("CVE-2025-3001")]},
        {"Target": "shop-worker:2.0 (debian 12.5)", "Class": "os-pkgs", "Type": "debian",
         "Vulnerabilities": [_vuln("CVE-2025-3002")]},
    ])
    assert _hosts(findings) == [
        ("unknown", "shop-web:1.4 (alpine 3.19.1)"),
        ("unknown", "shop-worker:2.0 (debian 12.5)"),
    ]
    assert all(e.type != "artifact" for f in findings for e in f.evidence)


@pytest.mark.parametrize(("metadata", "expected"), [
    ({"RepoTags": ["shop/web:1.4"], "RepoDigests": ["shop/web@sha256:3333"], "ImageID": "sha256:4444"},
     ("unknown", "shop/web:1.4")),
    ({"RepoTags": [], "RepoDigests": ["shop/web@sha256:3333"], "ImageID": "sha256:4444"},
     ("unknown", "shop/web@sha256:3333")),
    ({"ImageID": "sha256:4444"}, ("unknown", "sha256:4444")),
    ({}, ("local", "container_image")),
])
def test_missing_artifact_name_falls_back_to_metadata_then_type(tmp_path, metadata, expected):
    (finding,) = _parse(tmp_path, {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": metadata,
        "Results": [{"Target": "usr/lib/libssl.so.3", "Vulnerabilities": [_vuln("CVE-2025-4001")]}],
    })
    assert _hosts([finding]) == [expected]
    assert finding.evidence[0].data == "usr/lib/libssl.so.3"


def test_missing_artifact_name_type_and_metadata_is_local_artifact(tmp_path):
    findings = _parse(tmp_path, {
        "SchemaVersion": 2,
        "Results": [
            {"Target": "a/requirements.txt", "Vulnerabilities": [_vuln("CVE-2025-5001")]},
            {"Target": "b/requirements.txt", "Vulnerabilities": [_vuln("CVE-2025-5002")]},
        ],
    })
    assert _hosts(findings) == [("local", "artifact")] * 2
