import csv
import itertools
import json
from pathlib import Path

from pypdf import PdfReader
from typer.testing import CliRunner

from scanfuse.cli import app

runner = CliRunner()
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "public" / "extended"


def test_s01_trivy_legacy_list_keeps_separate_hosts_and_modern_object_groups(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps([
        {"Target": "app-a:1", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "Title": "Finding A", "Severity": "HIGH"}]},
        {"Target": "app-b:2", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0002", "Title": "Finding B", "Severity": "LOW"}]},
    ]), encoding="utf-8")

    out_all = tmp_path / "out_all"
    res = runner.invoke(app, [str(legacy), "-f", "trivy", "--format-out", "json", "-o", str(out_all)])
    assert res.exit_code == 0, res.stdout
    findings = json.loads((out_all / "report.json").read_text(encoding="utf-8"))["findings"]
    by_title = {f["title"]: f for f in findings}
    assert by_title["Finding A"]["hosts"][0]["hostname"] == "app-a:1"
    assert by_title["Finding B"]["hosts"][0]["hostname"] == "app-b:2"

    out_b = tmp_path / "out_b"
    res_b = runner.invoke(app, [str(legacy), "-f", "trivy", "--host", "app-b:2", "--format-out", "json", "-o", str(out_b)])
    assert res_b.exit_code == 0, res_b.stdout
    b_findings = json.loads((out_b / "report.json").read_text(encoding="utf-8"))["findings"]
    assert [f["title"] for f in b_findings] == ["Finding B"]

    # Modern single-artifact form keeps artifact identity across multiple package targets.
    modern = tmp_path / "modern.json"
    modern.write_text(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": "img:latest",
        "Results": [
            {"Target": "os-pkgs", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "Title": "Finding A", "Severity": "HIGH"}]},
            {"Target": "app/package-lock.json", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0002", "Title": "Finding B", "Severity": "LOW"}]},
        ],
    }), encoding="utf-8")
    out_m = tmp_path / "out_modern"
    res_m = runner.invoke(app, [str(modern), "-f", "trivy", "--format-out", "json", "-o", str(out_m)])
    assert res_m.exit_code == 0, res_m.stdout
    m_findings = json.loads((out_m / "report.json").read_text(encoding="utf-8"))["findings"]
    assert all(f["hosts"][0]["hostname"] == "img:latest" for f in m_findings)


def test_s02_sarif_baseline_state_absent_goes_to_resolved_not_active(tmp_path: Path) -> None:
    sarif_path = tmp_path / "states.sarif"
    sarif_path.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "demo"}},
            "results": [
                {"ruleId": "R-ABSENT", "level": "error", "message": {"text": "Old"}, "baselineState": "absent"},
                {"ruleId": "R-NEW", "level": "warning", "message": {"text": "New"}, "baselineState": "new"},
                {"ruleId": "R-UNCH", "level": "note", "message": {"text": "Same"}, "baselineState": "unchanged"},
                {"ruleId": "R-UPD", "level": "note", "message": {"text": "Upd"}, "baselineState": "updated"},
            ],
        }],
    }), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(sarif_path), "-f", "sarif", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert [f["title"] for f in payload["findings"]] == ["R-NEW", "R-UNCH", "R-UPD"]
    assert [f["status"] for f in payload["findings"]] == ["new", "unchanged", "unchanged"]
    assert [f["title"] for f in payload["resolved"]] == ["R-ABSENT"]
    assert payload["resolved"][0]["status"] == "resolved"


def test_s03_and_multi_format_replace_empty_run_updates_all_views(tmp_path: Path) -> None:
    first = tmp_path / "first.sarif"
    first.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "demo"}}, "results": [{"ruleId": "R1", "level": "error", "message": {"text": "Active"}}]}],
    }), encoding="utf-8")
    empty = tmp_path / "empty.sarif"
    empty.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "demo"}}, "results": []}],
    }), encoding="utf-8")

    for fmt in ("json", "csv", "sarif", "markdown", "pdf"):
        out = tmp_path / f"out_{fmt}"
        assert runner.invoke(app, [str(first), "-f", "sarif", "--format-out", fmt, "-o", str(out)]).exit_code == 0
        res = runner.invoke(app, [str(empty), "-f", "sarif", "--format-out", fmt, "-o", str(out), "--replace"])
        assert res.exit_code == 0, f"{fmt}: {res.stdout}"

    assert json.loads((tmp_path / "out_json" / "report.json").read_text(encoding="utf-8"))["findings"] == []
    assert list(csv.reader((tmp_path / "out_csv" / "report.csv").open(encoding="utf-8")))[1:] == []
    assert json.loads((tmp_path / "out_sarif" / "report.sarif").read_text(encoding="utf-8"))["runs"][0]["results"] == []
    md_dir = tmp_path / "out_markdown"
    assert (md_dir / "index.md").exists()
    assert list(md_dir.glob("r1*.md")) == []
    assert "0" in (md_dir / "index.md").read_text(encoding="utf-8")
    assert "No findings" in (md_dir / "report.html").read_text(encoding="utf-8") or "0" in (md_dir / "report.html").read_text(encoding="utf-8")
    pdf_text = "\n".join(p.extract_text() for p in PdfReader(tmp_path / "out_pdf" / "report.pdf").pages)
    assert "Total Findings: 0" in pdf_text or "0 findings" in pdf_text.lower() or "r1" not in pdf_text.lower()


def test_s04_csv_status_sidecar_distinguishes_clean_empty_vs_failed_empty(tmp_path: Path) -> None:
    empty = tmp_path / "empty.sarif"
    empty.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "demo"}}, "results": []}],
    }), encoding="utf-8")
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("unknown_setting_xyz: true\n", encoding="utf-8")

    out_bad = tmp_path / "out_bad"
    res_bad = runner.invoke(app, [str(empty), "-f", "sarif", "-c", str(bad_cfg), "--format-out", "csv", "-o", str(out_bad)])
    assert res_bad.exit_code == 1
    bad_status = json.loads((out_bad / "report.csv.status.json").read_text(encoding="utf-8"))
    assert bad_status["complete"] is False
    assert bad_status["finding_count"] == 0
    assert bad_status["errors"]

    out_ok = tmp_path / "out_ok"
    res_ok = runner.invoke(app, [str(empty), "-f", "sarif", "--format-out", "csv", "-o", str(out_ok), "--replace"])
    assert res_ok.exit_code == 0
    ok_status = json.loads((out_ok / "report.csv.status.json").read_text(encoding="utf-8"))
    assert ok_status["schema_version"] == 2
    assert ok_status["complete"] is True
    assert ok_status["finding_count"] == 0
    assert ok_status["errors"] == []


def test_s07_and_s08_sarif_logical_locations_and_extension_rules(tmp_path: Path) -> None:
    sarif_path = tmp_path / "ext_logical.sarif"
    sarif_path.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "scanner",
                    "rules": [{
                        "id": "PLUGIN01",
                        "defaultConfiguration": {"level": "note"},
                        "messageStrings": {"sample": {"text": "Driver rule {0}"}},
                    }],
                },
                "extensions": [{
                    "name": "my-plugin",
                    "rules": [{
                        "id": "PLUGIN01",
                        "defaultConfiguration": {"level": "error"},
                        "messageStrings": {"sample": {"text": "Extension issue in {0}"}},
                    }],
                }],
            },
            "results": [
                {
                    "ruleId": "PLUGIN01",
                    "rule": {"id": "PLUGIN01", "toolComponent": {"index": 0}},
                    "message": {"id": "sample", "arguments": ["alpha"]},
                    "locations": [{"logicalLocations": [{"fullyQualifiedName": "example.alpha", "kind": "function"}]}],
                },
                {
                    "ruleId": "PLUGIN01",
                    "rule": {"id": "PLUGIN01", "toolComponent": {"index": 0}},
                    "message": {"id": "sample", "arguments": ["beta"]},
                    "locations": [{"logicalLocations": [{"fullyQualifiedName": "example.beta", "kind": "function"}]}],
                },
            ],
        }],
    }), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(sarif_path), "-f", "sarif", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    findings = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 2
    assert all(f["severity"] == "High" for f in findings)
    assert all("Extension issue in " in f["description"] for f in findings)
    locs = {f["observations"][0]["location"] for f in findings}
    assert locs == {"example.alpha", "example.beta"}


def test_s11_host_alias_invariance_on_nessus(tmp_path: Path) -> None:
    src = tmp_path / "input.nessus"
    src.write_text(
        '<NessusClientData_v2><Report name="demo"><ReportHost name="worker.example">'
        '<HostProperties><tag name="host-ip">192.0.2.11</tag></HostProperties>'
        '<ReportItem pluginName="Demo Plugin" pluginID="111" port="0" severity="2"/>'
        '</ReportHost></Report></NessusClientData_v2>',
        encoding="utf-8",
    )
    out_name = tmp_path / "by_name"
    out_ip = tmp_path / "by_ip"
    assert runner.invoke(app, [str(src), "-f", "nessus", "--host", "worker.example", "--format-out", "json", "-o", str(out_name)]).exit_code == 0
    assert runner.invoke(app, [str(src), "-f", "nessus", "--host", "192.0.2.11", "--format-out", "json", "-o", str(out_ip)]).exit_code == 0
    by_name = json.loads((out_name / "report.json").read_text(encoding="utf-8"))["findings"]
    by_ip = json.loads((out_ip / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(by_name) == len(by_ip) == 1
    assert by_name == by_ip
    assert by_name[0]["hosts"][0]["hostname"] == "worker.example"
    assert by_name[0]["hosts"][0]["ip"] == "192.0.2.11"


def test_s12_trivy_cvss_key_order_and_finding_order_invariance(tmp_path: Path) -> None:
    scores = []
    vectors = []
    for idx, pairs in enumerate([
        [("redhat", 4.2, "CVSS:3.1/AV:L"), ("ghsa", 7.1, "CVSS:3.1/AV:N")],
        [("ghsa", 7.1, "CVSS:3.1/AV:N"), ("redhat", 4.2, "CVSS:3.1/AV:L")],
    ]):
        vuln = {
            "VulnerabilityID": "CVE-2025-0001",
            "PkgName": "demo",
            "Severity": "HIGH",
            "CVSS": {k: {"V3Score": s, "V3Vector": v} for k, s, v in pairs},
        }
        src = tmp_path / f"trivy_{idx}.json"
        src.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "demo", "Results": [{"Target": "demo", "Vulnerabilities": [vuln]}]}), encoding="utf-8")
        out = tmp_path / f"out_{idx}"
        assert runner.invoke(app, [str(src), "-f", "trivy", "--format-out", "json", "-o", str(out)]).exit_code == 0
        f = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"][0]
        scores.append(f["cvss_score"])
        vectors.append(f["cvss_vector"])
    assert scores == [7.1, 7.1]
    assert vectors == ["CVSS:3.1/AV:N", "CVSS:3.1/AV:N"]

    # Input finding permutation invariance across distinct vulnerabilities
    vulns = [
        {"VulnerabilityID": "CVE-2025-1001", "Title": "Alpha", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-2025-1002", "Title": "Beta", "Severity": "MEDIUM"},
        {"VulnerabilityID": "CVE-2025-1003", "Title": "Gamma", "Severity": "LOW"},
    ]
    baseline_set = None
    for p_idx, perm in enumerate(itertools.permutations(vulns)):
        src = tmp_path / f"perm_{p_idx}.json"
        src.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "demo", "Results": [{"Target": "demo", "Vulnerabilities": list(perm)}]}), encoding="utf-8")
        out = tmp_path / f"perm_out_{p_idx}"
        assert runner.invoke(app, [str(src), "-f", "trivy", "--format-out", "json", "-o", str(out)]).exit_code == 0
        sig = sorted((f["title"], f["severity"], tuple(f["identifiers"])) for f in json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"])
        if baseline_set is None:
            baseline_set = sig
        else:
            assert sig == baseline_set


def test_s13_grype_legacy_cvss_v2_and_links_oracle(tmp_path: Path) -> None:
    out = tmp_path / "grype_out"
    res = runner.invoke(app, [str(FIXTURES / "grype.json"), "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    findings = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 1
    first = findings[0]
    # Literal expected values read directly from tests/fixtures/public/extended/grype.json
    assert first["cvss_score"] == 5.8
    assert first["cvss_vector"] == "AV:N/AC:M/Au:N/C:P/I:N/A:P"
    assert first["references"] == ["https://security-tracker.debian.org/tracker/CVE-2019-13115"]


def test_multi_format_finding_count_invariant(tmp_path: Path) -> None:
    src = FIXTURES / "semgrep.json"
    counts: dict[str, int] = {}
    for fmt in ("json", "csv", "sarif", "markdown", "pdf"):
        out = tmp_path / f"all_{fmt}"
        res = runner.invoke(app, [str(src), "-f", "semgrep", "--format-out", fmt, "-o", str(out)])
        assert res.exit_code == 0, res.stdout

    counts["json"] = len(json.loads((tmp_path / "all_json" / "report.json").read_text(encoding="utf-8"))["findings"])
    with (tmp_path / "all_csv" / "report.csv").open(encoding="utf-8") as fh:
        counts["csv"] = len(list(csv.reader(fh))) - 1
    counts["sarif"] = len(json.loads((tmp_path / "all_sarif" / "report.sarif").read_text(encoding="utf-8"))["runs"][0]["results"])
    md_files = [p for p in (tmp_path / "all_markdown").glob("*.md") if p.name != "index.md"]
    counts["markdown"] = len(md_files)
    html_text = (tmp_path / "all_markdown" / "report.html").read_text(encoding="utf-8")
    counts["html"] = html_text.count('class="finding-block"')
    pdf_text = "\n".join(p.extract_text() for p in PdfReader(tmp_path / "all_pdf" / "report.pdf").pages)
    assert str(counts["json"]) in pdf_text
    assert counts["json"] > 0
    assert counts["csv"] == counts["json"]
    assert counts["sarif"] == counts["json"]
    assert counts["markdown"] == counts["json"]
    assert counts["html"] == counts["json"]


def test_f1_trivy_legacy_image_keeps_lang_pkgs_attached_to_os_host(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy_img.json"
    legacy.write_text(json.dumps([
        {
            "Target": "myapp:1.0 (debian 10.4)",
            "Class": "os-pkgs",
            "Type": "debian",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "Title": "OS Vuln", "Severity": "HIGH"}],
        },
        {
            "Target": "usr/local/lib/python3.8/site-packages/Django-2.2.dist-info/METADATA",
            "Class": "lang-pkgs",
            "Type": "python-pkg",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0002", "Title": "Django Vuln", "Severity": "HIGH"}],
        },
    ]), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(legacy), "-f", "trivy", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    findings = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 2
    assert all(f["hosts"][0]["hostname"] == "myapp:1.0 (debian 10.4)" for f in findings)
    django = next(f for f in findings if f["title"] == "Django Vuln")
    assert any("Django-2.2.dist-info/METADATA" in ev["data"] for ev in django["evidence"])


def test_f2_grype_never_pairs_unvectored_high_score_with_foreign_vector(tmp_path: Path) -> None:
    grype_path = tmp_path / "mixed_cvss.json"
    grype_path.write_text(json.dumps({
        "matches": [{
            "vulnerability": {
                "id": "CVE-2025-9999",
                "severity": "Critical",
                "cvss": [
                    {"version": "3.1", "metrics": {"baseScore": 9.8}},
                    {"version": "3.1", "metrics": {"baseScore": 1.8}, "vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L"},
                ],
            },
            "artifact": {"name": "demo", "version": "1.0"},
        }]
    }), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(grype_path), "-f", "grype", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    finding = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"][0]
    assert finding["cvss_score"] == 9.8
    assert finding["cvss_vector"] is None


def test_f4_sarif_resolves_run_logical_location_indices(tmp_path: Path) -> None:
    sarif_path = tmp_path / "logical_idx.sarif"
    sarif_path.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "demo"}},
            "logicalLocations": [
                {"fullyQualifiedName": "pkg.A.run", "kind": "function"},
                {"fullyQualifiedName": "pkg.B.run", "kind": "function"},
            ],
            "results": [
                {"ruleId": "R1", "level": "error", "message": {"text": "Hit"}, "locations": [{"logicalLocations": [{"index": 0}]}]},
                {"ruleId": "R1", "level": "error", "message": {"text": "Hit"}, "locations": [{"logicalLocations": [{"index": 1}]}]},
            ],
        }],
    }), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(sarif_path), "-f", "sarif", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    findings = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 2
    assert {f["observations"][0]["location"] for f in findings} == {"pkg.A.run", "pkg.B.run"}


def test_f5_unresolved_tool_component_reports_error_and_avoids_driver_fallback(tmp_path: Path) -> None:
    sarif_path = tmp_path / "bad_tc.sarif"
    sarif_path.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "scanner",
                    "rules": [{"id": "R1", "defaultConfiguration": {"level": "note"}, "messageStrings": {"m": {"text": "driver msg"}}}],
                },
                "extensions": [],
            },
            "results": [{
                "ruleId": "R1",
                "rule": {"id": "R1", "toolComponent": {"guid": "00000000-0000-0000-0000-000000000000"}},
                "message": {"text": "raw msg"},
            }],
        }],
    }), encoding="utf-8")

    out = tmp_path / "out"
    res = runner.invoke(app, [str(sarif_path), "-f", "sarif", "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 1
    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert payload["complete"] is False
    assert payload["errors"]
    assert payload["findings"][0]["description"] == "raw msg"



def _sarif(path: Path, results: list[dict]) -> Path:
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo"}}, "results": results}]}),
                    encoding="utf-8")
    return path


def test_s02_baseline_decides_resolved_and_overrides_sarif_baseline_state(tmp_path: Path) -> None:
    initial = _sarif(tmp_path / "initial.sarif", [
        {"ruleId": "R-OLD", "level": "error", "message": {"text": "Old"}},
        {"ruleId": "R-KEEP", "level": "error", "message": {"text": "Keep"}},
    ])
    base_out = tmp_path / "initial"
    assert runner.invoke(app, [str(initial), "-f", "sarif", "--format-out", "json", "-o", str(base_out)]).exit_code == 0
    retest = _sarif(tmp_path / "retest.sarif", [
        {"ruleId": "R-OLD", "level": "error", "message": {"text": "Old"}, "baselineState": "absent"},
        {"ruleId": "R-GHOST", "level": "error", "message": {"text": "Ghost"}, "baselineState": "absent"},
        {"ruleId": "R-KEEP", "level": "error", "message": {"text": "Keep"}, "baselineState": "new"},
        {"ruleId": "R-ADD", "level": "error", "message": {"text": "Add"}, "baselineState": "unchanged"},
    ])
    baseline = str(base_out / "report.json")

    out = tmp_path / "retest"
    res = runner.invoke(app, [str(retest), "-f", "sarif", "--baseline", baseline, "--format-out", "json", "-o", str(out)])
    assert res.exit_code == 0, res.stdout
    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    # --baseline sets the status of active results, whatever their baselineState says.
    assert [(f["title"], f["status"]) for f in payload["findings"]] == [("R-KEEP", "unchanged"), ("R-ADD", "new")]
    # Resolved entries come from the baseline only: R-GHOST (absent, not in the baseline) is dropped.
    assert [(f["title"], f["status"]) for f in payload["resolved"]] == [("R-OLD", "resolved")]

    # An incomplete retest marks nothing resolved, and absent results are still not listed.
    out_incomplete = tmp_path / "retest-incomplete"
    res = runner.invoke(app, [str(retest), str(tmp_path / "missing.sarif"), "-f", "sarif", "--baseline", baseline,
                              "--format-out", "json", "-o", str(out_incomplete)])
    assert res.exit_code == 1, res.stdout
    payload = json.loads((out_incomplete / "report.json").read_text(encoding="utf-8"))
    assert [(f["title"], f["status"]) for f in payload["findings"]] == [("R-KEEP", "unchanged"), ("R-ADD", "new")]
    assert payload["resolved"] == []

    # Without --baseline, absent results are the resolved list even when the run is incomplete.
    out_plain = tmp_path / "plain-incomplete"
    res = runner.invoke(app, [str(retest), str(tmp_path / "missing.sarif"), "-f", "sarif",
                              "--format-out", "json", "-o", str(out_plain)])
    assert res.exit_code == 1, res.stdout
    payload = json.loads((out_plain / "report.json").read_text(encoding="utf-8"))
    assert [(f["title"], f["status"]) for f in payload["findings"]] == [("R-KEEP", "new"), ("R-ADD", "unchanged")]
    assert [f["title"] for f in payload["resolved"]] == ["R-OLD", "R-GHOST"]
