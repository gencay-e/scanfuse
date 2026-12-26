"""Regression tests for the findings of the audit before 1.5.0."""
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanfuse.cli import _retest_hints, app, main
from scanfuse.config import apply_overrides
from scanfuse.engine import ScanfuseEngine, csv_safe, md_escape, md_text
from scanfuse.html_report import render_report_fragment
from scanfuse.models import Evidence, Finding, Host, Observation
from scanfuse.parsers.base import extract_urls
from scanfuse.utils import deduplicate_findings

FIXTURES = Path(__file__).parent / "fixtures"


def finding(ip="192.0.2.1", severity="Critical", tool="nessus", title="Weak TLS", places=(), hostname=None, **kwargs):
    return Finding(title=title, severity=severity, description="d", source_tool=tool, hosts=[Host(ip=ip, hostname=hostname)],
                   observations=[Observation(host=ip, location=p, source_tool=tool) for p in places], **kwargs)


def nuclei(ip, severity="critical", **extra):
    return {"template-id": "weak", "info": {"name": "Weak", "severity": severity}, "host": ip, "ip": ip, **extra}


def run(tmp_path, name, *args, code=0):
    result = CliRunner().invoke(app, [*map(str, args), "--format-out", "json", "-o", str(tmp_path / name)])
    assert result.exit_code == code, result.output
    return json.loads((tmp_path / name / "report.json").read_text(encoding="utf-8")), result.output


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return path


# ---------------------------------------------------------------- configuration rules

def test_rule_for_one_host_leaves_the_other_hosts_of_a_merged_finding_alone(tmp_path):
    scan = write(tmp_path / "s.jsonl", "\n".join(json.dumps(nuclei(ip)) for ip in ("10.0.0.9", "192.0.2.1")))
    excluded = write(tmp_path / "e.yaml", 'exclusions:\n  - host: "10.0.0.*"\n')
    report, output = run(tmp_path, "e", scan, "-c", excluded)
    assert [[h["ip"] for h in f["hosts"]] for f in report["findings"]] == [["192.0.2.1"]]
    assert "Excluded 1 findings" in output

    lowered = write(tmp_path / "o.yaml", 'overrides:\n  - host: "10.0.0.*"\n    severity: Low\n')
    report, _ = run(tmp_path, "o", scan, "-c", lowered)
    merged = report["findings"][0]
    assert merged["severity"] == "Critical" and len(merged["hosts"]) == 2
    assert [s["severity"] for s in merged["sources"]] == ["Critical", "Critical"]


def test_override_of_every_host_is_named_as_the_origin_of_the_severity():
    rules = {"overrides": [{"title": "weak", "severity": "Low"}]}
    merged = deduplicate_findings(apply_overrides([finding(), finding("192.0.2.2")], rules))[0]
    assert merged.severity == "Low"
    assert merged.merge.severity.source_tool == "configuration override"
    assert {s.severity for s in merged.sources} == {"Critical"}


def test_exclusion_of_one_place_keeps_an_alert_with_other_places():
    alert = finding(places=["/static/a", "/login"])
    assert apply_overrides([alert], {"exclusions": [{"location": "/static/*"}]})
    assert not apply_overrides([finding(places=["/static/a"])], {"exclusions": [{"location": "/static/*"}]})


# ---------------------------------------------------------------- retest

ZAP = """<OWASPZAPReport><site name="http://192.0.2.1" host="192.0.2.1" port="80"><alerts><alertitem>
<pluginid>10011</pluginid><alert>Cookie</alert><riskcode>1</riskcode><desc>d</desc><instances>{}</instances>
</alertitem></alerts></site></OWASPZAPReport>"""


def zap(*urls):
    return ZAP.format("".join(f"<instance><uri>http://192.0.2.1{u}</uri><method>GET</method></instance>" for u in urls))


@pytest.mark.parametrize("before, after, status, resolved", [
    (["/a", "/b"], ["/a", "/b", "/c"], "unchanged", 0),
    (["/a", "/b"], ["/b"], "unchanged", 0),
    (["/a"], ["/b"], "new", 1),
])
def test_alert_that_is_still_active_is_not_resolved(tmp_path, before, after, status, resolved):
    run(tmp_path, "b", write(tmp_path / "b.xml", zap(*before)))
    report, _ = run(tmp_path, "r", write(tmp_path / "r.xml", zap(*after)), "--baseline", tmp_path / "b" / "report.json")
    assert [f["status"] for f in report["findings"]] == [status]
    assert len(report["resolved"]) == resolved


def test_added_cwe_does_not_resolve_a_finding_but_another_cve_does(tmp_path):
    def item(cve, cwe=None):
        return nuclei("192.0.2.1", info={"name": "Weak", "severity": "high",
                                         "classification": {"cve-id": cve, "cwe-id": cwe}})
    run(tmp_path, "b", write(tmp_path / "b.json", item("CVE-2024-0001")))
    baseline = tmp_path / "b" / "report.json"
    report, _ = run(tmp_path, "r1", write(tmp_path / "r1.json", item("CVE-2024-0001", "CWE-79")), "--baseline", baseline)
    assert (report["findings"][0]["status"], report["resolved"]) == ("unchanged", [])
    report, _ = run(tmp_path, "r2", write(tmp_path / "r2.json", item("CVE-2024-0002")), "--baseline", baseline)
    assert (report["findings"][0]["status"], len(report["resolved"])) == ("new", 1)


def sarif(tool, rule):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": [
        {"ruleId": rule, "message": {"text": rule}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]}]}]}


def test_missing_sarif_tool_is_another_scope(tmp_path):
    a, b = write(tmp_path / "a.sarif", sarif("CodeQL", "r1")), write(tmp_path / "b.sarif", sarif("Semgrep", "r2"))
    before, _ = run(tmp_path, "b", a, b)
    assert before["scope"]["sarif_tools"] == ["CodeQL", "Semgrep"]
    report, _ = run(tmp_path, "r", a, "--baseline", tmp_path / "b" / "report.json")
    assert report["resolved"] == [] and report["baseline_comparison"]["differences"] == ["sarif_tools"]

    # A baseline of an older version does not name the tools.
    del before["scope"]["sarif_tools"]
    old = write(tmp_path / "old.json", before)
    report, _ = run(tmp_path, "r2", a, b, "--baseline", old)
    assert report["baseline_comparison"]["scope"] == "same"


NMAP = ('<nmaprun><host{}><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port '
        'protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>')


def test_nmap_host_timeout_makes_the_run_incomplete(tmp_path):
    report, _ = run(tmp_path, "t", write(tmp_path / "t.xml", NMAP.format(' timedout="true"')), code=1)
    assert "192.0.2.1" in report["errors"][0]["message"]


def test_host_that_is_gone_in_the_retest_is_named(tmp_path):
    # Nmap leaves a host that is down out of the file.
    both = NMAP.format("").replace("</nmaprun>", NMAP.format("").replace("192.0.2.1", "192.0.2.2")[len("<nmaprun>"):])
    run(tmp_path, "b", write(tmp_path / "b.xml", both))
    baseline = tmp_path / "b" / "report.json"
    report, output = run(tmp_path, "r", write(tmp_path / "r.xml", NMAP.format("").replace('"80"', '"81"')), "--baseline", baseline)
    assert "1 host(s) of the baseline" in report["baseline_comparison"]["note"]
    assert "192.0.2.2" in report["baseline_comparison"]["note"] and "192.0.2.2" in output


def test_missing_virtual_host_is_named_but_no_file_of_a_code_scan():
    a, b = finding(hostname="a.test"), finding(hostname="b.test")
    code = finding("local", hostname="src/x.py")
    hints = _retest_hints([b], [a, b, code], [], None)
    assert len(hints) == 1 and "a.test" in hints[0] and "b.test" not in hints[0] and "x.py" not in hints[0]


def test_baseline_finding_that_fell_below_min_severity_is_counted(tmp_path):
    run(tmp_path, "b", write(tmp_path / "b.json", nuclei("192.0.2.1", "high")), "-s", "High")
    report, output = run(tmp_path, "r", write(tmp_path / "r.json", nuclei("192.0.2.1", "low")), "-s", "High",
                         "--baseline", tmp_path / "b" / "report.json")
    assert report["findings"] == report["resolved"] == []
    assert "1 finding(s) of the baseline still exist" in output


def test_zap_other_info_keeps_quoted_page_parts(tmp_path):
    xml = zap("/a").replace("</instances>", "</instances><otherinfo>&lt;p&gt;starting with: &amp;quot;&lt;!-- TODO --&gt;"
                            "&lt;script&gt;x()&lt;/script&gt;&lt;/p&gt;&lt;p&gt;end&lt;/p&gt;</otherinfo>")
    report, _ = run(tmp_path, "z", write(tmp_path / "z.xml", xml))
    assert 'starting with: "<!-- TODO --><script>x()</script>\n\nend' in [e["data"] for e in report["findings"][0]["evidence"]]


@pytest.mark.parametrize("kind", ["csv", "sarif"])
def test_formats_without_resolved_findings_say_so(tmp_path, kind):
    run(tmp_path, "b", write(tmp_path / "b.json", nuclei("192.0.2.1")))
    result = CliRunner().invoke(app, [str(write(tmp_path / "r.jsonl", "")), "-f", "nuclei", "--baseline",
                                      str(tmp_path / "b" / "report.json"), "--format-out", kind, "-o", str(tmp_path / "o")])
    assert "1 resolved finding(s)" in result.output


def test_same_alert_of_another_host_is_resolved_and_new(tmp_path):
    def site(ip, *urls):
        return zap(*urls).replace("192.0.2.1", ip)[len("<OWASPZAPReport>"):-len("</OWASPZAPReport>")]
    a, b = site("192.0.2.1", "/", "/login"), site("192.0.2.2", "/", "/admin")
    one = write(tmp_path / "a.xml", f"<OWASPZAPReport>{a}</OWASPZAPReport>")
    both = write(tmp_path / "ab.xml", f"<OWASPZAPReport>{a}{b}</OWASPZAPReport>")
    run(tmp_path, "b2", both)
    report, _ = run(tmp_path, "r2", one, "--baseline", tmp_path / "b2" / "report.json")
    assert [[h["ip"] for h in f["hosts"]] for f in report["resolved"]] == [["192.0.2.2"]]
    run(tmp_path, "b1", one)
    report, _ = run(tmp_path, "r1", both, "--baseline", tmp_path / "b1" / "report.json")
    assert sorted(f["status"] for f in report["findings"]) == ["new", "unchanged"]


def test_old_sarif_baseline_with_a_tool_that_is_missing_now(tmp_path):
    a, b = write(tmp_path / "a.sarif", sarif("CodeQL", "r1")), write(tmp_path / "b.sarif", sarif("Semgrep", "r2"))
    before, _ = run(tmp_path, "b", a, b)
    del before["scope"]["sarif_tools"]
    report, _ = run(tmp_path, "r", a, "--baseline", write(tmp_path / "old.json", before))
    assert report["resolved"] == [] and report["baseline_comparison"]["scope"] == "different"


def test_override_of_one_host_stays_with_it_after_a_later_host_filter(tmp_path):
    rules = {"overrides": [{"host": "192.0.2.1", "severity": "Critical"}]}
    merged = deduplicate_findings(apply_overrides([finding(severity="Low"), finding("192.0.2.2", "Low")], rules))[0]
    assert merged.severity == "Critical"
    again = Finding.model_validate(merged.model_dump())
    assert [ScanfuseEngine.filter_by_host([again], f"192.0.2.{n}")[0].severity for n in (1, 2)] == ["Critical", "Low"]


def test_rule_for_one_address_of_a_dual_stack_nessus_host():
    both = finding()
    both.hosts.append(Host(ip="2001:db8::1"))
    assert not apply_overrides([both], {"exclusions": [{"host": "192.0.2.1"}]})


# ---------------------------------------------------------------- import

def test_evidence_of_virtual_hosts_names_the_right_host():
    def host(name):
        return finding("192.0.2.10", hostname=name, evidence=[Evidence(type="t", data=name)])
    merged = deduplicate_findings([host("shop.example.test"), host("admin.example.test")])[0]
    assert [merged.evidence_origin(e).split("Hosts: ")[1] for e in merged.evidence] == [
        "192.0.2.10 (shop.example.test)", "192.0.2.10 (admin.example.test)"]
    kept = ScanfuseEngine.filter_by_host([merged], "admin.example.test")[0]
    assert [e.data for e in kept.evidence] == ["admin.example.test"]

    # Reports of older versions name only the IP.
    merged.evidence[0].hosts = ["192.0.2.10"]
    assert merged.evidence_hosts(merged.evidence[0]) == ["192.0.2.10"]


@pytest.mark.skipif(os.name == "nt", reason="no /dev/stdin")
def test_pipe_as_input_file_is_read_completely(tmp_path):
    data = (FIXTURES / "dummy_nuclei.json").read_bytes()
    subprocess.run([sys.executable, "-m", "scanfuse.cli", "/dev/stdin", "--format-out", "json", "-o", str(tmp_path)],  # noqa: S603
                   input=data, check=True, capture_output=True)
    assert len(json.loads((tmp_path / "report.json").read_text())["findings"]) == 2


def test_invalid_unicode_in_a_message_does_not_lose_the_report(tmp_path):
    bad = write(tmp_path / "bad.json", {"results": [], "errors": [
        {"level": "error", "type": "Timeout", "message": "x \udcff \x1b[2J", "path": "a\udcff.py"}]})
    report, output = run(tmp_path, "o", FIXTURES / "dummy_nessus.xml", bad, code=1)
    assert report["findings"] and report["errors"]
    assert "\x1b[2J" not in output


def test_nested_nikto_details_are_read_once(tmp_path):
    item = '<item id="1"><description>d</description></item>'
    xml = f"<niktoscan>{'<scandetails>' * 20}{item}{'</scandetails>' * 20}</niktoscan>"
    assert len(ScanfuseEngine(str(tmp_path)).process_file(str(write(tmp_path / "n.xml", xml)), "nikto")) == 1


def many_sites(sites):
    """One ZAP alert per site: {host: [urls]}."""
    return "<OWASPZAPReport>" + "".join(
        f'<site name="http://{host}" host="{host}" port="80"><alerts><alertitem><pluginid>40018</pluginid>'
        "<name>SQL Injection</name><riskcode>3</riskcode><confidence>2</confidence><desc>d</desc><instances>"
        + "".join(f"<instance><uri>http://{host}{url}</uri><method>GET</method></instance>" for url in urls)
        + "</instances></alertitem></alerts></site>" for host, urls in sites.items()) + "</OWASPZAPReport>"


@pytest.mark.parametrize(("before", "after"), [
    # The rest of the alert on a.test is merged with b.test, which has an exact partner already.
    ({"a.test": ["/login", "/search"], "b.test": ["/login"]}, {"a.test": ["/login"], "b.test": ["/login"]}),
    ({f"h{n}.test": ["/login", f"/old{n}"] for n in range(60)}, {f"h{n}.test": ["/login", f"/new{n}"] for n in range(60)}),
])
def test_partly_fixed_alert_on_many_sites_stays_unchanged(tmp_path, before, after):
    for name, first, second in (("fwd", before, after), ("back", after, before)):
        run(tmp_path, f"{name}1", write(tmp_path / f"{name}1.xml", many_sites(first)))
        report, _ = run(tmp_path, f"{name}2", write(tmp_path / f"{name}2.xml", many_sites(second)),
                        "--baseline", str(tmp_path / f"{name}1" / "report.json"))
        assert report["resolved"] == []
        assert {f["status"] for f in report["findings"]} == {"unchanged"}


@pytest.mark.parametrize(("host", "matched", "port"), [
    ("127.0.0.1:8080", "127.0.0.1:8009", 8009),
    ("a.test:8080", "127.0.0.1:8009", 8009),
    ("http://a.test:8080", "https://A.test/x", 443),
    ("http://a.test:8080", "http://a.test:8080/x", 8080),
    ("a.test:8080", "a.test", 8080),
    ("http://a.test:8080", "https://other.test:9443/x", 8080),
    ("a.test", "a.test:22", 22),
    # Nuclei 3.7 writes the port of the target into a field of its own.
    ("a.test 80", "https://a.test/x", 443),
    ("a.test 8080", "http://a.test:8080/x", 8080),
    ("a.test 8080", "http://a.test/x", 80),
    ("a.test 8080", "http://other.test:9000/x", 8080),
    ("a.test 53", "a.test", 53),
])
def test_nuclei_port_is_the_one_that_was_checked(tmp_path, host, matched, port):
    finding = {**nuclei("127.0.0.1"), "host": host.split()[0], "matched-at": matched}
    if " " in host:
        finding["port"] = host.split()[1]
    report, _ = run(tmp_path, "n", write(tmp_path / "n.json", finding))
    assert [h["port"] for h in report["findings"][0]["hosts"]] == [port]


def test_passed_compliance_check_is_no_finding(tmp_path):
    def scan(name, results):
        hosts = "".join(
            f'<ReportHost name="{ip}"><ReportItem port="0" severity="{3 if result == "FAILED" else 0}" pluginID="21157" '
            'pluginName="Unix Compliance Checks"><cm:compliance-check-name>5.2 root login</cm:compliance-check-name>'
            f"<cm:compliance-result>{result}</cm:compliance-result></ReportItem></ReportHost>" for ip, result in results.items())
        return write(tmp_path / name, f'<NessusClientData_v2><Report xmlns:cm="http://www.nessus.org/cm">{hosts}</Report></NessusClientData_v2>')

    report, output = run(tmp_path, "a", scan("a.nessus", {"10.0.0.1": "PASSED", "10.0.0.2": "FAILED"}))
    assert [h["ip"] for f in report["findings"] for h in f["hosts"]] == ["10.0.0.2"]
    assert "1 passed compliance check(s)" in " ".join(output.split())
    report, _ = run(tmp_path, "b", scan("b.nessus", {"10.0.0.1": "PASSED", "10.0.0.2": "PASSED"}),
                    "--baseline", str(tmp_path / "a" / "report.json"))
    assert (report["complete"], report["findings"], len(report["resolved"])) == (True, [], 1)


@pytest.mark.parametrize(("rule", "before", "after"), [
    ('location: "/admin*"', {"a.test": ["/admin/users", "/login"]}, {"a.test": ["/admin/users"]}),
    ('host: "a.test"', {"a.test": ["/login"], "b.test": ["/login"]}, {"a.test": ["/login"]}),
])
def test_excluded_rest_of_a_finding_is_not_resolved(tmp_path, rule, before, after):
    config = tmp_path / "rules.yaml"
    config.write_text(f"exclusions:\n  - {rule}\n", encoding="utf-8")
    options = ("--config", str(config))
    first, second, fixed = (write(tmp_path / f"{name}.xml", many_sites(sites))
                            for name, sites in (("a", before), ("b", after), ("c", {})))
    # the baseline of an earlier run without the rule, and one with it
    for name in ("plain", "ruled"):
        run(tmp_path, name, first, *(options if name == "ruled" else ()))
        report, _ = run(tmp_path, f"{name}2", second, "--baseline", str(tmp_path / name / "report.json"), *options)
        if name == "ruled":
            # b.test is really fixed, /admin/users is not
            assert (report["findings"], len(report["resolved"])) == ([], int("host" in rule))
    report, _ = run(tmp_path, "fixed", fixed, "--baseline", str(tmp_path / "ruled" / "report.json"), *options)
    assert len(report["resolved"]) == 1


def place(uri, line=1, base=None, name=None):
    location = {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
    if base:
        location["physicalLocation"]["artifactLocation"]["uriBaseId"] = "ROOTPATH"
    if name:
        location["logicalLocations"] = [{"fullyQualifiedName": name}]
    log = sarif("X", "r1")
    log["runs"][0]["originalUriBaseIds"] = {"ROOTPATH": {"uri": base}} if base else {}
    log["runs"][0]["results"][0]["locations"] = [location]
    return log


@pytest.mark.parametrize(("tool", "before", "after", "same"), [
    ("Trivy", ("a.py", 1, "file:///ci/1/"), ("a.py", 1, "file:///ci/2/"), True),
    ("Trivy", ("a.py", 1, "file:///ci/1/"), ("b/a.py", 1, "file:///ci/2/"), False),
    ("grype", ("shop:1.0//app/a.json", 1, None, "shop@sha256:0a1b:/app/a.json"),
     ("shop:1.1//app/a.json", 1, None, "shop@sha256:2c3d:/app/a.json"), True),
    ("grype", ("shop:1.0//app/a.json", 1, None, None), ("shop:1.1//app/b.json", 1, None, None), False),
    ("Snyk Container", ("Dockerfile", 1, None, "bzip2@1.0.6-8.1"), ("Dockerfile", 1, None, "bzip2@1.0.6-9.2"), True),
    ("Snyk Container", ("Dockerfile", 1, None, "bzip2@1.0"), ("Dockerfile", 1, None, "zlib@1.0"), False),
    ("Snyk Container", ("shop_1.0", 1, None, "bzip2@1.0"), ("shop_1.1", 1, None, "bzip2@1.0"), True),
    ("Snyk Container", ("shop_1.0", 1, None, "bzip2@1.0"), ("cart_1.0", 1, None, "bzip2@1.0"), False),
    ("CodeQL", ("a.py", 1, None, "pkg.read"), ("a.py", 1, None, "pkg.write"), False),
])
def test_same_sarif_result_in_another_folder_or_image_build(tmp_path, tool, before, after, same):
    logs = [place(*args) for args in (before, after)]
    for number, log in enumerate(logs):
        log["runs"][0]["tool"]["driver"]["name"] = tool
        logs[number] = write(tmp_path / f"{number}.sarif", log)
    run(tmp_path, "b", logs[0])
    report, _ = run(tmp_path, "r", logs[1], "--baseline", tmp_path / "b" / "report.json")
    assert [f["status"] for f in report["findings"]] == ["unchanged" if same else "new"]
    assert len(report["resolved"]) == (0 if same else 1)


def test_fixed_in_one_folder_is_resolved_if_another_folder_still_has_it(tmp_path):
    one, two = (write(tmp_path / f"{n}.sarif", place("a.py", 1, f"file:///repo{n}/")) for n in (1, 2))
    run(tmp_path, "b", one, two)
    report, _ = run(tmp_path, "r", two, "--baseline", tmp_path / "b" / "report.json")
    assert ([f["status"] for f in report["findings"]], len(report["resolved"])) == (["unchanged"], 1)


def test_retest_warns_if_code_may_only_have_moved(tmp_path):
    run(tmp_path, "b", write(tmp_path / "1.sarif", place("a.py", 5)))
    for name, args, moved in (("2", ("a.py", 6), True), ("3", ("b.py", 6), False)):
        report, output = run(tmp_path, name, write(tmp_path / f"{name}.sarif", place(*args)), "--baseline", tmp_path / "b" / "report.json")
        assert len(report["resolved"]) == 1
        assert ("moved to another line" in report["baseline_comparison"]["note"]) is moved
        assert ("same title or rule in the same file" in " ".join(output.split())) is moved


def test_windows_expands_files_but_not_the_host_filter(tmp_path, monkeypatch):
    first, second = (write(tmp_path / f"{n}.json", nuclei(f"10.0.0.{n}")) for n in (5, 6))
    (tmp_path / "10.0.0.5").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("scanfuse.cli.os.name", "nt")
    seen = []
    monkeypatch.setattr("scanfuse.cli.app", seen.append)
    monkeypatch.setattr("sys.argv", ["scanfuse", "[0-9].json", "--host", "10.0.0.*", "-o", "new*"])
    main()
    assert (sorted(seen[0][:2]), seen[0][2:]) == (["5.json", "6.json"], ["--host", "10.0.0.*", "-o", "new*"])
    assert first.exists() and second.exists()


def test_moved_lines_are_noticed_in_trivy_json_and_with_another_scope(tmp_path):
    def trivy(name, line):
        check = {"ID": "KSV1", "Title": "Runs as root", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": line, "EndLine": line}}
        return write(tmp_path / name, {"SchemaVersion": 2, "ArtifactName": "shop", "Results": [
            {"Target": "k8s/d.yaml", "Class": "config", "Type": "kubernetes", "Misconfigurations": [check]}]})

    other = write(tmp_path / "other.json", nuclei("192.0.2.1"))
    run(tmp_path, "b", trivy("1.json", 5))
    for name, files in (("same", ()), ("more", (other,))):
        report, _ = run(tmp_path, name, trivy("2.json", 6), *files, "--baseline", tmp_path / "b" / "report.json")
        assert len(report["resolved"]) == 1
        assert "moved to another line" in report["baseline_comparison"]["note"]


# ---------------------------------------------------------------- scans that ended early

def test_interrupted_testssl_scan_is_incomplete(tmp_path):
    crime = {"id": "CRIME", "ip": "a.test/192.0.2.1", "port": "443", "severity": "HIGH", "finding": "VULNERABLE"}
    end = {**crime, "id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}
    report, _ = run(tmp_path, "flat", write(tmp_path / "a.json", [crime, end]), "-f", "testssl", code=1)
    assert "interrupted" in report["errors"][0]["message"] and len(report["findings"]) == 1
    pretty = {"scanResult": [{"targetHost": "a.test", "ip": "192.0.2.1", "port": "443", "vulnerabilities": [crime]}],
              "scanTime": "Scan interrupted"}
    report, _ = run(tmp_path, "pretty", write(tmp_path / "b.json", pretty), "-f", "testssl", code=1)
    assert not report["complete"]
    # testssl.sh ends every scan with --file like this, also a complete one.
    report, output = run(tmp_path, "file", write(tmp_path / "d.json", [crime, {**end, "ip": "/"}]), "-f", "testssl")
    assert report["complete"] and "Check that all targets are in the file" in " ".join(output.split())
    pretty["Invocation"] = "testssl.sh --jsonfile-pretty b.json --file targets.txt"
    assert run(tmp_path, "pretty2", write(tmp_path / "e.json", pretty), "-f", "testssl")[0]["complete"]
    quic = {**crime, "id": "QUIC", "severity": "WARN", "finding": "not tested due to lack of local OpenSSL support"}
    _, output = run(tmp_path, "quic", write(tmp_path / "f.json", [crime, quic]), "-f", "testssl")
    assert "no clear result" not in " ".join(output.split())
    # The same text on another check hides a result, so a retest must not stay silent.
    rc4 = {**quic, "id": "RC4", "finding": "RC4 ciphers not supported by local OpenSSL"}
    _, output = run(tmp_path, "rc4", write(tmp_path / "g.json", [crime, rc4]), "-f", "testssl")
    assert "no clear result for 1 check(s): RC4" in " ".join(output.split())
    unclear = {**crime, "id": "BREACH", "severity": "WARN", "finding": "Check failed, couldn't connect"}
    report, output = run(tmp_path, "warn", write(tmp_path / "c.json", [crime, unclear]), "-f", "testssl")
    assert report["complete"] and "no clear result for 1 check(s): BREACH" in " ".join(output.split())


def test_sarif_notifications(tmp_path):
    log = sarif("Bandit", "r1")
    note = {"message": {"text": "syntax error"}, "level": "error", "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "db.py"}}}]}
    log["runs"][0]["invocations"] = [{"executionSuccessful": True, "toolConfigurationNotifications": [note]}]
    report, _ = run(tmp_path, "e", write(tmp_path / "e.sarif", log), code=1)
    assert report["errors"][0]["message"] == "Bandit reported 1 error(s): syntax error (db.py)"
    note["level"] = "warning"
    report, output = run(tmp_path, "w", write(tmp_path / "w.sarif", log))
    assert report["complete"] and "Bandit reported 1 warning(s)" in " ".join(output.split())


def test_zap_scan_that_stopped_early_is_incomplete(tmp_path):
    xml = zap("/a").replace("</OWASPZAPReport>", "<stoppingInsight><level>High</level><description>Percentage of "
                            "authentication failures</description></stoppingInsight></OWASPZAPReport>")
    report, _ = run(tmp_path, "z", write(tmp_path / "z.xml", xml), code=1)
    assert report["errors"][0]["message"] == "ZAP stopped the scan early: Percentage of authentication failures"
    assert len(report["findings"]) == 1


def test_zap_false_positive_is_info_and_says_so(tmp_path):
    xml = zap("/a").replace("<riskcode>1", "<confidence>0</confidence><riskcode>3")
    report, _ = run(tmp_path, "z", write(tmp_path / "z.xml", xml))
    assert report["findings"][0]["severity"] == "Info"
    assert "false positive in ZAP" in report["findings"][0]["evidence"][0]["data"]
    # Only one of its requests is a false positive: ZAP writes the alert twice.
    real = xml.replace("<confidence>0", "<confidence>2")
    item = real[real.index("<alertitem>"):real.index("</alertitem>") + len("</alertitem>")]
    report, _ = run(tmp_path, "both", write(tmp_path / "both.xml", xml.replace("</alertitem>", f"</alertitem>{item}")))
    found, = report["findings"]
    assert found["severity"] == "High" and "false positive" not in found["description"]


# ---------------------------------------------------------------- SARIF of special tools

def test_sarif_of_nuclei_and_trivy_names_the_target(tmp_path):
    log = sarif("Nuclei", "CVE-2024-0001")
    log["runs"][0]["results"][0]["properties"] = {"target": "https://a.test/login"}
    report, _ = run(tmp_path, "n", write(tmp_path / "n.sarif", log), "--host", "a.test")
    found = report["findings"][0]
    assert [h["ip"] for h in found["hosts"]] == ["a.test"]
    assert [o["location"] for o in found["observations"]] == ["https://a.test/login"]
    for number, (target, hosts) in enumerate({
        "192.0.2.5:22": ["192.0.2.5"], "2001:db8::1": ["2001:db8::1"], "[2001:db8::1]:443": ["2001:db8::1"],
        "src/config/app.py": [], "C:\\src\\a.py": [], "/srv/a.py": [], "unknown target": [],
    }.items()):
        log["runs"][0]["results"][0]["properties"] = {"target": target}
        report, _ = run(tmp_path, f"n{number}", write(tmp_path / f"n{number}.sarif", log))
        assert [h["ip"] for h in report["findings"][0]["hosts"]] == hosts, target
    log = sarif("Trivy", "CVE-2024-0001")
    log["runs"][0]["properties"] = {"imageName": "shop/web:1.0"}
    report, _ = run(tmp_path, "t", write(tmp_path / "t.sarif", log))
    assert [h["hostname"] for h in report["findings"][0]["hosts"]] == ["shop/web:1.0"]


def test_sarif_rule_variants_kinds_and_cwe_list(tmp_path):
    log = sarif("gosec", "G1/a")
    log["runs"][0]["tool"]["driver"]["rules"] = [
        {"id": "G1", "shortDescription": {"text": "Weak"}, "defaultConfiguration": {"level": "error"},
         "relationships": [{"target": {"id": "327", "toolComponent": {"name": "CWE"}}}]}]
    found = run(tmp_path, "a", write(tmp_path / "a.sarif", log))[0]["findings"][0]
    assert (found["title"], found["severity"]) == ("Weak", "High") and "CWE-327" in found["identifiers"]
    log["runs"][0]["results"][0]["kind"] = "informational"
    assert run(tmp_path, "b", write(tmp_path / "b.sarif", log))[0]["findings"][0]["severity"] == "Info"


# ---------------------------------------------------------------- output

def test_report_names_its_filters_and_can_be_searched_by_host(tmp_path):
    scan = write(tmp_path / "s.jsonl", "\n".join(json.dumps(nuclei(f"192.0.2.{n}")) for n in (1, 2)))
    rules = write(tmp_path / "e.yaml", 'exclusions:\n  - host: "192.0.2.1"\n')
    result = CliRunner().invoke(app, [str(scan), "-c", str(rules), "-s", "High", "-o", str(tmp_path / "o")])
    assert result.exit_code == 0, result.output
    text = "This report is filtered: only severity High and higher; 1 finding(s) left out by the configuration."
    page = (tmp_path / "o" / "report.html").read_text(encoding="utf-8")
    assert text in (tmp_path / "o" / "index.md").read_text(encoding="utf-8") and text in page
    assert "192.0.2.2" in page.split('data-title="')[1].split('"')[0]
    CliRunner().invoke(app, [str(scan), "-o", str(tmp_path / "all")])
    assert "Filters" not in (tmp_path / "all" / "index.md").read_text(encoding="utf-8")


def test_pdf_shows_a_mark_for_characters_the_font_does_not_have(tmp_path):
    from pypdf import PdfReader
    ScanfuseEngine(str(tmp_path)).export_pdf([finding(title="XSS \u53cd\u5c04\u578b end")])
    assert "XSS ??? end" in PdfReader(tmp_path / "report.pdf").pages[1].extract_text()


SCRIPT = "<script>alert(1)</script>"


@pytest.mark.parametrize("text", [
    f"```a`b\n{SCRIPT}\n```",           # a backtick in the info string: no code block
    f"```\n{SCRIPT}",                   # never closed
    f"~~~\n{SCRIPT}",
    f"```\ncode\n````\n{SCRIPT}\n```",  # closed by a longer fence
    f"- ```\n{SCRIPT}",
    f"    ```\n{SCRIPT}\n    ```",
])
def test_code_fences_cannot_smuggle_html(text):
    out = md_text(text)
    fence = None
    for line in out.split("\n"):
        if line and set(line) == {"`"} and len(line) >= 3:
            fence = None if fence == line else fence or line
        elif fence is None:
            assert "<script" not in line and not line.startswith(("```", "~~~"))
    assert fence is None


def test_code_blocks_and_links_still_work():
    out = md_text("a\n```python\n  x = [1]\n```\nsee [docs](https://a.test) and `y[0]`")
    assert out == "a\n```\n  x = [1]\n```\nsee [docs](https://a.test) and `y[0]`"
    assert md_text("[x](javascript:alert(1))") == "[x]\\(javascript:alert(1))"
    assert md_text("[x]: javascript:alert(1)") == "\\[x]: javascript:alert(1)"
    assert md_text("![x](https://a.test/p.png)") == "[x](https://a.test/p.png)"
    assert not md_escape("~~~ x").startswith("~~~")


def test_hostile_text_does_not_stop_the_report():
    assert "x" in render_report_fragment(md_text("- " * 1500 + "x"))
    for text in ("[" * 40_000, "`" * 40_000, "\n" * 40_000 + "x", "```\n" * 10_000 + "x", "`" * 3 + "a\n" * 20_000):
        render_report_fragment(md_text(text)[:60_000])
        md_escape(text)


@pytest.mark.parametrize("cell, separator, expected", [
    ("x;=1+1;", ",", "x;'=1+1;"),
    ("x\t@a", ",", "x\t'@a"),
    ("y,=2+2,", ";", "y,'=2+2,"),
    ("y,=2+2,", ",", "y,=2+2,"),
    ("a\n=1+1", ",", "a\n'=1+1"),
    ('x\n"=6*7;y', ",", 'x\n"\'=6*7;y'),
    ("x\r=4+4\rz", ",", "x\r'=4+4\rz"),
    ("\t=3+3", ",", "'\t'=3+3"),
    ("x\n==4+4", ",", "x\n'==4+4"),
    ("x,\t=4+4", ",", "x,\t'=4+4"),
    ('A;"=1+1;', ",", 'A;"\'=1+1;'),
    ("A;\u200b=1+1", ",", "A;\u200b'=1+1"),
    ("a\n- item\n---\nb; c", ",", "a\n- item\n---\nb; c"),
])
def test_csv_formula_after_another_separator(cell, separator, expected):
    assert csv_safe(cell, separator) == expected


def test_code_block_at_the_start_of_a_merged_remediation(tmp_path):
    text = f"```\n{SCRIPT}\n```"
    merged = deduplicate_findings([finding(remediation=text), finding("192.0.2.2", remediation=text)])
    ScanfuseEngine(str(tmp_path)).export_findings(merged)
    page = (tmp_path / "weak-tls.md").read_text(encoding="utf-8")
    assert SCRIPT in page
    for before in page.split(SCRIPT)[:-1]:
        assert before.endswith("\n```\n")


@pytest.mark.parametrize("encoding", ["cp1252", "ascii"])
def test_output_that_cannot_show_a_name(tmp_path, encoding):
    scan = write(tmp_path / "bericht_\u65e5\u672c.json", nuclei("192.0.2.1"))
    subprocess.run([sys.executable, "-m", "scanfuse.cli", str(scan), "--format-out", "json", "-o", str(tmp_path / "o")],  # noqa: S603
                   env={**os.environ, "PYTHONIOENCODING": encoding}, check=True, capture_output=True)
    assert (tmp_path / "o" / "report.json").is_file()


def test_sarif_message_that_would_fill_the_memory(tmp_path):
    bomb = sarif("t", "r")
    bomb["runs"][0]["results"][0]["message"] = {"text": "{0}" * 60_000, "arguments": ["A" * 100_000]}
    with pytest.raises(ValueError, match="too long"):
        ScanfuseEngine(str(tmp_path)).process_file(str(write(tmp_path / "b.sarif", bomb)), "auto")


# ---------------------------------------------------------------- last audit before 1.5.0

def test_a_new_cwe_or_cpe_is_no_fix(tmp_path):
    def scan(cwe):
        return nuclei("192.0.2.1", info={"name": "Weak", "severity": "low", "classification": {"cwe-id": [cwe]}})

    run(tmp_path, "a", write(tmp_path / "a.jsonl", scan("cwe-79")))
    report, _ = run(tmp_path, "b", write(tmp_path / "b.jsonl", scan("cwe-80")), "--baseline", tmp_path / "a/report.json")
    assert [f["status"] for f in report["findings"]] == ["unchanged"] and not report["resolved"]

    def nmap(cpe, ip="192.0.2.1"):
        return (f'<nmaprun scanner="nmap"><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
                f'<port protocol="tcp" portid="80"><state state="open"/><service name="http"><cpe>{cpe}</cpe></service>'
                '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')

    run(tmp_path, "c", write(tmp_path / "c.xml", nmap("cpe:/a:microsoft:iis:10.0")))
    new = write(tmp_path / "d.xml", nmap("cpe:/a:microsoft:internet_information_services:10.0"))
    report, _ = run(tmp_path, "d", new, "--baseline", tmp_path / "c/report.json")
    assert [f["status"] for f in report["findings"]] == ["unchanged"] and not report["resolved"]
    other = write(tmp_path / "e.xml", nmap("cpe:/a:microsoft:internet_information_services:10.0", "192.0.2.2"))
    report, _ = run(tmp_path, "e", other, "--baseline", tmp_path / "c/report.json")
    assert [f["status"] for f in report["findings"]] == ["new"] and len(report["resolved"]) == 1


def test_many_equal_titles_in_one_file_are_paired_by_line(tmp_path):
    def scan(cwe, skip=None):
        document = sarif("t", "r")
        rule = {"id": "r", "properties": {"tags": [cwe]}}
        document["runs"][0]["tool"]["driver"]["rules"] = [rule]
        document["runs"][0]["results"] = [
            {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "a.min.js"}, "region": {"startLine": 1, "startColumn": column}}}]}
            for column in range(1, 61) if column != skip]
        return document

    run(tmp_path, "a", write(tmp_path / "a.sarif", scan("CWE-95")))
    new = write(tmp_path / "b.sarif", scan("CWE-94", skip=7))
    report, _ = run(tmp_path, "b", new, "--baseline", tmp_path / "a/report.json")
    assert {f["status"] for f in report["findings"]} == {"unchanged"} and len(report["resolved"]) == 1


def test_nuclei_keeps_the_name_and_a_host_behind_a_redirect(tmp_path):
    lines = [nuclei("192.0.2.1", **{"matched-at": f"http://{name}/x"}) for name in ("shop_a", "shop_b")]
    for line in lines:
        del line["host"]
    scan = write(tmp_path / "s.jsonl", "\n".join(map(json.dumps, lines)))
    report, _ = run(tmp_path, "names", scan)
    assert {h["hostname"] for f in report["findings"] for h in f["hosts"]} == {"shop_a", "shop_b"}

    redirect = nuclei("192.0.2.1", host="a.test", request="GET / HTTP/1.1", **{"matched-at": "https://sso.test/login"})
    redirect["template-id"] = "CVE-2023-4450"
    report, _ = run(tmp_path, "redirect", write(tmp_path / "r.jsonl", redirect))
    found = report["findings"][0]
    assert "Matched at: https://sso.test/login" in [e["data"] for e in found["evidence"]]
    assert "CVE-2023-4450" in found["identifiers"]


def test_nikto_json_names_the_cve(tmp_path):
    scan = {"host": "192.0.2.1", "ip": "192.0.2.1", "port": "80", "vulnerabilities": [
        {"id": "1", "references": "CVE-1999-0269", "method": "GET", "url": "/", "msg": "m"}]}
    report, _ = run(tmp_path, "n", write(tmp_path / "n.json", scan), "--format", "nikto")
    assert report["findings"][0]["identifiers"] == ["1", "CVE-1999-0269"]


@pytest.mark.parametrize("text", ["Hosts\n-\n6.6.6.6", "- ## Hosts\n- 6.6.6.6", "1. # Hosts", "* - ### Hosts", "- Hosts\n  -"])
def test_text_cannot_fake_a_heading(text):
    assert "<h" not in render_report_fragment(md_text(text))


def test_a_title_stays_one_heading(tmp_path):
    ScanfuseEngine(str(tmp_path)).export_findings([finding(title="|a|b|\n|-|-|", hostname="|a|b|\n|-|-|")])
    page = next(p for p in tmp_path.glob("*.md") if p.name != "index.md").read_text(encoding="utf-8")
    assert page.startswith("# |a|b| |-|-|\n") and "\n|-|-|" not in page


def test_ctrl_c_while_replacing_keeps_the_old_report(tmp_path, monkeypatch):
    engine = ScanfuseEngine(str(tmp_path))
    engine.export_findings([finding(title=f"old {n}") for n in range(3)])
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    replace, calls = os.replace, []

    def interrupted(source, target):
        calls.append(target)
        if len(calls) == 3:
            raise KeyboardInterrupt
        replace(source, target)

    monkeypatch.setattr(os, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        engine.export_findings([finding(title=f"new {n}") for n in range(3)], replace=True)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_messages_do_not_turn_an_address_into_an_emoji(capsys):
    from scanfuse.cli import console
    with console.capture() as captured:
        console.print("2001:db8:100:a:b:0:1:2")
    assert captured.get().strip() == "2001:db8:100:a:b:0:1:2"


def test_pdf_shows_the_page_alias_as_text(tmp_path):
    pypdf = pytest.importorskip("pypdf")
    ScanfuseEngine(str(tmp_path)).export_pdf([finding(title="leak {nb}")])
    text = "".join(page.extract_text() for page in pypdf.PdfReader(tmp_path / "report.pdf").pages)
    assert "leak {nb}" in text and "Page 1/2" in text


def nessus(name, item, properties=""):
    return (f'<NessusClientData_v2><Report name="r"><ReportHost name="{name}"><HostProperties>{properties}'
            f'</HostProperties>{item}</ReportHost></Report></NessusClientData_v2>')


def test_tenable_web_app_scan(tmp_path):
    item = ('<ReportItem pluginName="XSS" pluginID="98104" severity="3" protocol="TCP" port="80"><cvss>7.5</cvss>'
            '<cvssv3>7.1</cvssv3><see_also>https://a.test/1</see_also><see_also>https://a.test/2</see_also>'
            '<xref>CWE:79</xref><xref>OWASP:2017-A7</xref></ReportItem>')
    fqdn = '<tag name="host-fqdn">http://shop.test/</tag>'
    scan = write(tmp_path / "w.nessus", nessus("http://shop.test/", item, fqdn))
    report, _ = run(tmp_path, "w", scan, "--host", "shop.test")
    found = report["findings"][0]
    assert (found["cvss_score"], found["port"], found["hosts"][0]["hostname"]) == (7.1, "80/tcp", "shop.test")
    assert "CWE-79" in found["identifiers"] and found["references"] == ["https://a.test/1", "https://a.test/2"]
    # a report of version 1.4.0 has the address as the name
    path = tmp_path / "w/report.json"
    path.write_text(path.read_text(encoding="utf-8").replace('"shop.test"', '"http://shop.test/"')
                    .replace('80/tcp', '80/TCP'), encoding="utf-8")
    report, _ = run(tmp_path, "again", scan, "--baseline", path)
    assert [f["status"] for f in report["findings"]] == ["unchanged"] and not report["resolved"]
    app = write(tmp_path / "app.nessus", nessus("https://shop.test/app1", item, fqdn))
    report, _ = run(tmp_path, "app", app)
    assert report["findings"][0]["observations"][0]["location"] == "/app1"
    scan = write(tmp_path / "ip.nessus", nessus("http://192.0.2.7/", item, fqdn.replace("shop.test", "192.0.2.7")))
    report, _ = run(tmp_path, "ip", scan)
    assert [(h["ip"], h["hostname"]) for h in report["findings"][0]["hosts"]] == [("192.0.2.7", None)]


@pytest.mark.parametrize("text, url", [
    ("see https://a.test/gg(v=vs.85)", "https://a.test/gg(v=vs.85)"),
    ("(https://a.test/x).", "https://a.test/x"),
    ("[https://a.test/x](https://a.test/x)", "https://a.test/x"),
    ("|https://a.test/x)|", "https://a.test/x"),
    ("**https://a.test/x**", "https://a.test/x"),
    ("http://[2001:db8::1]/a, b", "http://[2001:db8::1]/a"),
])
def test_addresses_in_text(text, url):
    assert extract_urls(text) == [url]


def test_an_excluded_site_does_not_hide_a_fixed_finding_of_its_neighbor(tmp_path):
    def scan(*names):
        return "\n".join(json.dumps(nuclei("192.0.2.1", host=f"https://{name}")) for name in names)

    rules = write(tmp_path / "rules.yaml", "exclusions:\n  - host: other.test\n")
    run(tmp_path, "a", write(tmp_path / "a.jsonl", scan("shop.test", "other.test")), "-c", rules)
    after = write(tmp_path / "b.jsonl", scan("other.test"))
    report, _ = run(tmp_path, "b", after, "-c", rules, "--baseline", tmp_path / "a/report.json")
    assert len(report["resolved"]) == 1


def test_a_sarif_tool_that_an_old_baseline_does_not_name_is_not_called_new(tmp_path):
    old = write(tmp_path / "old.sarif", sarif("Bandit", "r1"))
    run(tmp_path, "a", old)
    path = tmp_path / "a/report.json"
    baseline = json.loads(path.read_text(encoding="utf-8"))
    del baseline["scope"]["sarif_tools"]
    path.write_text(json.dumps(baseline), encoding="utf-8")
    report, _ = run(tmp_path, "b", old, write(tmp_path / "new.sarif", sarif("CodeQL", "r2")), "--baseline", path)
    assert {f["title"]: f["status"] for f in report["findings"]} == {"r1": "unchanged", "r2": None}
    report, _ = run(tmp_path, "c", old, "--baseline", path)
    assert report["findings"][0]["status"] == "unchanged" and not report["baseline_comparison"]["differences"]


def test_a_postman_file_is_no_nuclei_scan(tmp_path):
    scan = write(tmp_path / "p.json", {"info": {"name": "My API", "schema": "https://a.test"}, "item": []})
    result = CliRunner().invoke(app, [str(scan), "--format-out", "json", "-o", str(tmp_path / "p")])
    assert result.exit_code == 1 and "Found" not in result.output


def test_a_line_of_equal_signs_shows_no_backslash():
    page = render_report_fragment(md_text("Title\n=====\ntext"))
    assert "<h" not in page and "=====" in page and "\\" not in page


@pytest.mark.parametrize("host", ["2001:db8::1", "[2001:db8::1]", "2001:db8::*"])
def test_a_rule_matches_an_address_in_brackets(host):
    rules = {"exclusions": [{"host": host}]}
    assert not apply_overrides([finding(ip="[2001:db8::1]")], rules)
    assert apply_overrides([finding(ip="[2001:db8::2]" if "*" not in host else "192.0.2.1")], rules)


def test_inline_code_is_escaped_once():
    page = render_report_fragment(md_text("Remove `<script>` and `a &amp; b`.\n\n```\n&lt;b&gt;\n```"))
    assert "<code>&lt;script&gt;</code>" in page and "<code>a &amp;amp; b</code>" in page
    assert "&amp;lt;b&amp;gt;" in page and "<script" not in page


def test_a_second_ctrl_c_does_not_stop_the_replacement(tmp_path, monkeypatch):
    engine = ScanfuseEngine(str(tmp_path))
    engine.export_findings([finding(title="old")])
    replace = os.replace

    def with_signal(source, target):
        os.kill(os.getpid(), signal.SIGINT) if os.name == "posix" else None
        replace(source, target)

    monkeypatch.setattr(os, "replace", with_signal)
    engine.export_findings([finding(title="new")], replace=True)
    assert "new" in (tmp_path / "index.md").read_text(encoding="utf-8")
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_a_repository_scan_stays_unchanged(tmp_path):
    scan = write(tmp_path / "r.json", {"SchemaVersion": 2, "ArtifactName": "https://github.com/acme/shop",
        "ArtifactType": "repository", "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2020-1", "PkgName": "a", "InstalledVersion": "1", "Severity": "LOW"}]}]})
    run(tmp_path, "a", scan)
    report, _ = run(tmp_path, "b", scan, "--baseline", tmp_path / "a/report.json")
    assert [f["status"] for f in report["findings"]] == ["unchanged"] and not report["resolved"]


# ---------------------------------------------------------------- the same finding, named differently

def retest(tmp_path, before, after, suffix):
    run(tmp_path, "b", write(tmp_path / f"1{suffix}", before))
    report, _ = run(tmp_path, "r", write(tmp_path / f"2{suffix}", after), "--baseline", tmp_path / "b/report.json")
    return [f["status"] for f in report["findings"]], len(report["resolved"]), report["baseline_comparison"]["note"] or ""


def test_another_value_in_an_address_gives_a_hint(tmp_path):
    before, after = (nuclei("192.0.2.1", **{"matched-at": f"https://a.test/go?u={value}"}) for value in ("abc", "xyz"))
    statuses, resolved, note = retest(tmp_path, before, after, ".jsonl")
    assert (statuses, resolved) == (["new"], 1) and "still open" in note


def trivy_report(artifact, results, kind="container_image"):
    return {"SchemaVersion": 2, "ArtifactName": artifact, "ArtifactType": kind, "Results": results}


def test_a_new_tag_with_a_new_cwe_gives_a_hint(tmp_path):
    def scan(tag, cwe):
        found = {"VulnerabilityID": "CVE-2020-1", "PkgName": "a", "Title": "t", "Severity": "LOW", "CweIDs": [cwe]}
        return trivy_report(f"registry:5000/shop:{tag}", [{"Target": "x (debian 12)", "Class": "os-pkgs", "Type": "debian",
                                                           "Vulnerabilities": [found]}])
    statuses, resolved, note = retest(tmp_path, scan("1.0", "CWE-1"), scan("1.1", "CWE-2"), ".json")
    assert (statuses, resolved) == (["new"], 1) and "still open" in note


def test_trivy_checks_have_a_file_and_an_id_with_another_spelling(tmp_path):
    def scan(name, file):
        check = {"ID": name, "Title": "Runs as root", "Severity": "HIGH", "Status": "FAIL"}
        return trivy_report("shop", [{"Target": file, "Class": "config", "Type": "dockerfile", "Misconfigurations": [check]}], "filesystem")

    for number, (name, file, same) in enumerate([("DS-0002", "api/Dockerfile", True), ("DS003", "api/Dockerfile", False),
                                                 ("DS002", "worker/Dockerfile", False)]):
        (tmp_path / str(number)).mkdir()
        statuses, resolved, note = retest(tmp_path / str(number), scan("DS002", "api/Dockerfile"), scan(name, file), ".json")
        assert (statuses, resolved) == ((["unchanged"], 0) if same else (["new"], 1))
        assert ("still open" in note) is not same


def test_a_retest_names_findings_with_another_title(tmp_path):
    before, after = sarif("Snyk", "r1"), sarif("Snyk", "r1")
    for log, title in ((before, "old words"), (after, "new words")):
        log["runs"][0]["results"][0]["message"]["text"] = title
        log["runs"][0]["tool"]["driver"]["rules"] = [{"id": "r1", "shortDescription": {"text": title}}]
    statuses, resolved, note = retest(tmp_path, before, after, ".sarif")
    assert (statuses, resolved) == (["new"], 1) and "still open" in note


def test_nikto_csv_keeps_backslashes(tmp_path):
    scan = write(tmp_path / "n.csv", '"Nikto - v2.6.0/"\n"a.test","192.0.2.1","80","","GET","/..\\..\\win.ini","A \\"file\\""\n')
    report, _ = run(tmp_path, "n", scan, "--format", "nikto")
    assert report["findings"][0]["observations"][0]["location"] == "/..\\..\\win.ini"
    last = write(tmp_path / "m.csv", '"Nikto - v2.6.0/"\n"a.test","192.0.2.1","80","","GET","/c:\\","Found"\n')
    report_last, _ = run(tmp_path, "m", last, "--format", "nikto")
    assert report_last["findings"][0]["observations"][0]["location"] == "/c:\\"
    assert '"file"' in report["findings"][0]["title"] + report["findings"][0]["description"]


def test_testssl_names_the_mail_server(tmp_path):
    check = {"id": "SWEET32", "severity": "LOW", "finding": "uses 64 bit block ciphers"}
    scan = write(tmp_path / "t.json", {"Invocation": "testssl.sh --mx", "scanResult": [
        {"targetHost": "example.com", "ip": "192.0.2.25", "port": "25", "hostname": "mx1.example.com", "vulnerabilities": [check]}]})
    report, _ = run(tmp_path, "t", scan, "--format", "testssl")
    assert report["findings"][0]["hosts"][0]["hostname"] == "mx1.example.com"


def test_a_retest_names_a_tool_that_left_out_a_host(tmp_path):
    item = '<ReportItem pluginName="{}" pluginID="{}" severity="4" protocol="tcp" port="443"/>'
    first = write(tmp_path / "1.nessus", nessus("192.0.2.1", item.format("Struts", 1)))
    second = write(tmp_path / "2.nessus", nessus("192.0.2.2", item.format("Other", 2)))
    other = write(tmp_path / "o.jsonl", nuclei("192.0.2.1"))
    run(tmp_path, "b", first, second, other)
    report, _ = run(tmp_path, "r", second, other, "--baseline", tmp_path / "b/report.json")
    assert len(report["resolved"]) == 1 and "nessus: 192.0.2.1" in report["baseline_comparison"]["note"]
    report, _ = run(tmp_path, "same", first, second, other, "--baseline", tmp_path / "b/report.json")
    assert not report["resolved"] and "nothing more" not in (report["baseline_comparison"]["note"] or "")


def test_a_port_with_a_better_known_service_gives_a_hint(tmp_path):
    def scan(service):
        return ('<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
                f'<port protocol="tcp" portid="445"><state state="open"/><service name="{service}"/></port></ports></host>'
                '<runstats><finished exit="success"/></runstats></nmaprun>')
    _, resolved, note = retest(tmp_path, scan("microsoft-ds"), scan("netbios-ssn"), ".xml")
    assert resolved == 1 and "still open" in note


def test_pdf_shows_the_description_of_every_merged_result(tmp_path):
    pypdf = pytest.importorskip("pypdf")
    document = sarif("Trivy", "CVE-2020-1")
    second = json.loads(json.dumps(document["runs"][0]["results"][0]))
    document["runs"][0]["results"][0]["message"]["text"] = "Package: libcrypto3"
    second["message"]["text"] = "Package: libssl3"
    document["runs"][0]["results"].append(second)
    result = CliRunner().invoke(app, [str(write(tmp_path / "s.sarif", document)), "--format-out", "pdf", "-o", str(tmp_path / "p")])
    assert result.exit_code == 0, result.output
    text = "".join(page.extract_text() for page in pypdf.PdfReader(tmp_path / "p/report.pdf").pages)
    assert "libcrypto3" in text and "libssl3" in text


def test_a_retest_names_a_port_that_nuclei_left_out(tmp_path):
    a, b = (nuclei("192.0.2.1", host=f"https://a.test:{port}", port=port, **{"matched-at": f"https://a.test:{port}/"}) for port in ("443", "8443"))
    b["template-id"], b["info"] = "other", {"name": "Other", "severity": "high"}
    statuses, resolved, note = retest(tmp_path, json.dumps(a) + "\n" + json.dumps(b), a, ".jsonl")
    assert (statuses, resolved) == (["unchanged"], 1) and "8443" in note


def test_a_retest_names_a_sarif_tool_that_found_nothing(tmp_path):
    document = sarif("CodeQL", "py/sqli")
    empty = json.loads(json.dumps(document))
    empty["runs"][0]["results"] = []
    _, resolved, note = retest(tmp_path, document, empty, ".sarif")
    assert resolved == 1 and "nothing more there: CodeQL" in note


def test_html_keeps_the_first_number_of_a_list():
    from scanfuse.html_report import render_report_fragment
    assert '<ol start="3">' in render_report_fragment("Use one of:\n\n3. High\n4. FIPS Compliant")


def test_every_tool_with_a_port_note_exists():
    """The names in `silent_tools` have to be the ones that the parsers write."""
    from scanfuse.baseline import silent_tools
    from scanfuse.models import Finding, Host
    for tool in ("burp", "nikto", "nuclei", "testssl.sh", "zap"):
        old, kept = (Finding(title="T", severity="High", description="d", source_tool=tool, port=port,
                             hosts=[Host(ip="192.0.2.1")]) for port in ("8443", "443"))
        assert silent_tools([kept], [old], lambda host: True) == [f"{tool}: 192.0.2.1 port 8443"]


def test_a_retest_names_a_missing_ip_whose_host_name_has_another(tmp_path):
    first, second = (nuclei(ip, host="https://a.test", **{"matched-at": "https://a.test/"}) for ip in ("192.0.2.1", "192.0.2.2"))
    second["template-id"], second["info"] = "other", {"name": "Other", "severity": "high"}
    _, resolved, note = retest(tmp_path, json.dumps(first) + "\n" + json.dumps(second), first, ".jsonl")
    assert resolved == 1 and "192.0.2.2" in note


def test_a_retest_names_a_tool_that_skips_one_of_two_sites_on_the_same_ips(tmp_path):
    def rows(site, template):
        return [json.dumps({**nuclei(ip, host=f"https://{site}", **{"matched-at": f"https://{site}/"}), "template-id": template,
                            "info": {"name": template, "severity": "high"}}) for ip in ("192.0.2.1", "192.0.2.2")]
    www, api = rows("www.a.test", "one"), rows("api.a.test", "two")
    _, resolved, note = retest(tmp_path, "\n".join(www + api), "\n".join(www), ".jsonl")
    assert resolved and "api.a.test" in note


def test_a_nikto_text_report_is_no_csv(tmp_path):
    source = write(tmp_path / "n.txt", "- Nikto v2.5.0\n+ Target IP: 192.0.2.1\n+ Server: Apache\n")
    result = CliRunner().invoke(app, [str(source), "-f", "nikto", "-o", str(tmp_path / "o")])
    assert result.exit_code == 1


def test_a_retest_points_to_an_updated_library_that_is_still_vulnerable(tmp_path):
    def scan(version):
        document = sarif("dependency-check", "CVE-2021-1")
        document["runs"][0]["results"][0]["locations"] = [
            {"physicalLocation": {"artifactLocation": {"uri": f"lib/handlebars-{version}.js"}}}]
        return document
    statuses, resolved, note = retest(tmp_path, scan("1.0.0"), scan("1.0.12"), ".sarif")
    assert (statuses, resolved) == (["new"], 1) and "same title or rule" in note


def test_a_retest_points_to_a_check_that_a_newer_scanner_names_differently(tmp_path):
    old, new = nuclei("192.0.2.1"), nuclei("192.0.2.1")
    new["template-id"], new["info"] = "other", {"name": "Other", "severity": "high"}
    statuses, resolved, note = retest(tmp_path, old, new, ".jsonl")
    assert (statuses, resolved) == (["new"], 1) and "a newer scanner version can use another name" in note


def test_an_unchanged_retest_has_no_hint_about_names(tmp_path):
    same = nuclei("192.0.2.1")
    assert "another name" not in retest(tmp_path, same, same, ".jsonl")[2]
