"""Regression tests for the external findings 9, 12, 27, 29, 39, 42 and B6 before 1.6.0."""

import csv
import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanfuse.baseline import ScopeCheck, compare_baseline
from scanfuse.cli import _retest_hints, app
from scanfuse.engine import ScanfuseEngine
from scanfuse.html_report import render_report_fragment
from scanfuse.i18n import localize_baseline_note
from scanfuse.models import Finding, Host, Observation, PhysicalLocation
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.csv_input import CsvParser, read_csv_rows
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.sarif import SarifParser
from scanfuse.parsers.trivy import TrivyParser
from scanfuse.reporters.markdown import code_fence, md_escape, md_text
from scanfuse.utils import deduplicate_findings


def _write(path: Path, data: object) -> str:
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _finding(title="X", hosts=("192.0.2.1",), **fields) -> Finding:
    return Finding(**{"title": title, "severity": "Low", "description": "d", "source_tool": "nuclei",
                      "hosts": [h if isinstance(h, Host) else Host(ip=h) for h in hosts], **fields})


@pytest.mark.parametrize("control", ["\x00", "\x02", "\x03", "\x1b", "\x7f"])
def test_control_characters_cannot_fake_a_heading_or_close_a_code_block(control):
    for text in (f"{control}# Fake", f"a\n{control}# Fake", f"#{control}# Fake"):
        assert "<h" not in render_report_fragment(md_text(text))
        assert "<h" not in render_report_fragment(md_escape(text))
    data = f"a\n``{control}`\n# Fake"
    fence = code_fence(data)
    html = render_report_fragment(f"{fence}\n{data}\n{fence}\n")
    assert "<h" not in html and html.count("<pre>") == 1


def _trivy(tmp_path: Path, **result) -> list[Finding]:
    return TrivyParser().parse(_write(tmp_path / "trivy.json", {
        "SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "filesystem", "Results": [result],
    }))


def test_trivy_file_and_line_are_shown_in_reports(tmp_path):
    findings = _trivy(tmp_path, Target="Dockerfile", Class="config", Type="dockerfile", Misconfigurations=[
        {"ID": "DS1", "Title": "T", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 42, "EndLine": 42}}])
    assert any("Dockerfile" in place and "line 42" in place for place in findings[0].affected())
    ScanfuseEngine(str(tmp_path / "md")).export_findings(findings)
    assert any("line 42" in p.read_text(encoding="utf-8") for p in (tmp_path / "md").glob("*.md"))


def test_remediation_names_every_package_of_a_merged_cve(tmp_path):
    findings = deduplicate_findings(_trivy(tmp_path, Target="x", Class="os-pkgs", Type="debian", Vulnerabilities=[
        {"VulnerabilityID": "CVE-2020-0001", "PkgName": name, "InstalledVersion": "1", "FixedVersion": "2",
         "Severity": "HIGH", "Title": "T"} for name in ("libssl", "openssl", "libssl")]))
    assert len(findings) == 1
    assert findings[0].remediation.splitlines() == ["Update libssl from 1 to 2.", "Update openssl from 1 to 2."]


def test_remediation_of_another_tool_is_not_mixed_in():
    merged = deduplicate_findings([_finding(remediation="Do A."), _finding(remediation="Do B.", source_tool="zap")])
    assert len(merged) == 1 and merged[0].remediation in ("Do A.", "Do B.")


def test_remediation_with_several_paragraphs_stays_as_it_is():
    text = "First.\n\nSecond.\n\nThird."

    def fix(*texts, tools=("nuclei",) * 3):
        findings = [_finding(remediation=text, source_tool=tool) for text, tool in zip(texts, tools, strict=False)]
        return deduplicate_findings(findings)[0].remediation
    assert fix(text, text) == fix(text, text.replace("\n", "\r\n")) == text
    assert fix(text, "Other.") in (f"{text}\n\nOther.", f"Other.\n\n{text}")
    assert fix("Update A.", "Update A.\nUpdate B.") == "Update A.\nUpdate B."
    # Merging in two steps, also through a JSON report, gives the same as in one.
    one, two, three, patch = (_finding(remediation=text, source_tool=tool) for text, tool in
                              (("A.", "trivy"), ("B.", "trivy"), ("C.", "trivy"), ("Patch.", "manual")))
    first = deduplicate_findings([one, two])[0]
    first = Finding.model_validate_json(first.model_dump_json())
    assert deduplicate_findings([first, three])[0].remediation == "A.\nB.\nC."
    for order in ([first, patch], [patch, first]):
        assert deduplicate_findings(order)[0].remediation == "A.\nB."
    # The tool that names a fix for each package wins over the first one in the alphabet.
    assert fix("Update A.", "Update B.", "Patch.", tools=("trivy", "trivy", "manual")) == "Update A.\nUpdate B."


@pytest.mark.parametrize("run", [
    {},
    {"results": None},
    {"externalPropertyFileReferences": {"results": [{"location": {"uri": "x.sarif"}}]}},
])
def test_sarif_without_determined_results_is_no_clean_scan(tmp_path, run):
    path = _write(tmp_path / "a.sarif", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, **run}]})
    with pytest.raises(ValueError, match="results"):
        SarifParser().parse(path)


def test_sarif_with_an_empty_result_list_is_a_clean_scan(tmp_path):
    path = _write(tmp_path / "a.sarif", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": []}]})
    assert SarifParser().parse(path) == []


@pytest.fixture
def host_hint(tmp_path):
    """The host hint of a retest, with the real pairing of the baseline comparison."""
    def run(current, previous, min_severity=None, **options):
        engine = ScanfuseEngine(str(tmp_path / "base"))
        engine.scope = engine.report_scope()
        engine.export_json(previous, replace=True)
        check = ScopeCheck(engine.scope)
        resolved = compare_baseline(current, tmp_path / "base" / "report.json", scope=check, **options)
        hints = _retest_hints(current, check.previous, resolved, min_severity, host_changes=check.host_changes,
                              triaged=options.get("triaged"))
        return " ".join(h for h in hints if h.startswith("Some unchanged finding(s)"))
    return run


def test_retest_names_hosts_that_an_unchanged_finding_gained_or_lost(host_hint):
    old = [_finding(hosts=("192.0.2.1", "192.0.2.2")), _finding("Y", hosts=("192.0.2.2",))]
    hint = host_hint([_finding(hosts=("192.0.2.1", "192.0.2.3")), _finding("Y", hosts=("192.0.2.2",))], old)
    assert "no longer on X: 192.0.2.2" in hint and "newly on X: 192.0.2.3" in hint and "Y" not in hint
    german = localize_baseline_note(hint, "de")
    assert "nicht mehr auf X: 192.0.2.2; neu auf X: 192.0.2.3. Der Status zeigt das nicht." in german
    assert host_hint([f.model_copy(deep=True) for f in old], old) == ""


def test_retest_host_hint_in_german_leaves_the_title_alone(host_hint):
    title = "Bad. The status does not show this. Z"
    hint = host_hint([_finding(title, hosts=("192.0.2.1", "192.0.2.3"))], [_finding(title, hosts=("192.0.2.1", "192.0.2.2"))])
    assert localize_baseline_note(f"A. {hint}", "de") == (
        f"A. Einige unveränderte Funde haben andere Hosts als in der Baseline: nicht mehr auf {title}: 192.0.2.2; "
        f"neu auf {title}: 192.0.2.3. Der Status zeigt das nicht.")


def test_retest_host_hint_knows_other_names_of_the_same_host(host_hint):
    def on(*hosts):
        return [_finding(hosts=[Host(ip=ip, hostname=name) for ip, name in hosts])]
    old = on(("192.0.2.1", None), ("unknown", "b.test"), ("192.0.2.9", "c.test"))
    assert host_hint(on(("192.0.2.1", "a.test"), ("192.0.2.2", "B.test"), ("192.0.2.10", "c.test")), old) == ""
    # Two names on one address are two hosts, and so are two addresses with one name.
    a, b = ("192.0.2.1", "a.test"), ("192.0.2.1", "b.test")
    assert "no longer on X: 192.0.2.1 (b.test)" in host_hint(on(a), on(a, b))
    second = ("192.0.2.2", "a.test")
    assert "no longer on X: 192.0.2.2 (a.test)" in host_hint(on(a), on(a, second))
    assert "newly on X: 192.0.2.2 (a.test)" in host_hint(on(a, second), on(a))


def _trivy_place(line, host):
    return _finding(hosts=(host,), source_tool="trivy", observations=[Observation(
        host=host, source_tool="trivy", physical_location=PhysicalLocation(uri="Dockerfile", start_line=line, end_line=line))])


@pytest.mark.parametrize("kind", [
    lambda n, host: _finding(hosts=(host,), identifiers=[f"CVE-2026-100{n}"]),
    lambda n, host: _finding(hosts=(host,), identifiers=[f"nessus-plugin:{n}00"], source_tool="nessus"),
    lambda n, host: _trivy_place(n * 10, host),
])
def test_retest_host_hint_keeps_findings_with_one_title_apart(host_hint, kind):
    a, b = "192.0.2.1", "192.0.2.2"
    hint = host_hint([kind(1, b), kind(2, a)], [kind(1, a), kind(2, b)])
    assert "no longer on X: 192.0.2.1, 192.0.2.2; newly on X: 192.0.2.2, 192.0.2.1" in hint
    # One is resolved, the other did not move.
    assert host_hint([kind(2, b)], [kind(1, a), kind(2, b)]) == ""


def test_retest_host_hint_with_places_triage_and_severity(host_hint):
    def at(host, *places, **fields):
        return _finding(hosts=(host,), observations=[
            Observation(host=host, location=place, method="GET", source_tool="nuclei") for place in places], **fields)
    a, b, c = "192.0.2.1", "192.0.2.2", "192.0.2.3"
    assert host_hint([at(a, "/a", "/a2"), at(c, "/c")], [at(a, "/a"), at(b, "/b")]) == ""
    both = [_finding(hosts=(a, b))]
    assert host_hint([_finding(hosts=(a,))], both, triaged=[_finding(hosts=(b,))]) == ""
    assert "no longer on X: 192.0.2.2" in host_hint([_finding(hosts=(a,))], both)
    assert host_hint([_finding(hosts=(a,))], both, min_severity="High") == ""


def test_retest_host_hint_for_findings_that_match_only_loosely(host_hint):
    a, b, c = "192.0.2.1", "192.0.2.2", "192.0.2.3"

    def trivy(host, line=None, ident="trivy:DS002", tool="trivy"):
        return _finding(hosts=(host,), source_tool=tool, identifiers=[ident], observations=[Observation(
            host=host, source_tool=tool, physical_location=PhysicalLocation(uri="Dockerfile", start_line=line))])
    moved = "no longer on X: 192.0.2.1; newly on X: 192.0.2.2"
    assert moved in host_hint([trivy(b, 5)], [trivy(a)])
    both = trivy(a, ident="trivy:DS-0002")
    both.hosts.append(Host(ip=b))
    assert "newly on X: 192.0.2.2" in host_hint([both], [trivy(a)])
    assert moved in host_hint([_finding(hosts=(b,), source_tool="nessus")], [_finding(hosts=(a,))])
    # One of many findings with the same title gets another id and another host.
    many = [_finding(hosts=(a,), identifiers=[f"CVE-2026-{n:05}"]) for n in range(300)]
    current = [f.model_copy(deep=True) for f in many]
    current[240] = _finding(hosts=(a, b), identifiers=["CVE-2026-00240", "CWE-79"])
    assert "newly on X: 192.0.2.2" in host_hint(current, many)
    # A finding that is now two, one of them below the threshold
    def at(hosts, *places, **fields):
        return _finding(hosts=hosts, observations=[
            Observation(host=host, location=place, method="GET", source_tool="nuclei") for host in hosts for place in places], **fields)
    split = [at((a,), "/a"), at((b,), "/b", severity="High")]
    assert "no longer on X: 192.0.2.3" in host_hint(split, [at((a, b, c), "/a", "/b", severity="High")], min_severity="Medium")
    # Exact and loose matches with one title belong together.
    apart = [at((a,), "/a"), at((b,), "/a", "/b"), at((c,), "/c")]
    together = [at((a, b), "/a"), at((c,), "/c", "/d")]
    assert host_hint([f.model_copy(deep=True) for f in together], apart) == ""
    assert host_hint([f.model_copy(deep=True) for f in apart], together) == ""
    one, two = [at((a, b), "/a")], [at((a,), "/a"), at((b, c), "/a", "/b")]
    assert "newly on X: 192.0.2.3" in host_hint([f.model_copy(deep=True) for f in two], one)
    assert "no longer on X: 192.0.2.3" in host_hint([f.model_copy(deep=True) for f in one], two)
    assert host_hint([_finding(hosts=(a,))], [_finding(hosts=("unknown",))]) == ""
    # Without a host in one of the reports nothing is known about a change.
    assert host_hint([_finding(hosts=(a,))], [_finding(hosts=())]) == ""


def test_retest_host_hint_is_fast_for_many_findings(host_hint):
    many = [_finding(f"T{n % 50}", hosts=("192.0.2.1",), identifiers=[f"CVE-2026-{n:05}"]) for n in range(5000)]
    start = time.perf_counter()
    assert host_hint([f.model_copy(deep=True) for f in many], many) == ""
    everywhere = [_finding(f"T{n % 50}", hosts=("192.0.2.1", "192.0.2.2"), identifiers=[f"CVE-2026-{n:05}"]) for n in range(5000)]
    assert "newly on T0: 192.0.2.2" in host_hint(everywhere, many)
    assert time.perf_counter() - start < 15


@pytest.mark.parametrize("parser, text", [
    (NiktoParser, 'host,port,id,method,uri,msg\na.test,80,1,GET,/,First\na.test,443,2,GET,/x,"Cut off'),
    (CsvParser, 'Title,Severity,Host\nFirst,High,192.0.2.1\nSecond,High,"192.0.2'),
])
def test_csv_cut_off_inside_quotes_is_a_partial_import(tmp_path, parser, text):
    path = tmp_path / "a.csv"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PartialImportError, match="cut off") as error:
        parser().parse(str(path))
    assert len(error.value.findings) == 1
    path.write_text(text + '"\n', encoding="utf-8")
    assert len(parser().parse(str(path))) == 2


def test_csv_reader_at_the_end_of_the_file(tmp_path):
    assert read_csv_rows("a,b\\", ",", escapechar="\\") == ([["a", "b\\"]], [])
    assert read_csv_rows("a,b\\\n", ",", escapechar="\\") == ([["a", "b\n"]], [])
    (tmp_path / "a.csv").write_text('Title,Severity,"Host', encoding="utf-8")
    with pytest.raises(ValueError, match="cut off"):
        CsvParser().parse(str(tmp_path / "a.csv"))


def test_foreign_csv_with_a_status_column_is_no_incomplete_report(tmp_path):
    (tmp_path / "a.csv").write_text("Title,Severity,Host,Import Status\nT,High,192.0.2.1,incomplete note\n", encoding="utf-8")
    (tmp_path / "a.csv.status.json").write_text('{"job": "done"}', encoding="utf-8")
    assert len(CsvParser().parse(str(tmp_path / "a.csv"))) == 1


def test_trivy_start_line_without_end_line_is_shown(tmp_path):
    findings = _trivy(tmp_path, Target="src/app.py", Class="config", Type="t", Misconfigurations=[
        {"ID": "DS1", "Title": "T", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": line}} for line in (10, 20)])
    places = [place for f in findings for place in f.affected()]
    assert [place.rsplit(" ", 1)[-1] for place in places] == ["src/app.py:10", "src/app.py:20"]


def test_damaged_status_file_of_an_own_csv_report_is_no_clean_scan(tmp_path):
    ScanfuseEngine(str(tmp_path)).export_csv([])
    assert CsvParser().parse(str(tmp_path / "report.csv")) == []
    (tmp_path / "report.csv.status.json").write_text("{invalid", encoding="utf-8")
    with pytest.raises(ValueError, match="incomplete"):
        CsvParser().parse(str(tmp_path / "report.csv"))


def test_incomplete_own_csv_report_stays_incomplete(tmp_path):
    errors = [{"file": "a.xml", "message": "broken"}]
    ScanfuseEngine(str(tmp_path / "empty")).export_csv([], errors=errors)
    ScanfuseEngine(str(tmp_path / "one")).export_csv([_finding()], errors=errors)
    (tmp_path / "one" / "report.csv.status.json").unlink()
    ScanfuseEngine(str(tmp_path / "ok")).export_csv([_finding()])
    for name, complete in (("empty", False), ("one", False), ("ok", True)):
        out = tmp_path / f"{name}-json"
        result = CliRunner().invoke(app, ["-f", "csv", str(tmp_path / name / "report.csv"), "-o", str(out), "--format-out", "json"])
        assert result.exit_code == (0 if complete else 1), result.output
        if name != "empty":
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            assert report["complete"] is complete and len(report["findings"]) == 1
    with open(tmp_path / "one" / "report.csv", encoding="utf-8", newline="") as f:
        assert next(csv.DictReader(f))["Import Status"].startswith("incomplete")


def test_print_keeps_the_number_of_filtered_findings():
    from scanfuse.html_report import _REPORT_STYLE
    printed = _REPORT_STYLE.split("@media print", 1)[1].split("body {", 1)[0]
    assert ".filter-bar { display: none" not in printed
    assert ".filter-bar > :not(#filterCount), #filterCount:empty { display: none !important; }" in printed
