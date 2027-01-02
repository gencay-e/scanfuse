"""Accepted, dismissed and suppressed findings: own section, never open, never resolved."""

import json
from pathlib import Path

import pypdf
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from scanfuse.baseline import compare_baseline
from scanfuse.cli import app
from scanfuse.config import config_fingerprint, split_triaged, validate_config
from scanfuse.models import Finding, Host, Observation
from scanfuse.utils import deduplicate_findings

ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = Draft202012Validator(json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8")))


def scan(path: Path, *hits: tuple[str, str], port: int = 443) -> str:
    """A Nuclei file with one result per (template, host)."""
    path.write_text("\n".join(json.dumps({
        "template-id": template, "info": {"name": template.title(), "severity": "high"},
        "host": host, "ip": host, "port": str(port), "matched-at": f"https://{host}/{template}",
    }) for template, host in hits) + "\n", encoding="utf-8")
    return str(path)


def rules(path: Path, *entries: dict) -> str:
    path.write_text(json.dumps({"triage": list(entries)}), encoding="utf-8")
    return str(path)


def run(out: Path, *args: str, fmt: str = "json", code: int = 0) -> str:
    result = CliRunner().invoke(app, [*args, "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == code, result.output
    return result.output


def report(out: Path) -> dict:
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert [e.message for e in VALIDATOR.iter_errors(data)] == []
    return data


ACCEPT_A = {"host": "192.0.2.1", "title": "weak-tls", "status": "accepted", "reason": "Old device | <b>replaced</b> in March"}


def test_rule_for_one_host_leaves_the_other_open(tmp_path):
    src = scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1"), ("weak-tls", "192.0.2.2"))
    run(tmp_path / "o", src, "-c", rules(tmp_path / "c.yaml", ACCEPT_A))
    data = report(tmp_path / "o")
    assert [h["ip"] for f in data["findings"] for h in f["hosts"]] == ["192.0.2.2"]
    (triaged,) = data["triaged"]
    assert triaged["hosts"][0]["ip"] == "192.0.2.1"
    assert triaged["triage"] == {"status": "accepted", "reason": ACCEPT_A["reason"]}


def test_no_triage_leaves_the_report_unchanged(tmp_path):
    run(tmp_path / "o", scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1")))
    data = report(tmp_path / "o")
    assert "triaged" not in data and "triage" not in data["findings"][0]


def test_accepting_after_the_first_test_keeps_the_retest_comparable(tmp_path):
    first = scan(tmp_path / "1.jsonl", ("weak-tls", "192.0.2.1"), ("sqli", "192.0.2.1"), ("xss", "192.0.2.1"))
    run(tmp_path / "a", first)
    second = scan(tmp_path / "2.jsonl", ("weak-tls", "192.0.2.1"), ("sqli", "192.0.2.1"), ("rce", "192.0.2.1"))
    run(tmp_path / "b", second, "-c", rules(tmp_path / "c.yaml", ACCEPT_A), "--baseline", str(tmp_path / "a/report.json"))
    data = report(tmp_path / "b")
    assert data["baseline_comparison"]["scope"] == "same"
    assert {f["title"]: f["status"] for f in data["findings"]} == {"Sqli": "unchanged", "Rce": "new"}
    assert [f["title"] for f in data["resolved"]] == ["Xss"]
    assert [f["title"] for f in data["triaged"]] == ["Weak-Tls"]

    # Accepted in the baseline and open again: known, not new. On another host it is new.
    third = scan(tmp_path / "3.jsonl", ("weak-tls", "192.0.2.1"))
    run(tmp_path / "c", third, "--baseline", str(tmp_path / "b/report.json"))
    assert [f["status"] for f in report(tmp_path / "c")["findings"]] == ["unchanged"]
    other = scan(tmp_path / "4.jsonl", ("weak-tls", "192.0.2.1"), ("weak-tls", "192.0.2.9"))
    run(tmp_path / "d", other, "-c", str(tmp_path / "c.yaml"), "--baseline", str(tmp_path / "b/report.json"))
    assert [f["status"] for f in report(tmp_path / "d")["findings"]] == ["new"]


@pytest.mark.parametrize("moved", ["host", "folder"])
def test_the_retest_rules_for_moved_findings_apply_to_accepted_ones(tmp_path, moved):
    def scan_again(name: str, number: int) -> str:
        if moved == "host":
            return scan(tmp_path / name, ("weak-tls", f"192.0.2.{number}"))
        (tmp_path / name).write_text(json.dumps({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "demo"}}, "originalUriBaseIds": {"ROOT": {"uri": f"file:///ci/{number}/"}},
            "results": [{"ruleId": "R", "message": {"text": "Weak-Tls"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "a.py", "uriBaseId": "ROOT"}, "region": {"startLine": 5}}}]}]}]}), encoding="utf-8")
        return str(tmp_path / name)
    cfg = rules(tmp_path / "c.yaml", {"title": "*", "status": "accepted", "reason": "r"})
    run(tmp_path / "a", scan_again("1.txt", 1))
    run(tmp_path / "b", scan_again("2.txt", 7), "-c", cfg, "--baseline", str(tmp_path / "a/report.json"))
    data = report(tmp_path / "b")
    assert len(data["triaged"]) == 1 and data["resolved"] == []
    run(tmp_path / "c", scan_again("3.txt", 8), "--baseline", str(tmp_path / "b/report.json"))
    data = report(tmp_path / "c")
    assert [f["status"] for f in data["findings"]] == ["unchanged"] and data["resolved"] == []


def test_accepted_on_one_host_does_not_hide_the_fix_on_another(tmp_path):
    cfg = rules(tmp_path / "c.yaml", ACCEPT_A)
    run(tmp_path / "a", scan(tmp_path / "1", ("weak-tls", "192.0.2.1"), ("weak-tls", "192.0.2.2")), "-c", cfg)
    run(tmp_path / "b", scan(tmp_path / "2", ("weak-tls", "192.0.2.1"), ("x", "192.0.2.2")), "-c", cfg,
        "--baseline", str(tmp_path / "a/report.json"))
    data = report(tmp_path / "b")
    assert [f["hosts"][0]["ip"] for f in data["resolved"]] == ["192.0.2.2"] and len(data["triaged"]) == 1


@pytest.mark.parametrize(("status", "resolved"), [("accepted", 1), ("false_positive", 0)])
def test_accepted_finding_that_is_gone(tmp_path, status, resolved):
    cfg = rules(tmp_path / "c.yaml", {**ACCEPT_A, "status": status})
    run(tmp_path / "a", scan(tmp_path / "1", ("weak-tls", "192.0.2.1"), ("x", "192.0.2.2")), "-c", cfg)
    output = run(tmp_path / "b", scan(tmp_path / "2", ("x", "192.0.2.2")), "-c", cfg, "--baseline", str(tmp_path / "a/report.json"))
    data = report(tmp_path / "b")
    assert len(data["resolved"]) == resolved and "triage" not in json.dumps(data["resolved"])
    assert "1 host(s) of the baseline have no finding at all in this run: 192.0.2.1" in " ".join(output.split())


def test_ignored_titles_are_counted(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(json.dumps({"triage": [ACCEPT_A], "ignore_titles": ["weak"]}), encoding="utf-8")
    run(tmp_path / "o", scan(tmp_path / "s", ("weak-tls", "192.0.2.1")), "-c", str(cfg), fmt="markdown")
    assert "1 finding(s) left out by the configuration" in (tmp_path / "o/index.md").read_text(encoding="utf-8")


def test_a_host_with_only_accepted_findings_was_scanned(tmp_path):
    src = scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1"), ("sqli", "192.0.2.2"))
    run(tmp_path / "a", src)
    text = run(tmp_path / "b", src, "-c", rules(tmp_path / "c.yaml", ACCEPT_A), "--baseline", str(tmp_path / "a/report.json"))
    assert "no finding at all" not in text and "reports nothing more" not in text


def test_nosemgrep_added_between_two_scans_is_not_a_fix(tmp_path):
    def semgrep(name: str, ignored: bool) -> str:
        path = tmp_path / name
        path.write_text(json.dumps({"results": [{
            "check_id": "py.eval", "path": "a.py", "start": {"line": 3}, "end": {"line": 3},
            "extra": {"message": "Eval", "severity": "ERROR", "is_ignored": ignored}}]}), encoding="utf-8")
        return str(path)
    run(tmp_path / "a", semgrep("1.json", False))
    run(tmp_path / "b", semgrep("2.json", True), "--baseline", str(tmp_path / "a/report.json"))
    data = report(tmp_path / "b")
    assert data["findings"] == [] and data["resolved"] == []
    assert data["triaged"][0]["triage"]["status"] == "suppressed"


def test_all_formats_name_the_reason_and_do_not_count_it(tmp_path):
    src = scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1"))
    cfg = rules(tmp_path / "c.yaml", ACCEPT_A)
    run(tmp_path / "m", src, "-c", cfg, fmt="markdown")
    index = (tmp_path / "m/index.md").read_text(encoding="utf-8")
    assert "Total Findings: 0" in index and "[accepted risk] Weak-Tls" in index and "replaced" in index
    page = (tmp_path / "m/report.html").read_text(encoding="utf-8")
    assert "Accepted and dismissed findings" in page and "<b>replaced" not in page
    run(tmp_path / "p", src, "-c", cfg, fmt="pdf")
    text = pypdf.PdfReader(str(tmp_path / "p/report.pdf")).pages[0].extract_text()
    assert "0 findings" in text and "accepted risk" in text and "in March" in text
    assert "1 accepted, dismissed or suppressed finding(s) are not part of the" in " ".join(
        run(tmp_path / "x", src, "-c", cfg, fmt="csv").split())


def test_sarif_round_trip_keeps_the_triage(tmp_path):
    src = scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1"), ("sqli", "192.0.2.1"))
    run(tmp_path / "a", src, "-c", rules(tmp_path / "c.yaml", ACCEPT_A), fmt="sarif")
    results = json.loads((tmp_path / "a/report.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert [len(r["suppressions"]) for r in results] == [0, 1]
    run(tmp_path / "b", str(tmp_path / "a/report.sarif"))
    data = report(tmp_path / "b")
    assert [f["title"] for f in data["findings"]] == ["Sqli"]
    assert data["triaged"][0]["triage"]["status"] == "accepted"


def test_severity_filter_applies_to_accepted_findings(tmp_path):
    src = scan(tmp_path / "s.jsonl", ("weak-tls", "192.0.2.1"))
    run(tmp_path / "o", src, "-c", rules(tmp_path / "c.yaml", ACCEPT_A), "-s", "Critical")
    assert "triaged" not in report(tmp_path / "o")


@pytest.mark.parametrize("rule", [
    {"title": "x", "status": "accepted"},
    {"title": "x", "status": "accepted", "reason": " "},
    {"title": "x", "status": "suppressed", "reason": "r"},
    {"title": "x", "reason": "r"},
    {"title": "x", "status": ["accepted"], "reason": "r"},
    {"status": "accepted", "reason": "r"},
    {"title": "x", "status": "accepted", "reason": "r", "severity": "Low"},
    {"title": "x", "status": "accepted", "reason": "\ud800"},
])
def test_invalid_rules(rule):
    with pytest.raises(ValueError, match=r"triage\[0\]"):
        validate_config({"triage": [rule]})


def test_status_and_reason_belong_to_triage_only():
    for section in ("overrides", "exclusions"):
        with pytest.raises(ValueError, match="cannot use reason"):
            validate_config({section: [{"title": "x", "reason": "r"}]})


def test_triage_does_not_change_the_fingerprint():
    assert config_fingerprint({"triage": [ACCEPT_A]}) == config_fingerprint({})


_HITS = st.sets(st.tuples(st.sampled_from(["a", "b", "c"]), st.integers(1, 4)), min_size=1)
_RULES = st.sets(st.tuples(st.sampled_from(["a", "b", "c"]), st.none() | st.integers(1, 4),
                           st.sampled_from(["accepted", "false_positive"]), st.sampled_from(["r1", "r2"])), max_size=4)


def _pipeline(hits: set, chosen: set, baseline: Path | None = None) -> tuple[dict, dict[str, list[Finding]]]:
    """Triage, merge and compare like the command line. One tool reports each title on several hosts."""
    config = {"triage": [{"title": title, "status": status, "reason": reason, **({"host": f"192.0.2.{host}"} if host else {})}
                         for title, host, status, reason in sorted(chosen, key=str)]}
    raw = [Finding(title=title, severity="Low", description="d", source_tool="nuclei", hosts=[Host(ip=f"192.0.2.{host}")],
                   observations=[Observation(host=f"192.0.2.{host}", location=f"/{title}", source_tool="nuclei")])
           for title, host in sorted(hits)]
    active, marked = split_triaged(raw, config)
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in marked:
        groups.setdefault((f.triage.status, f.triage.reason), []).append(f)
    result = {"findings": deduplicate_findings(active), "resolved": [],
              "triaged": [f for group in groups.values() for f in deduplicate_findings(group)]}
    if baseline:
        result["resolved"] = compare_baseline(result["findings"], baseline, triaged=result["triaged"])
    data = {"schema_version": 2, "complete": True, **{name: [f.model_dump() for f in found] for name, found in result.items()}}
    return data, result


@settings(max_examples=300, deadline=None)
@given(_HITS, _RULES, _RULES)
def test_changing_only_the_rules_makes_nothing_new_or_resolved(tmp_path_factory, hits, before, after):
    path = tmp_path_factory.getbasetemp() / "rules-baseline.json"
    path.write_text(json.dumps(_pipeline(hits, before)[0]), encoding="utf-8")
    result = _pipeline(hits, after, path)[1]
    assert {f.status for f in result["findings"]} <= {"unchanged"} and result["resolved"] == []
    assert {(f.title, h.ip) for name in ("findings", "triaged") for f in result[name] for h in f.hosts} == {
        (title, f"192.0.2.{host}") for title, host in hits}


@settings(max_examples=300, deadline=None)
@given(_HITS, _HITS, _RULES, _RULES)
def test_titles_decide_what_is_new_and_resolved(tmp_path_factory, old, new, before, after):
    """Without a common title a finding is new or resolved; the same title on the same host is neither."""
    path = tmp_path_factory.getbasetemp() / "hits-baseline.json"
    first, was = _pipeline(old, before)
    path.write_text(json.dumps(first), encoding="utf-8")
    result = _pipeline(new, after, path)[1]
    old_titles, new_titles = {title for title, _ in old}, {title for title, _ in new}
    places = {(title, f"192.0.2.{host}") for title, host in old & new}
    for f in result["findings"]:
        if f.title not in old_titles:
            assert f.status == "new"
        elif any((f.title, h.ip) in places for h in f.hosts):
            assert f.status == "unchanged"
    resolved = {f.title for f in result["resolved"]}
    assert not any((f.title, h.ip) in places and len(f.hosts) == 1 for f in result["resolved"] for h in f.hosts)
    dismissed = {f.title for f in was["triaged"] if f.triage.status == "false_positive"}
    assert old_titles - new_titles - dismissed <= resolved
