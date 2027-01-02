import pytest

from scanfuse.config import apply_overrides, validate_config
from scanfuse.models import Finding


def _finding(port="80/tcp"):
    return Finding(title="Rule", severity="High", description="d", source_tool="test", port=port)


def test_numeric_config_port_matches_port_with_protocol():
    assert apply_overrides([_finding()], {"exclusions": [{"port": 80}]}) == []


def test_exclusion_rejects_override_only_fields():
    for field, value in (("severity", "Low"), ("tags", ["accepted"])):
        with pytest.raises(ValueError, match="cannot use severity or tags"):
            validate_config({"exclusions": [{"title": "Rule", field: value}]})


def test_source_tool_override_is_order_independent_for_merged_findings():
    cfg = {"overrides": [{"source_tool": "zap*", "severity": "Low"}]}
    first = Finding(title="XSS", severity="High", description="d", source_tool="zap, burp")
    second = Finding(title="XSS", severity="High", description="d", source_tool="burp, zap")
    # Burp reported High too, and the rule says nothing about Burp.
    assert [f.severity for f in apply_overrides([first, second], cfg)] == ["High", "High"]
    cfg = {"overrides": [{"source_tool": "[zb]*", "severity": "Low"}]}
    assert [f.severity for f in apply_overrides([first, second], cfg)] == ["Low", "Low"]


def test_cli_warns_on_unmatched_config_rules_without_polluting_json_notes(tmp_path):
    import json

    from typer.testing import CliRunner

    from scanfuse.cli import app

    scan = tmp_path / "scan.jsonl"
    scan.write_text(json.dumps({"template-id": "t1", "info": {"name": "SQL Injection", "severity": "high"}}) + "\n", encoding="utf-8")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(json.dumps({
        "ignore_titles": ["Nonexistent Ignore"],
        "overrides": [{"title": "Nonexistent Override", "severity": "Low"}],
        "exclusions": [{"title": "Nonexistent Exclusion"}],
        "triage": [{"title": "SQL Injektion", "status": "accepted", "reason": "typo"}],
    }), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [str(scan), "-c", str(cfg), "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    flat = " ".join(result.output.split())
    assert "Loaded configuration from" in flat
    assert "1 ignore title, 1 override, 1 exclusion, 1 triage rule" in flat
    assert "Loaded 0 ignore rules" not in flat
    assert "4 configuration rule(s) matched no findings:" in flat
    assert 'ignore_titles[0] ("Nonexistent Ignore")' in flat
    assert 'overrides[0] (title="Nonexistent Override")' in flat
    assert 'exclusions[0] (title="Nonexistent Exclusion")' in flat
    assert 'triage[0] (title="SQL Injektion")' in flat
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert "notes" not in data


def test_cli_no_unmatched_warning_when_rules_match(tmp_path):
    import json

    from typer.testing import CliRunner

    from scanfuse.cli import app

    scan = tmp_path / "scan.jsonl"
    scan.write_text("\n".join(json.dumps({"template-id": t, "info": {"name": n, "severity": "high"}})
                              for t, n in (("t1", "Alpha"), ("t2", "Beta"), ("t3", "Gamma"), ("t4", "Delta"))) + "\n",
                    encoding="utf-8")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(json.dumps({
        "ignore_titles": ["Alpha"],
        "overrides": [{"title": "Beta", "severity": "Low"}],
        "exclusions": [{"title": "Gamma"}],
        "triage": [{"title": "Delta", "status": "accepted", "reason": "accepted"}],
    }), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [str(scan), "-c", str(cfg), "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "matched no findings" not in result.output
    assert "Loaded 0 ignore rules" not in result.output


def test_cli_config_with_only_triage_prints_accurate_summary(tmp_path):
    import json

    from typer.testing import CliRunner

    from scanfuse.cli import app

    scan = tmp_path / "scan.jsonl"
    scan.write_text(json.dumps({"template-id": "t1", "info": {"name": "Delta", "severity": "high"}}) + "\n", encoding="utf-8")
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(json.dumps({"triage": [{"title": "Delta", "status": "accepted", "reason": "ok"}]}), encoding="utf-8")
    result = CliRunner().invoke(app, [str(scan), "-c", str(cfg), "--format-out", "json", "-o", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert "1 triage rule" in result.output
    assert "Loaded 0 ignore rules" not in result.output


def test_cli_ignore_titles_matching_only_resolved_finding_is_not_unmatched(tmp_path):
    import json

    from typer.testing import CliRunner

    from scanfuse.cli import app
    from scanfuse.config import config_fingerprint

    s1 = tmp_path / "s1.jsonl"
    s2 = tmp_path / "s2.jsonl"
    s1.write_text(json.dumps({"template-id": "old", "info": {"name": "Old Issue", "severity": "high"}}) + "\n", encoding="utf-8")
    s2.write_text(json.dumps({"template-id": "new", "info": {"name": "Current Issue", "severity": "high"}}) + "\n", encoding="utf-8")
    cfg_data = {"ignore_titles": ["Old Issue"]}
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(json.dumps(cfg_data), encoding="utf-8")
    base = tmp_path / "base"
    assert CliRunner().invoke(app, [str(s1), "--format-out", "json", "-o", str(base)]).exit_code == 0
    # Match the baseline scope fingerprint so "Old Issue" enters resolved before ignore_titles runs.
    base_report = json.loads((base / "report.json").read_text(encoding="utf-8"))
    base_report["scope"]["config_fingerprint"] = config_fingerprint(cfg_data)
    (base / "report.json").write_text(json.dumps(base_report), encoding="utf-8")
    res = CliRunner().invoke(app, [str(s2), "-c", str(cfg), "--baseline", str(base / "report.json"),
                                   "--format-out", "json", "-o", str(tmp_path / "out")])
    assert res.exit_code == 0, res.output
    assert "matched no findings" not in res.output
    assert json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))["resolved"] == []
