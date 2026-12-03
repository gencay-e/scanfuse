import json

import pytest
from typer.testing import CliRunner

from scanfuse.cli import app
from scanfuse.engine import ScanfuseEngine
from scanfuse.models import Finding, Host, LogicalLocation, Observation
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.sarif import SarifParser
from scanfuse.utils import deduplicate_findings


def _sarif() -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{
                "id": "python.lang.security.audit.eval-detected",
                "name": "Dangerous eval",
                "help": {"text": "Avoid eval.", "markdown": "Avoid eval."},
                "helpUri": "https://example.test/rule",
                "properties": {"security-severity": "8.0"},
            }]}},
            "results": [{
                "ruleId": "python.lang.security.audit.eval-detected",
                "level": "error",
                "message": {"text": "eval() was detected"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "https://192.0.2.10/app.py"},
                    "region": {"startLine": 12},
                }}],
            }],
        }],
    }


def test_sarif_parser_maps_rule_result_and_location(tmp_path):
    path = tmp_path / "scan.sarif"
    path.write_text(json.dumps(_sarif()), encoding="utf-8")
    finding = SarifParser().parse(str(path))[0]
    assert finding.title == "Dangerous eval"
    assert "eval() was detected" in finding.description
    assert finding.severity == "High"
    assert finding.source_tool == "Semgrep"
    assert finding.hosts[0].ip == "192.0.2.10"
    assert finding.evidence[0].data.endswith(":12")
    assert finding.references == ["https://example.test/rule"]


def test_sarif_explicit_format_and_export(tmp_path):
    source = tmp_path / "scan.sarif"
    source.write_text(json.dumps(_sarif()), encoding="utf-8")
    output = tmp_path / "report"
    findings = ScanfuseEngine(str(output)).process_file(str(source), "sarif")
    ScanfuseEngine(str(output)).export_sarif(findings)
    exported = json.loads((output / "report.sarif").read_text(encoding="utf-8"))
    assert exported["version"] == "2.1.0"
    assert exported["runs"][0]["results"][0]["ruleId"] == findings[0].identifiers[0]


def test_cli_accepts_sarif_output(tmp_path):
    source = tmp_path / "scan.sarif"
    source.write_text(json.dumps(_sarif()), encoding="utf-8")
    result = CliRunner().invoke(app, [str(source), "--format", "sarif",
                                      "--format-out", "sarif", "-o", str(tmp_path / "out")])
    assert result.exit_code == 0, result.stdout
    assert (tmp_path / "out" / "report.sarif").exists()


def test_sarif_markdown_title_and_rule_collisions_are_preserved(tmp_path):
    data = _sarif()
    data["runs"][0]["results"][0]["message"] = {"markdown": "**markdown title**"}
    data["runs"][0]["results"].append({
        "message": {"text": "second"},
        "locations": [],
    })
    source = tmp_path / "scan.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    findings = SarifParser().parse(str(source))
    assert findings[0].title == "Dangerous eval"
    assert "**markdown title**" in findings[0].description
    assert findings[1].title == "second"
    output = tmp_path / "report"
    ScanfuseEngine(str(output)).export_sarif(findings)
    exported = json.loads((output / "report.sarif").read_text(encoding="utf-8"))
    rule_ids = [result["ruleId"] for result in exported["runs"][0]["results"]]
    assert len(rule_ids) == len(set(rule_ids))
    assert exported["runs"][0]["results"][0]["properties"]["references"]


def test_sarif_export_preserves_description_and_all_references(tmp_path):
    finding = Finding(
        title="Title", severity="Low", description="Long description",
        remediation="Fix it", source_tool="test", identifiers=["CWE-79"],
        references=["https://example.test/a", "https://example.test/b"],
    )
    output = tmp_path / "report"
    ScanfuseEngine(str(output)).export_sarif([finding])
    data = json.loads((output / "report.sarif").read_text(encoding="utf-8"))
    rule = data["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["fullDescription"]["text"] == "Long description"
    assert rule["properties"]["references"] == finding.references


def test_sarif_handles_null_snippet_properties_and_rule_index(tmp_path):
    data = _sarif()
    run = data["runs"][0]
    run["tool"]["driver"]["rules"][0]["defaultConfiguration"] = {"level": "error"}
    run["tool"]["driver"]["rules"][0]["properties"]["cvss"] = {"vector": 42}
    result = run["results"][0]
    result.pop("ruleId")
    result["ruleIndex"] = 0
    result["properties"] = None
    result["locations"][0]["physicalLocation"]["region"]["snippet"] = None
    source = tmp_path / "nulls.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")

    finding = SarifParser().parse(str(source))[0]
    assert finding.title == "Dangerous eval"
    assert finding.severity == "High"
    assert finding.cvss_vector is None
    assert finding.evidence[0].code == ""
    assert finding.observations[0].host == "192.0.2.10"


def test_sarif_uses_each_run_tool_name(tmp_path):
    data = _sarif()
    second = json.loads(json.dumps(data["runs"][0]))
    second["tool"]["driver"]["name"] = "CodeQL"
    second["results"][0]["locations"] = []
    data["runs"].append(second)
    source = tmp_path / "multi.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")

    findings = SarifParser().parse(str(source))
    assert [finding.source_tool for finding in findings] == ["Semgrep", "CodeQL"]


def test_sarif_uses_default_level_and_markdown_help(tmp_path):
    data = _sarif()
    rule = data["runs"][0]["tool"]["driver"]["rules"][0]
    rule["help"] = {"markdown": "See https://docs.example.test/fix"}
    rule["defaultConfiguration"] = {"level": "note"}
    rule["properties"] = {}
    data["runs"][0]["results"][0]["level"] = None
    source = tmp_path / "markdown.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")

    finding = SarifParser().parse(str(source))[0]
    assert finding.severity == "Low"
    assert finding.remediation == "See https://docs.example.test/fix"
    assert "https://docs.example.test/fix" in finding.references


def test_sarif_export_structure_follows_the_2_1_0_schema_for_locations(tmp_path):
    # The log was also checked against the official sarif-schema-2.1.0.json by hand;
    # the schema is not part of the package, so this checks the shape that matters.
    finding = Finding(
        title="T", severity="High", description="d", source_tool="zap", identifiers=["CWE-79"],
        hosts=[Host(ip="10.0.0.1", hostname="a.test"), Host(ip="unknown", hostname="b.test")],
        observations=[Observation(host="10.0.0.1", method="GET", location="/x", source_tool="zap")],
    )
    output = tmp_path / "report"
    ScanfuseEngine(str(output)).export_sarif([finding])
    data = json.loads((output / "report.sarif").read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0" and data["$schema"].endswith("sarif-2.1.0.json")
    (result,) = data["runs"][0]["results"]
    assert result["ruleId"] == "CWE-79" and result["message"]["text"] == "T"
    assert result["locations"] == [
        {"logicalLocations": [{"name": "10.0.0.1 (a.test)", "kind": "resource"}]},
        {"logicalLocations": [{"name": "b.test", "kind": "resource"}]},
    ]
    assert result["properties"]["observations"][0]["location"] == "/x"


def test_sarif_resolves_uri_bases_before_merging(tmp_path):
    findings = []
    for name in ["project-a", "project-b"]:
        data = _sarif()
        run = data["runs"][0]
        run["originalUriBaseIds"] = {
            "ROOT": {"uri": f"file:///{name}/"},
            "SRC": {"uri": "src/", "uriBaseId": "ROOT"},
        }
        run["artifacts"] = [{"location": {"uri": "main.py", "uriBaseId": "SRC"}}]
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
        source = tmp_path / f"{name}.sarif"
        source.write_text(json.dumps(data), encoding="utf-8")
        finding = SarifParser().parse(str(source))[0]
        expected = f"file:///{name}/src/main.py:12"
        assert finding.observations[0].location == expected
        assert finding.evidence[0].data == expected
        findings.append(finding)
    assert len(deduplicate_findings(findings)) == 2


def test_sarif_preserves_plain_text_in_all_message_fields(tmp_path):
    data = _sarif()
    rule = data["runs"][0]["tool"]["driver"]["rules"][0]
    rule["shortDescription"] = {"text": "Use List<T> &amp; keep entities"}
    rule["fullDescription"] = {"text": "Literal <img src=x>"}
    rule["help"] = {"text": "Return Map<K,V> &lt;value&gt;"}
    data["runs"][0]["results"][0]["message"] = {"text": "Compare List<T> and x < y."}
    source = tmp_path / "literal.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    finding = SarifParser().parse(str(source))[0]
    assert finding.title == "Use List<T> &amp; keep entities"
    assert finding.description == "Compare List<T> and x < y.\n\nLiteral <img src=x>"
    assert finding.remediation == "Return Map<K,V> &lt;value&gt;"


@pytest.mark.parametrize("scope", ["rule", "global", "inline"])
def test_sarif_resolves_message_strings_and_arguments(tmp_path, scope):
    data = _sarif()
    driver = data["runs"][0]["tool"]["driver"]
    template = "Unsafe {0}: {{literal}} {1}; repeat {0}"
    driver["rules"][0]["messageStrings"] = {"unsafe": {"text": template}}
    driver["globalMessageStrings"] = {"unsafe": {"text": template}}
    message = {"id": "unsafe", "arguments": ["eval", "{0}"]}
    if scope == "global":
        driver["rules"][0].pop("messageStrings")
    elif scope == "inline":
        message["text"] = template
        driver["rules"][0]["messageStrings"]["unsafe"]["text"] = "wrong"
    data["runs"][0]["results"][0]["message"] = message
    source = tmp_path / "messages.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    finding = SarifParser().parse(str(source))[0]
    assert finding.description == "Unsafe eval: {literal} {0}; repeat eval"


def test_sarif_keeps_unresolved_uri_base_identity(tmp_path):
    data = _sarif()
    result = data["runs"][0]["results"][0]
    result["locations"][0]["physicalLocation"]["artifactLocation"] = {
        "uri": "main.py", "uriBaseId": "%SRCROOT%",
    }
    source = tmp_path / "unresolved.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    finding = SarifParser().parse(str(source))[0]
    assert "%SRCROOT%" in finding.observations[0].location
    assert "main.py:12" in finding.observations[0].location


def test_sarif_cyclic_uri_bases_report_partial_import(tmp_path):
    data = _sarif()
    run = data["runs"][0]
    run["originalUriBaseIds"] = {
        "A": {"uri": "a/", "uriBaseId": "B"},
        "B": {"uri": "b/", "uriBaseId": "A"},
    }
    run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = {
        "uri": "main.py", "uriBaseId": "A",
    }
    source = tmp_path / "cyclic.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PartialImportError, match="[Cc]yclic") as exc:
        SarifParser().parse(str(source))
    assert len(exc.value.findings) == 1


@pytest.mark.parametrize("message", [
    {"id": "missing"},
    {"id": "\ud800"},
    {"text": "Missing {1}", "arguments": ["only-zero"]},
    {"text": "Bad {0}", "arguments": None},
])
def test_sarif_invalid_messages_preserve_other_results(tmp_path, message):
    data = _sarif()
    run = data["runs"][0]
    run["results"].append({"ruleId": "bad", "message": message})
    source = tmp_path / "invalid-message.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PartialImportError) as exc:
        SarifParser().parse(str(source))
    str(exc.value).encode("utf-8")
    assert len(exc.value.findings) >= 1
    assert exc.value.findings[0].title == "Dangerous eval"


@pytest.mark.parametrize("relative, expected", [
    ("../main.py", "file:///project/main.py:12"),
    ("../../main.py", "file:///main.py:12"),
    ("/main.py", "file:///main.py:12"),
])
def test_sarif_resolves_relative_paths_after_base_chain(tmp_path, relative, expected):
    data = _sarif()
    run = data["runs"][0]
    run["originalUriBaseIds"] = {
        "ROOT": {"uri": "file:///project/"},
        "SRC": {"uri": "src/", "uriBaseId": "ROOT"},
    }
    run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = {
        "uri": relative, "uriBaseId": "SRC",
    }
    source = tmp_path / "parent-path.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    assert SarifParser().parse(str(source))[0].observations[0].location == expected


def test_sarif_literal_payload_survives_import_without_active_html(tmp_path):
    from html.parser import HTMLParser

    class Elements(HTMLParser):
        def __init__(self):
            super().__init__()
            self.tags = []
            self.attributes = []

        def handle_starttag(self, tag, attrs):
            self.tags.append(tag)
            self.attributes.extend(attrs)

    data = _sarif()
    payload = 'List<T> <script>alert(1)</script><img src=x onerror="alert(2)">'
    data["runs"][0]["results"][0]["message"] = {"text": payload}
    source = tmp_path / "payload.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    output = tmp_path / "out"
    engine = ScanfuseEngine(str(output))
    findings = engine.process_file(str(source), "auto")
    engine.export_findings(findings)
    engine.export_json(findings)
    exported = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert exported["findings"][0]["description"] == payload
    html = (output / "report.html").read_text(encoding="utf-8")
    parsed = Elements()
    parsed.feed(html)
    assert parsed.tags.count("script") == 1
    assert "img" not in parsed.tags
    assert not any(key.startswith("on") for key, _ in parsed.attributes)
    assert "List&lt;T&gt;" in html


@pytest.mark.parametrize("title", ["Unsafe {0}", "Literal {{value}}", "Unmatched { and }"])
def test_sarif_export_preserves_literal_message_braces(tmp_path, title):
    finding = Finding(title=title, severity="High", description="Details", source_tool="scanner")
    ScanfuseEngine(str(tmp_path)).export_sarif([finding])
    parsed = SarifParser().parse(str(tmp_path / "report.sarif"))
    assert parsed == [finding]
    path = tmp_path / "report.sarif"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["runs"][0]["results"][0]["properties"]["scanfuse-finding-version"]
    path.write_text(json.dumps(data), encoding="utf-8")
    parsed = SarifParser().parse(str(path))
    assert parsed[0].title == title
    assert parsed[0].description == f"{title}\n\nDetails"


def test_sarif_roundtrip_preserves_complete_finding_and_retest_identity(tmp_path):
    from scanfuse.baseline import compare_baseline
    from scanfuse.models import Evidence, SourceRecord

    finding = Finding(
        title="Title {0}", severity="High", description="Full description", remediation="Fix",
        source_tool="nuclei", identifiers=["CVE-2026-12345", "nuclei-template:abc"],
        port="443/tcp", cvss_score=8.0, cvss_vector="CVSS:3.1/AV:N/AC:L",
        hosts=[Host(ip="192.0.2.1", hostname="web.test")],
        observations=[Observation(host="192.0.2.1", method="GET", location="/x", source_tool="nuclei")],
        evidence=[Evidence(type="http", data="Response", code="snippet", source="nuclei", hosts=["192.0.2.1"])],
        references=["https://example.test/ref"], tags=["reviewed"], status="unchanged",
        sources=[SourceRecord(source_tool="nuclei", title="Original", severity="High", description="D",
                              identifiers=["nuclei-template:abc"])],
    )
    engine = ScanfuseEngine(str(tmp_path / "report"))
    engine.export_sarif([finding])
    restored = SarifParser().parse(str(tmp_path / "report" / "report.sarif"))
    assert restored == [finding]
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"schema_version": 2, "complete": True,
                                    "findings": [finding.model_dump()]}), encoding="utf-8")
    assert compare_baseline(restored, baseline) == []
    assert restored[0].status == "unchanged"


@pytest.mark.parametrize("field,value", [("hosts", None), ("observations", 7),
                                          ("cvss_score", 99), ("scanfuse-finding-version", 2)])
def test_invalid_sarif_roundtrip_record_preserves_valid_sibling(tmp_path, field, value):
    finding = Finding(title="Valid", severity="High", description="D", source_tool="test")
    ScanfuseEngine(str(tmp_path)).export_sarif([finding, finding])
    path = tmp_path / "report.sarif"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["runs"][0]["results"][1]["properties"][field] = value
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PartialImportError) as error:
        SarifParser().parse(str(path))
    assert error.value.findings == [finding]


@pytest.mark.parametrize("second_tool", ["nmap", "nuclei"])
def test_roundtrip_host_filter_recalculates_merged_summary(tmp_path, second_tool):
    from scanfuse.models import Host
    from scanfuse.utils import deduplicate_findings

    first = Finding(title="Shared issue", severity="High", description="Host one",
                    source_tool="nmap", hosts=[Host(ip="192.0.2.1")],
                    tags=["first"], references=["https://example.org/first"])
    second = Finding(title="Shared issue", severity="Low", description="Host two",
                     source_tool=second_tool, hosts=[Host(ip="192.0.2.2")],
                     tags=["second"], references=["https://example.org/second"])
    engine = ScanfuseEngine(str(tmp_path))
    engine.export_sarif(deduplicate_findings([first, second]))
    imported = engine.process_file(str(tmp_path / "report.sarif"), "auto")
    selected, = engine.filter_by_host(imported, "192.0.2.2")
    assert selected.severity == "Low"
    assert selected.description == "Host two"
    assert selected.source_tool == second_tool
    assert selected.tags == ["second"]
    assert selected.references == second.references
    assert len(selected.sources) == 1
    assert selected.sources[0].description == "Host two"


def test_roundtrip_host_filter_keeps_alias_sources_and_override_tags(tmp_path):
    from scanfuse.config import apply_overrides
    from scanfuse.models import Host
    from scanfuse.utils import deduplicate_findings

    findings = [
        Finding(title="Shared issue", severity="High", description="IP only",
                source_tool="nmap", hosts=[Host(ip="192.0.2.1")], tags=["ip"]),
        Finding(title="Shared issue", severity="Low", description="IP and name",
                source_tool="nmap", hosts=[Host(ip="192.0.2.1", hostname="node.example")], tags=["name"]),
        Finding(title="Shared issue", severity="Critical", description="Other host",
                source_tool="nmap", hosts=[Host(ip="192.0.2.2")], tags=["other"]),
    ]
    merged = deduplicate_findings(findings)
    overridden = apply_overrides(merged, {"overrides": [{"title": "Shared issue", "tags": ["custom"]}]})
    engine = ScanfuseEngine(str(tmp_path))
    engine.export_sarif(overridden)
    imported = engine.process_file(str(tmp_path / "report.sarif"), "auto")
    selected, = engine.filter_by_host(imported, "node.example")
    assert selected.severity == "High"
    assert selected.tags == ["custom", "ip", "name"]
    assert [source.description for source in selected.sources] == ["IP only", "IP and name"]


def _logical_sarif(*locations: dict) -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "name": "SQL injection"}]}},
            "results": [
                {"ruleId": "py/sql-injection", "level": "error", "message": {"text": "Query built from user input"},
                 "locations": [location]}
                for location in locations
            ],
        }],
    }


_PHYSICAL = {"artifactLocation": {"uri": "src/shop/cart.py"}, "region": {"startLine": 42, "startColumn": 5}}
_CHECKOUT = {"fullyQualifiedName": "shop.cart.Cart.checkout", "name": "checkout", "kind": "function"}
_REFUND = {"fullyQualifiedName": "shop.cart.Cart.refund", "name": "refund", "kind": "function"}


def _run_cli(tmp_path, data: dict, fmt: str, name: str = "out"):
    source = tmp_path / f"{name}.sarif"
    source.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / name
    result = CliRunner().invoke(app, [str(source), "-f", "sarif", "--format-out", fmt, "-o", str(out)])
    assert result.exit_code == 0, result.stdout
    return out


def test_sarif_keeps_logical_location_next_to_physical_location(tmp_path):
    data = _logical_sarif({"physicalLocation": _PHYSICAL, "logicalLocations": [_CHECKOUT]})
    path = tmp_path / "both.sarif"
    path.write_text(json.dumps(data), encoding="utf-8")
    (finding,) = SarifParser().parse(str(path))

    (observation,) = finding.observations
    assert observation.location == "src/shop/cart.py:42 [shop.cart.Cart.checkout]"
    assert observation.logical_locations == [LogicalLocation(
        name="checkout", fully_qualified_name="shop.cart.Cart.checkout", kind="function",
    )]
    assert finding.evidence[0].data == "src/shop/cart.py:42:5\nfunction: shop.cart.Cart.checkout"

    out = _run_cli(tmp_path, data, "json")
    (exported,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert exported["observations"] == [{
        "host": None, "method": None, "location": "src/shop/cart.py:42 [shop.cart.Cart.checkout]",
        "source_tool": "CodeQL",
        "logical_locations": [{
            "name": "checkout", "fully_qualified_name": "shop.cart.Cart.checkout",
            "decorated_name": None, "kind": "function",
        }],
        "physical_location": {
            "uri": "src/shop/cart.py", "uri_base_id": None, "uri_base": None,
            "start_line": 42, "start_column": 5, "end_line": None, "end_column": None,
        },
    }]

    md_out = _run_cli(tmp_path, data, "markdown", "md")
    (detail,) = [p for p in md_out.glob("*.md") if p.name != "index.md"]
    assert "- src/shop/cart.py:42 \\[shop.cart.Cart.checkout\\]" in detail.read_text(encoding="utf-8")


def test_sarif_logical_only_location_is_unchanged(tmp_path):
    path = tmp_path / "logical.sarif"
    path.write_text(json.dumps(_logical_sarif({"logicalLocations": [_CHECKOUT]})), encoding="utf-8")
    (finding,) = SarifParser().parse(str(path))
    (observation,) = finding.observations
    assert observation.location == "shop.cart.Cart.checkout"
    assert finding.evidence[0].data == "function: shop.cart.Cart.checkout"
    assert [ll.fully_qualified_name for ll in observation.logical_locations] == ["shop.cart.Cart.checkout"]


def test_sarif_physical_only_location_is_unchanged(tmp_path):
    data = _logical_sarif({"physicalLocation": _PHYSICAL})
    out = _run_cli(tmp_path, data, "json")
    (exported,) = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    # The location string and evidence are unchanged; the structured file location is added.
    assert exported["observations"] == [{
        "host": None, "method": None, "location": "src/shop/cart.py:42", "source_tool": "CodeQL",
        "physical_location": {
            "uri": "src/shop/cart.py", "uri_base_id": None, "uri_base": None,
            "start_line": 42, "start_column": 5, "end_line": None, "end_column": None,
        },
    }]
    assert exported["evidence"][0]["data"] == "src/shop/cart.py:42:5"


def test_sarif_results_differing_only_in_logical_name_stay_separate(tmp_path):
    data = _logical_sarif(
        {"physicalLocation": _PHYSICAL, "logicalLocations": [_CHECKOUT]},
        {"physicalLocation": _PHYSICAL, "logicalLocations": [_REFUND]},
    )
    out = _run_cli(tmp_path, data, "json")
    findings = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    assert sorted(f["observations"][0]["location"] for f in findings) == [
        "src/shop/cart.py:42 [shop.cart.Cart.checkout]",
        "src/shop/cart.py:42 [shop.cart.Cart.refund]",
    ]


def test_sarif_reimport_of_own_export_keeps_logical_locations_once(tmp_path):
    data = _logical_sarif(
        {"physicalLocation": _PHYSICAL, "logicalLocations": [_CHECKOUT]},
        {"physicalLocation": _PHYSICAL, "logicalLocations": [_REFUND]},
    )
    first = _run_cli(tmp_path, data, "sarif", "first")
    second = tmp_path / "second"
    result = CliRunner().invoke(app, [str(first / "report.sarif"), "-f", "sarif", "--format-out", "json", "-o", str(second)])
    assert result.exit_code == 0, result.stdout
    findings = json.loads((second / "report.json").read_text(encoding="utf-8"))["findings"]
    assert sorted(
        (o["location"], [ll["fully_qualified_name"] for ll in o["logical_locations"]])
        for f in findings for o in f["observations"]
    ) == [
        ("src/shop/cart.py:42 [shop.cart.Cart.checkout]", ["shop.cart.Cart.checkout"]),
        ("src/shop/cart.py:42 [shop.cart.Cart.refund]", ["shop.cart.Cart.refund"]),
    ]


def _sarif_by_function(path, *functions: str):
    """One result of rule R1 at src/a.py line 5 per function name, each with a logical location."""
    results = [{
        "ruleId": "R1", "level": "error", "message": {"text": "Bad call"},
        "locations": [{
            "physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 5}},
            "logicalLocations": [{"fullyQualifiedName": name, "kind": "function"}],
        }],
    } for name in functions]
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo"}}, "results": results}]}),
                    encoding="utf-8")
    return path


def _baseline_without_logical_locations(path):
    """A report.json as scanfuse wrote it before logical names were added to file locations."""
    finding = {
        "status": None, "title": "R1", "severity": "High", "description": "Bad call",
        "hosts": [], "evidence": [{"type": "location", "data": "src/a.py:5"}],
        "source_tool": "demo", "identifiers": ["R1"],
        "observations": [{"host": None, "method": None, "location": "src/a.py:5", "source_tool": "demo"}],
    }
    path.write_text(json.dumps({
        "schema_version": 2, "tool_version": "1.3.0", "complete": True, "errors": [], "baseline_comparison": None,
        "scope": {"scanner_families": ["sarif"], "host_filter": None, "min_severity": None,
                  "config_fingerprint": "sha256:a1395f90557cda8bad07e136a8ec6f0fd9e54291cd43751666eb48163162d04d"},
        "findings": [finding], "resolved": [],
    }), encoding="utf-8")
    return path


def _retest(tmp_path, source, baseline):
    out = tmp_path / f"out-{source.stem}"
    result = CliRunner().invoke(app, [str(source), "-f", "sarif", "--baseline", str(baseline),
                                      "--format-out", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


def test_old_baseline_without_logical_locations_stays_unchanged(tmp_path):
    baseline = _baseline_without_logical_locations(tmp_path / "baseline.json")
    report = _retest(tmp_path, _sarif_by_function(tmp_path / "retest.sarif", "pkg.mod.handler"), baseline)
    assert [(o["location"], f["status"]) for f in report["findings"] for o in f["observations"]] == [
        ("src/a.py:5 [pkg.mod.handler]", "unchanged"),
    ]
    assert report["resolved"] == []


def test_old_baseline_matches_both_functions_on_one_line(tmp_path):
    baseline = _baseline_without_logical_locations(tmp_path / "baseline.json")
    report = _retest(tmp_path, _sarif_by_function(tmp_path / "retest.sarif", "pkg.mod.first", "pkg.mod.second"), baseline)
    assert [f["status"] for f in report["findings"]] == ["unchanged", "unchanged"]
    assert report["resolved"] == []


def test_reports_with_different_logical_names_still_differ(tmp_path):
    initial = tmp_path / "initial"
    result = CliRunner().invoke(app, [str(_sarif_by_function(tmp_path / "initial.sarif", "pkg.mod.first")), "-f", "sarif",
                                      "--format-out", "json", "-o", str(initial)])
    assert result.exit_code == 0, result.output
    baseline = initial / "report.json"

    report = _retest(tmp_path, _sarif_by_function(tmp_path / "retest.sarif", "pkg.mod.second"), baseline)
    assert [(f["observations"][0]["location"], f["status"]) for f in report["findings"]] == [
        ("src/a.py:5 [pkg.mod.second]", "new"),
    ]
    assert [(f["observations"][0]["location"], f["status"]) for f in report["resolved"]] == [
        ("src/a.py:5 [pkg.mod.first]", "resolved"),
    ]

    same = _retest(tmp_path, _sarif_by_function(tmp_path / "same.sarif", "pkg.mod.first"), baseline)
    assert [f["status"] for f in same["findings"]] == ["unchanged"]
    assert same["resolved"] == []


def _run(tmp_path, results, driver=None, **run):
    path = tmp_path / "scan.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": driver or {"name": "Tool"}}, "results": results, **run}]}), encoding="utf-8")
    return SarifParser().parse(str(path))


# GitHub code scanning: critical >= 9.0, high 7.0 to 8.9, medium 4.0 to 6.9, low 0.1 to 3.9.
@pytest.mark.parametrize(("score", "severity", "cvss_score"), [
    ("10.0", "Critical", 10.0), ("9.0", "Critical", 9.0), ("8.9", "High", 8.9), ("7.0", "High", 7.0),
    ("6.9", "Medium", 6.9), ("4.0", "Medium", 4.0), ("3.9", "Low", 3.9), ("0.1", "Low", 0.1),
    ("0", "Info", 0.0), ("10.1", "Low", None), ("-1", "Low", None), ("high", "Low", None),
])
def test_sarif_security_severity_bounds(tmp_path, score, severity, cvss_score):
    finding, = _run(tmp_path, [{"ruleId": "r", "level": "note", "message": {"text": "m"},
                                "properties": {"security-severity": score}}])
    assert (finding.severity, finding.cvss_score) == (severity, cvss_score)


@pytest.mark.parametrize(("level", "severity"), [
    ("error", "High"), ("WARNING", "Medium"), ("note", "Low"), ("none", "Info"), (None, "Medium"), ("odd", "Medium"),
])
def test_sarif_level_mapping(tmp_path, level, severity):
    result = {"ruleId": "r", "message": {"text": "m"}}
    if level is not None:
        result["level"] = level
    assert [f.severity for f in _run(tmp_path, [result])] == [severity]


def test_sarif_rule_default_level_and_rule_score(tmp_path):
    driver = {"name": "Tool", "rules": [
        {"id": "a", "defaultConfiguration": {"level": "error"}},
        {"id": "b", "properties": {"security-severity": "9.5"}, "defaultConfiguration": {"level": "note"}},
    ]}
    findings = _run(tmp_path, [{"ruleId": "a", "message": {"text": "m"}},
                               {"ruleId": "b", "message": {"text": "m"}}], driver)
    assert [(f.severity, f.cvss_score) for f in findings] == [("High", None), ("Critical", 9.5)]


@pytest.mark.parametrize("declared", ["Critical", "High", "Medium", "Low", "Info"])
def test_sarif_declared_scanfuse_severity_wins(tmp_path, declared):
    finding, = _run(tmp_path, [{"ruleId": "r", "level": "error", "message": {"text": "m"},
                                "properties": {"scanfuse-severity": declared, "security-severity": "5.0"}}])
    assert finding.severity == declared


def test_sarif_unknown_declared_severity_is_ignored(tmp_path):
    finding, = _run(tmp_path, [{"ruleId": "r", "level": "error", "message": {"text": "m"},
                                "properties": {"scanfuse-severity": "high"}}])
    assert finding.severity == "High"


V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


@pytest.mark.parametrize(("cvss", "vector"), [
    (V31, V31), ({"vector": V31}, V31), ({"vector": 3}, None), ([{"vector": V31}, {"vector": V30}], V31),
    ([V31, V30], V31), ([{"vector": 3}], None), ([], None), (3, None),
])
def test_sarif_cvss_vector_forms(tmp_path, cvss, vector):
    finding, = _run(tmp_path, [{"ruleId": "r", "message": {"text": "m"}, "properties": {"cvss": cvss}}])
    assert finding.cvss_vector == vector


def test_sarif_rule_cvss_is_the_fallback(tmp_path):
    driver = {"name": "Tool", "rules": [{"id": "r", "properties": {"cvss": V30}}]}
    findings = _run(tmp_path, [{"ruleId": "r", "message": {"text": "m"}},
                               {"ruleId": "r", "message": {"text": "m"}, "properties": {"cvss": V31}}], driver)
    assert [f.cvss_vector for f in findings] == [V30, V31]


def test_sarif_rule_index_lookup(tmp_path):
    driver = {"name": "Tool", "rules": [{"id": "first", "name": "First rule"}, {"id": "second", "name": "Second"}]}
    findings = _run(tmp_path, [
        {"ruleIndex": 0, "message": {"text": "m"}},
        {"ruleIndex": 1, "message": {"text": "m"}},
        {"rule": {"index": 1}, "message": {"text": "m"}},
        {"rule": {"id": "first"}, "message": {"text": "m"}},
        {"ruleId": "other", "ruleIndex": 1, "message": {"text": "m"}},
        {"ruleIndex": 2, "message": {"text": "No rule here"}},
        {"ruleIndex": True, "message": {"text": "Bool index"}},
    ], driver)
    assert [(f.title, f.identifiers) for f in findings] == [
        ("First rule", ["first"]), ("Second", ["second"]), ("Second", ["second"]), ("First rule", ["first"]),
        ("Second", ["other"]), ("No rule here", []), ("Bool index", []),
    ]


def test_sarif_title_fallbacks(tmp_path):
    long_text = "x" * 130
    findings = _run(tmp_path, [
        {"message": {"text": f"{long_text}\nsecond line"}},
        {"message": {"text": ""}},
        {"ruleId": "rule.id", "message": {"text": "m"}},
    ])
    assert [f.title for f in findings] == ["x" * 120, "SARIF finding", "rule.id"]
    assert findings[1].description == "SARIF finding"


def test_sarif_rule_text_fields(tmp_path):
    driver = {"name": "Tool", "rules": [{
        "id": "r", "shortDescription": {"text": " Short "}, "fullDescription": {"text": "Full text"},
        "help": {"text": "Fix it", "markdown": "See https://help.test/md"}, "helpUri": "https://help.test/uri",
        "properties": {"cwe": "CWE-79", "references": ["https://ref.test/a"]},
    }]}
    findings = _run(tmp_path, [{"ruleId": "r", "message": {"text": "Message"}},
                               {"ruleId": "r", "message": {"text": "Full text"}},
                               {"ruleId": "r"}], driver)
    assert [(f.title, f.description) for f in findings] == [
        ("Short", "Message\n\nFull text"), ("Short", "Full text"), ("Short", "Full text")]
    assert findings[0].remediation == "Fix it"
    assert findings[0].identifiers == ["r", "CWE-79"]
    assert sorted(findings[0].references) == ["https://help.test/md", "https://help.test/uri", "https://ref.test/a"]


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "PASS"])
def test_sarif_passing_results_are_not_findings(tmp_path, kind):
    assert _run(tmp_path, [{"ruleId": "r", "kind": kind, "message": {"text": "m"}}]) == []


def test_sarif_web_location_host(tmp_path):
    finding, = _run(tmp_path, [{"ruleId": "r", "message": {"text": "m"}, "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "https://web.test/a"}, "region": {"startLine": 3}}},
        {"physicalLocation": {"artifactLocation": {"uri": "HTTP://web.test/b"}}},
        {"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 4,
                                                                                    "startColumn": 2}}},
    ]}])
    assert [h.ip for h in finding.hosts] == ["web.test"]
    assert [(o.host, o.location, o.physical_location is None) for o in finding.observations] == [
        ("web.test", "https://web.test/a:3", True), ("web.test", "HTTP://web.test/b", True),
        (None, "src/a.py:4", False)]
    assert [e.data for e in finding.evidence] == ["https://web.test/a:3", "HTTP://web.test/b", "src/a.py:4:2"]


def test_sarif_artifact_index(tmp_path):
    findings = _run(tmp_path, [
        {"ruleId": "r", "message": {"text": "m"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"index": 1}}},
            {"physicalLocation": {"artifactLocation": {"index": 0}}}]},
    ], artifacts=[{"location": {"uri": "a.py"}}, {"location": {"uri": "b.py"}}])
    assert [o.location for o in findings[0].observations] == ["b.py", "a.py"]
    with pytest.raises(PartialImportError) as exc:
        _run(tmp_path, [{"ruleId": "r", "message": {"text": "m"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"index": 2}}}]}],
            artifacts=[{"location": {"uri": "a.py"}}, {"location": {"uri": "b.py"}}])
    assert str(exc.value) == "SARIF artifactLocation index 2 out of range"


def test_sarif_logical_location_names(tmp_path):
    with pytest.raises(PartialImportError) as exc:
        _run(tmp_path, [{"ruleId": "r", "message": {"text": "m"}, "locations": [
            {"logicalLocations": [{"name": "n", "decoratedName": "d", "fullyQualifiedName": "f"}]},
            {"logicalLocations": [{"name": "n", "decoratedName": "d"}]},
            {"logicalLocations": [{"name": "n", "kind": "function"}]},
            {"logicalLocations": [{"index": 1}]},
            {"logicalLocations": [{"index": 2}, "bad", {}]},
        ]}], logicalLocations=[{"name": "zero"}, {"name": "one"}])
    assert str(exc.value) == "SARIF logicalLocation index 2 out of range"
    finding, = exc.value.findings
    assert [o.location for o in finding.observations] == ["f", "d", "n", "one", None]
    assert [e.data for e in finding.evidence] == ["f", "d", "function: n", "one", "location"]


def test_sarif_malformed_artifact_uri_raises_partial_import_not_value_error(tmp_path):
    with pytest.raises(PartialImportError) as exc:
        _run(tmp_path, [
            {"ruleId": "r1", "message": {"text": "valid"}, "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "src/ok.py"}, "region": {"startLine": 1}}}]},
            {"ruleId": "r2", "message": {"text": "bad uri"}, "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "http://[::1", "uriBaseId": "SRC"}}}]},
        ])
    assert len(exc.value.findings) == 2
    assert exc.value.findings[0].observations[0].location == "src/ok.py:1"
    assert exc.value.findings[1].observations[0].physical_location is None
