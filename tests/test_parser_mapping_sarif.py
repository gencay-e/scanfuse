"""SARIF container validation, toolComponent and artifact resolution, locations and rule fields,
checked on raw input."""
import json

import pytest

from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.sarif import SarifParser


def _parse(tmp_path, runs):
    path = tmp_path / "in.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": runs}), encoding="utf-8")
    return SarifParser().parse(str(path))


def _partial(tmp_path, runs):
    with pytest.raises(PartialImportError) as excinfo:
        _parse(tmp_path, runs)
    return str(excinfo.value), excinfo.value.findings


def _run(results, **extra):
    return {"tool": {"driver": {"name": "Scanner"}}, "results": results, **extra}


def _result(rule_id="R1", **extra):
    return {"ruleId": rule_id, "message": {"text": "msg"}, **extra}


def test_runs_that_are_not_a_list_raise(tmp_path):
    path = tmp_path / "in.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"^SARIF input must contain a runs array$"):
        SarifParser().parse(str(path))


def test_run_without_driver_name_uses_sarif_as_tool(tmp_path):
    finding, = _parse(tmp_path, [{"tool": {"driver": {}}, "results": [_result()]}])
    assert finding.source_tool == "sarif"
    assert finding.observations == []


@pytest.mark.parametrize(("run", "message"), [
    (_run([_result()], invocations={}), "SARIF run 'invocations' must be a list"),
    (_run([_result()], invocations=["x"]), "SARIF invocation entry must be an object"),
    (_run([_result()], invocations=[{"executionSuccessful": False}]),
     "SARIF invocation did not complete (executionSuccessful=false)"),
    (_run([_result()], artifacts={"0": {}}), "SARIF run 'artifacts' must be a list"),
    (_run([_result()], logicalLocations={"0": {}}), "SARIF run 'logicalLocations' must be a list"),
    ({"tool": {"driver": {"name": "Scanner", "rules": {}}}, "results": [_result()]},
     "SARIF driver 'rules' must be a list"),
    ({"tool": {"driver": {"name": "Scanner"}, "extensions": {}}, "results": [_result()]},
     "SARIF tool 'extensions' must be a list"),
    ({"tool": {"driver": {"name": "Scanner"}, "extensions": [{"rules": "x"}]}, "results": [_result()]},
     "SARIF extensions[0] 'rules' must be a list"),
])
def test_wrong_typed_run_containers_are_reported(tmp_path, run, message):
    text, findings = _partial(tmp_path, [run])
    assert text == message
    assert [f.title for f in findings] == ["R1"]


@pytest.mark.parametrize("key", ["invocations", "artifacts", "logicalLocations"])
def test_null_run_containers_are_not_errors(tmp_path, key):
    assert [f.title for f in _parse(tmp_path, [_run([_result()], **{key: None})])] == ["R1"]


def test_null_rules_and_extensions_are_not_errors(tmp_path):
    run = {"tool": {"driver": {"name": "S", "rules": None}, "extensions": None}, "results": [_result()]}
    assert [f.title for f in _parse(tmp_path, [run])] == ["R1"]


def test_wrong_typed_entries_do_not_stop_later_entries(tmp_path):
    text, findings = _partial(tmp_path, [
        "junk",
        _run({}),
        _run(["junk", _result("A", kind="pass"), _result("B")]),
        {"tool": {"driver": {"name": "scanfuse"}}, "results": [
            {"properties": {"scanfuse-finding-version": 2}}, _result("C")]},
    ])
    assert text == ("SARIF run entry must be an object; SARIF run 'results' must be a list; "
                    "SARIF result entry must be an object; Unsupported scanfuse SARIF finding version")
    assert [f.title for f in findings] == ["B", "C"]


def _rule(rule_id, title, **extra):
    return {"id": rule_id, "shortDescription": {"text": title}, **extra}


def _components(**driver):
    return {
        "driver": {"name": "Driver", "guid": "d-guid", "rules": [_rule("R1", "Driver rule")],
                   "globalMessageStrings": {"m-driver": {"text": "from driver"}}, **driver},
        "extensions": [
            {"name": "ExtA", "guid": "a-guid", "rules": [_rule("R1", "Rule of A")]},
            {"name": "ExtB", "guid": "b-guid", "rules": [_rule("R1", "Rule of B")],
             "globalMessageStrings": {"m-ext": {"text": "from extension B"}}},
        ],
    }


def _with_component(component, message=None):
    rule = {"id": "R1", "toolComponent": component}
    return {"tool": _components(), "results": [{"rule": rule, "message": message or {"text": "msg"}}]}


@pytest.mark.parametrize(("component", "title"), [
    ({"index": -1}, "Driver rule"),
    ({"index": 1}, "Rule of B"),
    ({"guid": "b-guid"}, "Rule of B"),
    ({"guid": "b-guid", "name": "Other"}, "Rule of B"),
    ({"name": "ExtB"}, "Rule of B"),
    ({"guid": "d-guid"}, "Driver rule"),
    ({"name": "Driver"}, "Driver rule"),
])
def test_tool_component_reference_picks_the_rules_of_that_component(tmp_path, component, title):
    finding, = _parse(tmp_path, [_with_component(component)])
    assert finding.title == title


@pytest.mark.parametrize(("component", "message"), [
    ({"index": 2}, "SARIF toolComponent index 2 out of range"),
    ({"name": "Missing"}, "Unresolved SARIF toolComponent reference: 'Missing'"),
    ({"guid": "x-guid"}, "Unresolved SARIF toolComponent reference: 'x-guid'"),
])
def test_unresolved_tool_component_does_not_fall_back_to_the_driver(tmp_path, component, message):
    text, findings = _partial(tmp_path, [_with_component(component)])
    assert text == message
    assert [f.title for f in findings] == ["R1"]


def test_message_id_from_the_extension_and_from_the_driver(tmp_path):
    from_ext, = _parse(tmp_path, [_with_component({"index": 1}, {"id": "m-ext"})])
    from_driver, = _parse(tmp_path, [_with_component({"index": 1}, {"id": "m-driver"})])
    assert from_ext.description == "from extension B"
    assert from_driver.description == "from driver"


def test_message_with_placeholders_but_no_arguments_keeps_the_text(tmp_path):
    text, findings = _partial(tmp_path, [_run([{"ruleId": "R1", "message": {"text": "Value {0}"}}])])
    assert text == "SARIF message placeholders require an arguments array"
    assert findings[0].description == "Value {0}"


def test_rule_found_by_index(tmp_path):
    rules = [{"shortDescription": {"text": "No id rule"}}, _rule("R2", "Second")]
    run = {"tool": {"driver": {"name": "S", "rules": rules}},
           "results": [{"ruleIndex": 0, "message": {"text": "m"}},
                       {"ruleId": "custom", "ruleIndex": 1, "message": {"text": "m"}}]}
    no_id, custom = _parse(tmp_path, [run])
    assert (no_id.title, no_id.identifiers) == ("No id rule", [])
    assert (custom.title, custom.identifiers) == ("Second", ["custom"])


def test_declared_scanfuse_severity_overrides_the_level(tmp_path):
    finding, = _parse(tmp_path, [_run([_result(level="error", properties={"scanfuse-severity": "Medium"})])])
    assert finding.severity == "Medium"


def test_artifact_location_by_index(tmp_path):
    artifacts = [{"location": {"uri": "src/a.py"}}, {"location": {"uri": "src/b.py"}}]
    run = _run([
        _result(locations=[{"physicalLocation": {"artifactLocation": {"index": 0}, "region": {"startLine": 3}}}]),
        _result(locations=[{"physicalLocation": {"artifactLocation": {"uri": "", "index": 1},
                                                 "region": {"startLine": 4}}}]),
        _result(locations=[{"physicalLocation": {"artifactLocation": {"uri": "src/c.py", "index": 1},
                                                 "region": {"startLine": 5}}}]),
    ], artifacts=artifacts)
    findings = _parse(tmp_path, [run])
    assert [f.observations[0].location for f in findings] == ["src/a.py:3", "src/b.py:4", "src/c.py:5"]


def test_location_with_a_bad_base_id_keeps_its_uri(tmp_path):
    text, findings = _partial(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "src/a.py", "uriBaseId": 5}, "region": {"startLine": 3}}},
    ])])])
    assert text == "SARIF uriBaseId must be a string"
    observation, = findings[0].observations
    assert (observation.location, observation.host) == ("src/a.py:3", None)


def test_base_without_uri_is_an_error(tmp_path):
    text, findings = _partial(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "a.py", "uriBaseId": "SRC"}}},
    ])], originalUriBaseIds={"SRC": {"uri": "", "description": {"text": "root"}}})])
    assert text == "Invalid SARIF URI base: 'SRC'"
    assert findings[0].observations[0].location == "a.py"


def test_cyclic_base_leaves_the_base_uri_unset(tmp_path):
    text, findings = _partial(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "a.py", "uriBaseId": "SRC"}}},
    ])], originalUriBaseIds={"SRC": {"uri": "rel/", "uriBaseId": "SRC"}})])
    assert text == "Cyclic SARIF URI base: 'SRC'"
    location = findings[0].observations[0].physical_location
    assert location is not None
    assert (location.uri, location.uri_base_id, location.uri_base) == ("a.py", "SRC", None)


def test_absolute_uri_ignores_its_base_id(tmp_path):
    finding, = _parse(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "file:///repo/a.py", "uriBaseId": "SRC"}}},
    ])])])
    observation, = finding.observations
    assert observation.location == "file:///repo/a.py"
    assert observation.physical_location is not None
    assert observation.physical_location.uri_base_id is None


def test_file_uri_with_a_host_is_not_a_scanned_host(tmp_path):
    finding, = _parse(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "file://build-box/src/a.py"}}},
    ])])])
    assert finding.hosts == []
    assert finding.observations[0].host is None
    assert finding.observations[0].physical_location is not None


def test_http_uri_is_a_host(tmp_path):
    finding, = _parse(tmp_path, [_run([_result(locations=[
        {"physicalLocation": {"artifactLocation": {"uri": "https://app.test/login"}}},
    ])])])
    assert [h.ip for h in finding.hosts] == ["app.test"]
    assert finding.observations[0].physical_location is None


def test_logical_locations_and_snippet(tmp_path):
    finding, = _parse(tmp_path, [_run([_result(locations=[
        "junk",
        {"physicalLocation": {"artifactLocation": {"uri": "src/a.cpp"},
                              "region": {"startLine": 7, "startColumn": 2, "snippet": {"text": "f();"}}},
         "logicalLocations": ["junk", {"name": ""}, {"index": 0},
                              {"name": "g", "fullyQualifiedName": "ns::g", "decoratedName": "?g@ns@@YAXXZ"}]},
        {"logicalLocations": [{"name": "h", "kind": "function"}, {"name": "k"}]},
        {"physicalLocation": {}},
    ])], logicalLocations=[{"name": "f", "kind": "function"}])])
    first, second, third = finding.observations
    assert first.location == "src/a.cpp:7 [f, ns::g]"
    assert [(ll.name, ll.fully_qualified_name, ll.decorated_name, ll.kind) for ll in first.logical_locations] == [
        ("f", None, None, "function"), ("g", "ns::g", "?g@ns@@YAXXZ", None),
    ]
    assert second.location == "h, k"
    assert third.location is None
    assert [(e.type, e.data, e.code) for e in finding.evidence] == [
        ("location", "src/a.cpp:7:2\nfunction: f; ns::g", "f();"),
        ("location", "function: h; k", ""),
        ("location", "location", ""),
    ]


def test_references_from_help_text_markdown_and_properties(tmp_path):
    rule = {"id": "R1", "helpUri": "https://help.test/uri",
            "help": {"text": "See https://help.test/text", "markdown": "[x](https://help.test/md)"},
            "properties": {"references": ["https://ref.test/1", "https://ref.test/2"]}}
    run = {"tool": {"driver": {"name": "S", "rules": [rule]}}, "results": [_result()]}
    finding, = _parse(tmp_path, [run])
    assert finding.references == [
        "https://help.test/uri", "https://help.test/text", "https://help.test/md",
        "https://ref.test/1", "https://ref.test/2",
    ]
    assert finding.remediation == "See https://help.test/text"


def test_index_into_wrong_typed_artifacts_and_logical_locations_is_out_of_range(tmp_path):
    text, findings = _partial(tmp_path, [_run([_result(locations=[{
        "physicalLocation": {"artifactLocation": {"index": 0}},
        "logicalLocations": [{"index": 0}, {"name": "f"}],
    }])], artifacts={"0": {"location": {"uri": "a.py"}}}, logicalLocations={"0": {"name": "g"}})])
    assert text == ("SARIF run 'artifacts' must be a list; SARIF run 'logicalLocations' must be a list; "
                    "SARIF artifactLocation index 0 out of range; SARIF logicalLocation index 0 out of range")
    assert findings[0].observations[0].location == "f"


def test_unresolved_tool_component_still_resolves_a_driver_message_id(tmp_path):
    text, findings = _partial(tmp_path, [_with_component({"name": "Missing"}, {"id": "m-driver"})])
    assert text == "Unresolved SARIF toolComponent reference: 'Missing'"
    assert findings[0].description == "from driver"
