"""SARIF export: report.sarif (SARIF 2.1.0)."""

import json
from pathlib import Path
from urllib.parse import quote, urlsplit

from scanfuse import __version__
from scanfuse.models import Finding, LogicalLocation, Observation, host_label
from scanfuse.publish import publish
from scanfuse.utils import unique_slug


def _sarif_score(score: float) -> str:
    text = f"{score:.10f}".rstrip("0")
    return text + "0" if text.endswith(".") else text


def _sarif_uri(uri: str) -> str:
    return quote(uri.replace("\\", "/"), safe=":/?#[]@!$&'()*+,;=%")


def _sarif_logical(item: LogicalLocation) -> dict[str, str]:
    fields = {"name": item.name, "fullyQualifiedName": item.fully_qualified_name,
              "decoratedName": item.decorated_name, "kind": item.kind}
    return {key: value for key, value in fields.items() if value}


def _sarif_location(observation: Observation, uri_bases: dict[tuple[str, str | None], str]) -> dict[str, object] | None:
    """The SARIF location of an observation: physicalLocation for a file, with the logical
    locations the input gave. None for an observation without either (hosts, URLs).

    Two inputs may use the same uriBaseId for different base URIs; the second gets a new name
    (e.g. 'SRCROOT_2') in `uri_bases`, which collects the bases for originalUriBaseIds."""
    location: dict[str, object] = {}
    physical = observation.physical_location
    if physical is not None:
        artifact: dict[str, str] = {"uri": _sarif_uri(physical.uri)}
        if physical.uri_base_id:
            key = (physical.uri_base_id, physical.uri_base)
            if key not in uri_bases:
                taken = set(uri_bases.values())
                name, counter = physical.uri_base_id, 1
                while name in taken:
                    counter += 1
                    name = f"{physical.uri_base_id}_{counter}"
                uri_bases[key] = name
            artifact["uriBaseId"] = uri_bases[key]
        physical_out: dict[str, object] = {"artifactLocation": artifact}
        if physical.start_line is not None:
            start_line = physical.start_line
            start_col = physical.start_column
            end_line = physical.end_line
            end_col = physical.end_column
            if end_line is not None and end_line < start_line:
                end_line = None
                end_col = None
            if (end_line is None or end_line == start_line) and start_col is not None and end_col is not None and end_col < start_col:
                end_col = None
            region = {
                "startLine": start_line, "startColumn": start_col,
                "endLine": end_line, "endColumn": end_col,
            }
            physical_out["region"] = {key: value for key, value in region.items() if value is not None}
        location["physicalLocation"] = physical_out
    logical = [item for ll in observation.logical_locations if (item := _sarif_logical(ll))]
    if logical:
        location["logicalLocations"] = logical
    return location or None


def export_sarif(output_dir: Path, findings: list[Finding], errors: list[dict[str, str]] | None,
                 replace: bool, *, triaged: list[Finding] | None = None) -> list[str]:
    """Export findings as a SARIF 2.1.0 log. Triaged findings are suppressed results."""
    errors = errors or []
    triaged = triaged or []

    def produce(staging: Path) -> list[str]:
        rules: dict[str, dict[str, object]] = {}
        results: list[dict[str, object]] = []
        used_rule_ids: set[str] = set()
        counters: dict[str, int] = {}
        slug_counters: dict[str, int] = {}
        # (uriBaseId of the input, its base URI) -> uriBaseId in the export.
        uri_bases: dict[tuple[str, str | None], str] = {}
        for finding in [*findings, *triaged]:
            base_rule_id = next((ident.strip() for ident in finding.identifiers if ident.strip()), None)
            if base_rule_id is not None:
                rule_id = base_rule_id
                suffix = counters.get(base_rule_id, 1)
                while rule_id in used_rule_ids:
                    rule_id = f"{base_rule_id}-{suffix}"
                    suffix += 1
                counters[base_rule_id] = suffix
                used_rule_ids.add(rule_id)
            else:
                rule_id = unique_slug(finding.title, used_rule_ids, slug_counters)
            rule_properties: dict[str, object] = {
                "identifiers": finding.identifiers,
                "references": finding.references,
                "remediation": finding.remediation,
                "scanfuse-severity": finding.severity,
            }
            if finding.cvss_score is not None:
                rule_properties["security-severity"] = _sarif_score(finding.cvss_score)
            rule: dict[str, object] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "properties": rule_properties,
            }
            for ref in finding.references:
                candidate = ref.strip()
                if any(c.isspace() or ord(c) < 0x20 for c in candidate):
                    continue
                try:
                    parsed_ref = urlsplit(candidate)
                except ValueError:
                    continue
                if parsed_ref.scheme.lower() in {"http", "https"} and parsed_ref.netloc:
                    rule["helpUri"] = quote(candidate, safe=":/?#[]@!$&'()*+,;=%")
                    break
            rules.setdefault(rule_id, rule)
            result_properties: dict[str, object] = {
                **finding.model_dump(),
                "scanfuse-finding-version": 1,
                "identifiers": finding.identifiers,
                "references": finding.references,
                "remediation": finding.remediation,
                "scanfuse-severity": finding.severity,
                "port": finding.port,
                "hosts": [h.model_dump(exclude_none=True) for h in finding.hosts],
                "observations": [o.model_dump() for o in finding.observations],
                "evidence": [e.model_dump() for e in finding.evidence],
            }
            if finding.cvss_score is not None:
                result_properties["security-severity"] = _sarif_score(finding.cvss_score)
            result: dict[str, object] = {
                "ruleId": rule_id,
                "level": {"Critical": "error", "High": "error", "Medium": "warning",
                          "Low": "note", "Info": "note"}.get(finding.severity, "warning"),
                "message": {"text": finding.title.replace("{", "{{").replace("}", "}}")},
                "properties": result_properties,
            }
            if finding.status in {"new", "unchanged"}:
                result["baselineState"] = finding.status
            # Files the parsers located come first, as physicalLocation with their region and
            # logical locations. A host is not a file: hosts stay logical locations.
            locations = [
                location for observation in finding.observations
                if (location := _sarif_location(observation, uri_bases))
            ]
            locations.extend(
                {"logicalLocations": [{"name": label, "kind": "resource"}]}
                for label in dict.fromkeys(host_label(host) for host in finding.hosts)
                if label
            )
            unique_locations = list({json.dumps(item, sort_keys=True): item for item in locations}.values())
            if unique_locations:
                result["locations"] = unique_locations
            if triaged:  # SARIF wants the property on every result of a run or on none.
                result["suppressions"] = [
                    {"kind": "external", "status": "accepted", "justification": finding.triage.reason}
                ] if finding.triage else []
            results.append(result)
        run: dict[str, object] = {
            "tool": {"driver": {"name": "scanfuse", "version": __version__, "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": not errors}],
        }
        known_bases = {name: {"uri": base} for (_id, base), name in uri_bases.items() if base is not None}
        if known_bases:
            run["originalUriBaseIds"] = known_bases
        data: dict[str, object] = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        }
        (staging / "report.sarif").write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")
        return ["report.sarif"]

    return publish(output_dir, "sarif", produce, replace)
