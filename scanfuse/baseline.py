"""Compare reports using the same identity as finding deduplication."""
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanfuse.engine import SEVERITIES, SEVERITY_RANK, ScanfuseEngine
from scanfuse.models import Finding
from scanfuse.utils import _explicit_tool_ids, _identity, _local_ids, has_surrogates

# Scope fields compared between baseline and retest. The tool version is stored but not compared.
SCOPE_FIELDS = ("scanner_families", "host_filter", "min_severity", "config_fingerprint")
_LABELS = {
    "scanner_families": "scanner families",
    "host_filter": "--host",
    "min_severity": "--min-severity",
    "config_fingerprint": "configuration",
}


@dataclass
class ScopeCheck:
    """The scope of the current run. compare_baseline fills in the baseline's scope (None for a
    baseline without a `scope` field, whose scope is unknown) and the fields that differ."""
    current: dict[str, Any]
    baseline: dict[str, Any] | None = None
    differences: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        if self.baseline is None:
            state = "unknown"
            note = ("Scope unknown: the baseline report does not record its filters, scanners or "
                    "configuration. The new and resolved statuses assume that both runs used the same scope.")
        elif self.differences:
            state = "different"
            parts = []
            for name in self.differences:
                if name == "config_fingerprint":
                    parts.append("configuration (different fingerprint)")
                else:
                    before, after = (_show(scope[name]) for scope in (self.baseline, self.current))
                    parts.append(f"{_LABELS[name]} (baseline: {before}, this run: {after})")
            note = (f"Scope mismatch: {'; '.join(parts)}. Findings outside the scope shared by both "
                    "runs get no new or resolved status.")
        else:
            state = "same"
            note = "The baseline has the same scope as this run."
        return {"scope": state, "differences": self.differences, "baseline_scope": self.baseline, "note": note}


def _show(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(value) or "none"
    return str(value) if value else "none"


def _read_scope(data: dict[str, Any]) -> dict[str, Any] | None:
    # Reports from scanfuse 1.2 and earlier have no scope. The field is additive within schema_version 2.
    if "scope" not in data:
        return None
    scope = data["scope"]
    if not (
        isinstance(scope, dict)
        and isinstance(scope.get("scanner_families"), list)
        and all(isinstance(name, str) for name in scope["scanner_families"])
        and (scope.get("host_filter") is None or isinstance(scope["host_filter"], str))
        and (scope.get("min_severity") is None or scope["min_severity"] in SEVERITIES)
        and isinstance(scope.get("config_fingerprint"), str)
    ):
        raise ValueError("baseline scope is invalid")
    return {name: scope.get(name) for name in SCOPE_FIELDS}


def _inside(finding: Finding, scope: dict[str, Any]) -> bool:
    """Whether the finding passes the host and severity filters of a scope."""
    if scope["host_filter"] and not ScanfuseEngine.filter_by_host([finding], scope["host_filter"]):
        return False
    return not scope["min_severity"] or SEVERITY_RANK.get(finding.severity, 1) >= SEVERITY_RANK[scope["min_severity"]]


def _compatible_findings(a: Finding, b: Finding) -> bool:
    map_a, map_b = _explicit_tool_ids(a), _explicit_tool_ids(b)
    for tool in map_a.keys() & map_b.keys():
        if map_a[tool] != map_b[tool]:
            return False
    ids_a, ids_b = _local_ids(a), _local_ids(b)
    return all(ids_a[prefix] == ids_b[prefix] for prefix in ids_a.keys() & ids_b.keys())


def compare_baseline(
    findings: list[Finding], path: Path, *, complete: bool = True,
    filter_previous: Callable[[list[Finding]], list[Finding]] | None = None,
    scope: ScopeCheck | None = None, merge_packages: bool = False,
) -> list[Finding]:
    """Mark findings unchanged or new and return the resolved baseline findings.

    With `scope`, a baseline whose scope differs from the current run is compared only inside
    the scope both runs share: a finding is `new` only if the baseline would have reported it
    (same configuration, no scanner family the baseline lacked, inside the baseline's --host
    and --min-severity), and baseline findings are `resolved` only if the retest ran every
    scanner family of the baseline with the same configuration. Other findings get no status.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:
        raise ValueError("baseline JSON nesting is too deep") from exc
    # schema_version 3 was only written by unreleased 1.3.0 development builds; it is read like 2.
    if not isinstance(data, dict) or data.get("schema_version") not in (2, 3):
        raise ValueError("baseline must be a schema_version 2 report")
    if data.get("complete") is not True:
        raise ValueError("baseline report must be complete")
    if not isinstance(data.get("findings"), list):
        raise ValueError("baseline findings must be a list")
    baseline_scope = _read_scope(data)
    previous = [Finding.model_validate(item) for item in data["findings"]]
    if any(has_surrogates(finding.model_dump()) for finding in previous):
        raise ValueError("baseline contains findings with invalid Unicode surrogates")
    if filter_previous is not None:
        previous = filter_previous(previous)

    # Without a scope difference, every unmatched finding is new and every missing one resolved.
    new_allowed, may_resolve = True, True
    new_limit: dict[str, Any] | None = None
    if scope is not None:
        scope.baseline = baseline_scope
        if baseline_scope is not None:
            current = scope.current
            scope.differences = [name for name in SCOPE_FIELDS if baseline_scope[name] != current[name]]
            if scope.differences:
                same_config = baseline_scope["config_fingerprint"] == current["config_fingerprint"]
                before, after = set(baseline_scope["scanner_families"]), set(current["scanner_families"])
                new_allowed = same_config and after <= before
                new_limit = baseline_scope
                may_resolve = same_config and before <= after

    # Findings are grouped without line and column ranges and without SARIF logical names in
    # brackets after a location. Two findings that both have ranges (or logical names) must have
    # the same ones; a finding from a report that recorded none (earlier scanfuse versions had
    # no columns and no logical names next to file locations) matches on the rest of the
    # identity, so the added detail alone changes nothing.
    def key(f: Finding) -> object:
        return _identity(f, regions=False, logical=False, packages=merge_packages)

    before_by_id: dict[object, list[Finding]] = {}
    for prev in previous:
        before_by_id.setdefault(key(prev), []).append(prev)
    current_by_id: dict[object, list[Finding]] = {}
    for curr in findings:
        current_by_id.setdefault(key(curr), []).append(curr)

    def same(a: Finding, b: Finding) -> bool:
        ranges_a, ranges_b = a.regions(logical=False), b.regions(logical=False)
        names_a, names_b = a.logical_places(), b.logical_places()
        return ((not ranges_a or not ranges_b or ranges_a == ranges_b)
                and (not names_a or not names_b or names_a == names_b)
                and _compatible_findings(a, b))

    for finding in findings:
        matched = any(same(finding, prev) for prev in before_by_id.get(key(finding), ()))
        if matched:
            finding.status = "unchanged"
        elif new_allowed and (new_limit is None or _inside(finding, new_limit)):
            finding.status = "new"
        else:
            finding.status = None
    if not complete or not may_resolve:
        return []
    resolved = []
    for finding in previous:
        if not any(same(finding, curr) for curr in current_by_id.get(key(finding), ())):
            finding.status = "resolved"
            resolved.append(finding)
    return resolved
