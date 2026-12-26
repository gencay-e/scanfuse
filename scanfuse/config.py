import hashlib
import json
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

from scanfuse.models import Finding, SeverityOrigin

SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
ROOT_KEYS = {"ignore_titles", "overrides", "exclusions"}
RULE_KEYS = {"cve", "tool_id", "port", "host", "source_tool", "title", "location", "severity", "tags"}
MATCH_KEYS = RULE_KEYS - {"severity", "tags"}


class StrictSafeLoader(yaml.SafeLoader):
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep=deep)
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError(f"duplicate configuration key: {key}")
            seen.add(key)
        return result


def _validate_rule(rule: object, section: str, index: int) -> dict[str, Any]:
    label = f"{section}[{index}]"
    if not isinstance(rule, dict):
        raise ValueError(f"{label} must be a mapping")
    unknown = set(rule) - RULE_KEYS
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(sorted(map(str, unknown)))}")
    if section == "exclusions" and {"severity", "tags"} & rule.keys():
        raise ValueError(f"{label} cannot use severity or tags")
    if not any(key in rule for key in MATCH_KEYS):
        raise ValueError(f"{label} must contain at least one match field")
    for key in MATCH_KEYS:
        if key in rule and (isinstance(rule[key], bool) or not isinstance(rule[key], (str, int))):
            raise ValueError(f"{label}.{key} must be a string")
    if "severity" in rule and (not isinstance(rule["severity"], str) or rule["severity"] not in SEVERITIES):
        raise ValueError(f"{label}.severity must be one of: {', '.join(sorted(SEVERITIES))}")
    if "tags" in rule and (not isinstance(rule["tags"], list) or not all(isinstance(t, str) for t in rule["tags"])):
        raise ValueError(f"{label}.tags must be a list of strings")
    return rule


def validate_config(value: object) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("configuration must contain a mapping")
    unknown = set(value) - ROOT_KEYS
    if unknown:
        raise ValueError(f"unknown configuration key(s): {', '.join(sorted(map(str, unknown)))}")
    result: dict[str, Any] = dict(value)
    titles = result.get("ignore_titles")
    if titles is None:
        result["ignore_titles"] = []
    elif isinstance(titles, str):
        result["ignore_titles"] = [titles.strip()] if titles.strip() else []
    elif titles is not None and (not isinstance(titles, list) or not all(isinstance(t, str) for t in titles)):
        raise ValueError("ignore_titles must be a list of strings")
    if isinstance(result.get("ignore_titles"), list):
        result["ignore_titles"] = [title.strip() for title in result["ignore_titles"] if title.strip()]
    for section in ("overrides", "exclusions"):
        rules = result.get(section, [])
        if rules is None:
            rules = []
        if not isinstance(rules, list):
            raise ValueError(f"{section} must be a list")
        result[section] = [_validate_rule(rule, section, i) for i, rule in enumerate(rules)]
    return result


def load_config(path: str | Path = ".scanfuse.yaml") -> dict[str, Any]:
    try:
        loader = StrictSafeLoader(Path(path).read_text(encoding="utf-8"))
        try:
            value = loader.get_single_data()
        finally:
            loader.dispose()
    except RecursionError as exc:
        raise ValueError("configuration YAML nesting is too deep") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML: {exc}") from exc
    return validate_config(value)


def config_fingerprint(config: dict[str, Any], merge_packages: bool = False) -> str:
    """SHA-256 of the validated `ignore_titles`, `overrides` and `exclusions` as canonical JSON
    (sorted keys, no spaces). These are the configuration settings that change findings.
    --merge-packages changes findings too, so it is included when it is on."""
    settings = {**validate_config(config), **({"merge_packages": True} if merge_packages else {})}
    canonical = json.dumps(settings, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def is_excluded(finding: Finding, config: dict[str, Any]) -> bool:
    return any(_matches(finding, rule) for rule in config.get("exclusions", []))


def apply_overrides(findings: list[Finding], config: dict[str, Any]) -> list[Finding]:
    """Apply `exclusions` and `overrides`. Run this before merging: a rule for one host or tool
    must not change what the finding says about the others.

    A finding that already covers several hosts, places or tools (from a baseline, or one alert
    with many URLs) is excluded, or gets another severity, only if the rule matches all of them."""
    config = validate_config(config)
    result: list[Finding] = []
    for finding in findings:
        if is_excluded(finding, config):
            continue
        copy = finding.model_copy(deep=True)
        for rule in config["overrides"]:
            if not _matches(copy, rule):
                continue
            if "severity" in rule:
                copy._reported_severity = copy._reported_severity or copy.severity
                copy.severity = rule["severity"]
                if copy.merge is not None:
                    copy.merge.severity = SeverityOrigin(value=copy.severity, source_tool="configuration override")
            if "tags" in rule:
                copy.tags = sorted(set(copy.tags).union(rule["tags"]))
        result.append(copy)
    return result


def _text_matches(actual: str, pattern: str, *, insensitive: bool = True) -> bool:
    if insensitive:
        actual, pattern = actual.casefold(), pattern.casefold()
    return fnmatchcase(actual, pattern) if any(c in pattern for c in "*?[") else pattern in actual


def _bare_host(name: str) -> str:
    """In lower case and without the brackets of an IPv6 address (`[2001:db8::1]`)."""
    name = name.strip().casefold()
    return name[1:-1] if name.startswith("[") and name.endswith("]") and ":" in name else name


def _matches(finding: Finding, rule: dict[str, Any]) -> bool:
    if "cve" in rule and not any(str(rule["cve"]).casefold() == ident.casefold() for ident in finding.identifiers):
        return False
    if "tool_id" in rule and not any(str(rule["tool_id"]).casefold() == ident.casefold() for ident in finding.identifiers):
        return False
    if "port" in rule:
        wanted = str(rule["port"]).strip().casefold()
        actual = str(finding.port or "").strip().casefold()
        if "/" not in wanted and actual.partition("/")[0] == wanted:
            pass
        elif wanted != actual:
            return False
    # A Nessus finding lists the IPv4 and IPv6 address of one host. Other findings with several
    # hosts were merged earlier: the rule must fit every host.
    one_host = finding.source_tool == "nessus" and not finding.sources
    wanted_host = _bare_host(str(rule.get("host", "")))
    if "host" in rule and not (finding.hosts and (any if one_host else all)(
            fnmatchcase(_bare_host(host.ip), wanted_host) or fnmatchcase(_bare_host(host.hostname or ""), wanted_host)
            for host in finding.hosts)):
        return False
    if "source_tool" in rule:
        pattern = str(rule["source_tool"])
        tools = [t.strip() for t in finding.source_tool.split(",") if t.strip()] or [finding.source_tool]
        if not all(_text_matches(tool, pattern) for tool in tools):
            return False
    if "title" in rule and not _text_matches(finding.title, str(rule["title"])):
        return False
    if "location" in rule:
        # Observations without a location only name a host.
        locations = [o.location for o in finding.observations if o.location]
        if not locations or not all(_text_matches(text, str(rule["location"]), insensitive=False) for text in locations):
            return False
    return any(key in rule for key in MATCH_KEYS)
