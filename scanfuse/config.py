from __future__ import annotations

import hashlib
import io
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from yaml.nodes import MappingNode

from scanfuse.i18n import LANGUAGES
from scanfuse.models import Finding, Host, SeverityOrigin, Triage

if TYPE_CHECKING:
    from scanfuse.i18n import ReportStrings

SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
FINDING_KEYS = ("ignore_titles", "overrides", "exclusions")
ROOT_KEYS = {*FINDING_KEYS, "triage", "report"}
REPORT_KEYS = {"title", "client", "period", "scope", "summary", "logo", "language"}
MAX_LOGO_BYTES = 2 * 1024 * 1024
MAX_LOGO_DIMENSION = 10_000
MAX_LOGO_PIXELS = 25_000_000
_MAX_YAML_ALIASES = 200
MATCH_KEYS = {"cve", "tool_id", "port", "host", "source_tool", "title", "location"}
RULE_KEYS = {
    "overrides": MATCH_KEYS | {"severity", "tags"},
    "exclusions": MATCH_KEYS,
    "triage": MATCH_KEYS | {"status", "reason"},
}
TRIAGE_STATUSES = ("accepted", "false_positive")


@dataclass(frozen=True)
class ReportInfo:
    """What the `report` section of the configuration puts on the cover."""
    title: str | None = None
    client: str | None = None
    period: str | None = None
    scope: tuple[str, ...] = ()
    summary: str | None = None
    logo: bytes | None = None
    logo_type: str = ""
    language: str = "en"

    @property
    def has_cover(self) -> bool:
        return bool(self.title or self.client or self.period or self.scope or self.summary or self.logo)

    def details(self, t: ReportStrings | None = None) -> list[tuple[str, str]]:
        client_label = t.client_label if t else "Client"
        period_label = t.period_label if t else "Period"
        return [(label, text) for label, text in ((client_label, self.client), (period_label, self.period)) if text]


class StrictSafeLoader(yaml.SafeLoader):
    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._aliases = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > _MAX_YAML_ALIASES:
                raise ValueError("YAML contains too many aliases")
        return super().compose_node(parent, index)

    def flatten_mapping(self, node: MappingNode) -> None:
        """Nested merge keys take minutes to resolve, and the file can come from someone else."""
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise ValueError("merge keys (<<) are not supported")

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep=deep)
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError(f"duplicate key: {key}")
            seen.add(key)
        return result


def _reject_surrogates(value: str, label: str) -> None:
    if any("\ud800" <= char <= "\udfff" for char in value):
        raise ValueError(f"{label} contains invalid Unicode")


def require_text(value: object, label: str) -> str:
    """`value` as text that every report format can write."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a text that is not empty")
    _reject_surrogates(value, label)
    return value.strip()


def _validate_rule(rule: object, section: str, index: int) -> dict[str, Any]:
    label = f"{section}[{index}]"
    if not isinstance(rule, dict):
        raise ValueError(f"{label} must be a mapping")
    unknown = set(rule) - set().union(*RULE_KEYS.values())
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(sorted(map(str, unknown)))}")
    if section == "exclusions" and {"severity", "tags"} & rule.keys():
        raise ValueError(f"{label} cannot use severity or tags")
    if misplaced := set(rule) - RULE_KEYS[section]:
        raise ValueError(f"{label} cannot use {', '.join(sorted(misplaced))}")
    if not any(key in rule for key in MATCH_KEYS):
        raise ValueError(f"{label} must contain at least one match field")
    for key in MATCH_KEYS:
        if key in rule and (isinstance(rule[key], bool) or not isinstance(rule[key], (str, int))):
            raise ValueError(f"{label}.{key} must be a string")
        if key in rule and isinstance(rule[key], str):
            if not rule[key].strip():
                raise ValueError(f"{label}.{key} must not be empty")
            _reject_surrogates(rule[key], f"{label}.{key}")
    if "severity" in rule and (not isinstance(rule["severity"], str) or rule["severity"] not in SEVERITIES):
        raise ValueError(f"{label}.severity must be one of: {', '.join(sorted(SEVERITIES))}")
    if "tags" in rule:
        if not isinstance(rule["tags"], list) or not all(isinstance(t, str) for t in rule["tags"]):
            raise ValueError(f"{label}.tags must be a list of strings")
        for tag in rule["tags"]:
            _reject_surrogates(tag, f"{label}.tags")
    if section == "triage":
        if rule.get("status") not in TRIAGE_STATUSES:
            raise ValueError(f"{label}.status must be one of: {', '.join(TRIAGE_STATUSES)}")
        require_text(rule.get("reason"), f"{label}.reason")
    return rule


def validate_config(value: object) -> dict[str, Any]:
    if value is None:
        value = {}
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
        cleaned_titles: list[str] = []
        for title in result["ignore_titles"]:
            stripped = title.strip()
            if stripped:
                _reject_surrogates(stripped, "ignore_titles")
                cleaned_titles.append(stripped)
        result["ignore_titles"] = cleaned_titles
    for section in RULE_KEYS:
        rules = result.get(section, [])
        if rules is None:
            rules = []
        if not isinstance(rules, list):
            raise ValueError(f"{section} must be a list")
        result[section] = [_validate_rule(rule, section, i) for i, rule in enumerate(rules)]
    result["report"] = _validate_report(result.get("report"))
    return result


def _validate_report(value: object) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("report must be a mapping")
    if unknown := set(value) - REPORT_KEYS:
        raise ValueError(f"unknown key(s) in report: {', '.join(sorted(map(str, unknown)))}")
    result: dict[str, Any] = {}
    for key, entry in value.items():
        if key == "scope":
            entries = entry if isinstance(entry, list) else [entry]
            result[key] = [require_text(text, "report.scope") for text in entries]
        elif key == "language":
            lang = require_text(entry, "report.language").lower()
            if lang not in LANGUAGES:
                raise ValueError(f"report.language must be one of: {', '.join(LANGUAGES)}")
            result[key] = lang
        else:
            # YAML reads a single day such as 2026-01-05 as a date.
            text = require_text(entry.isoformat() if key == "period" and isinstance(entry, date) else entry, f"report.{key}")
            result[key] = text if key == "summary" else " ".join(text.split())
    return result


def report_info(config: dict[str, Any], folder: Path) -> ReportInfo | None:
    """The cover details, or None without a `report` section. A relative logo path starts at
    `folder`, the one of the configuration file."""
    settings = dict(config.get("report") or {})
    if not settings:
        return None
    logo, logo_type = None, ""
    if name := settings.pop("logo", None):
        logo, logo_type = _read_logo(folder / name, name)
    return ReportInfo(**{**settings, "scope": tuple(settings.get("scope", ()))}, logo=logo, logo_type=logo_type)


def _read_logo(path: Path, name: str) -> tuple[bytes, str]:
    # The report shows this message: name the logo as the configuration does, without local folders.
    try:
        with open(path, "rb") as stream:
            data = stream.read(MAX_LOGO_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"report.logo: could not read {name}: {exc.strerror}") from exc
    if len(data) > MAX_LOGO_BYTES:
        raise ValueError(f"report.logo: {name} is larger than {MAX_LOGO_BYTES // 1024 // 1024} MB")
    from PIL import Image
    try:
        with Image.open(io.BytesIO(data), formats=("PNG", "JPEG")) as image:
            if (
                image.width <= MAX_LOGO_DIMENSION
                and image.height <= MAX_LOGO_DIMENSION
                and image.width * image.height <= MAX_LOGO_PIXELS
            ):
                image.load()
                return data, "png" if image.format == "PNG" else "jpeg"
    except Exception as exc:  # Pillow raises many types for a damaged image.
        raise ValueError(f"report.logo: {name} is not a readable PNG or JPEG image") from exc
    raise ValueError(f"report.logo: {name} dimensions are too large")


def read_yaml(text: str, loader_class: type[StrictSafeLoader] = StrictSafeLoader) -> Any:
    try:
        loader = loader_class(text)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except RecursionError as exc:
        raise ValueError("YAML nesting is too deep") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML: {exc}") from exc
    except (AttributeError, KeyError, TypeError) as exc:  # a tag that does not fit, such as `!!bool x`
        raise ValueError(f"invalid YAML: a value does not fit its tag ({exc})") from exc


def load_config(path: str | Path = ".scanfuse.yaml") -> dict[str, Any]:
    return validate_config(read_yaml(Path(path).read_text(encoding="utf-8")))


def config_fingerprint(config: dict[str, Any], merge_packages: bool = False) -> str:
    """SHA-256 of the validated `ignore_titles`, `overrides` and `exclusions` as canonical JSON
    (sorted keys, no spaces). These are the configuration settings that change findings.
    --merge-packages changes findings too, so it is included when it is on. `triage` is left out:
    accepting a finding between two tests must not stop the comparison."""
    valid = validate_config(config)
    settings = {**{key: valid[key] for key in FINDING_KEYS}, **({"merge_packages": True} if merge_packages else {})}
    canonical = json.dumps(settings, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def is_excluded(finding: Finding, config: dict[str, Any]) -> bool:
    return any(_matches(finding, rule) for rule in config.get("exclusions", []))


def apply_overrides(
    findings: list[Finding],
    config: dict[str, Any],
    *,
    matched: set[tuple[str, int]] | None = None,
) -> list[Finding]:
    """Apply `exclusions` and `overrides`. Run this before merging: a rule for one host or tool
    must not change what the finding says about the others.

    A finding that already covers several hosts, places or tools (from a baseline, or one alert
    with many URLs) is excluded, or gets another severity, only if the rule matches all of them.
    """
    config = validate_config(config)
    result: list[Finding] = []
    for finding in findings:
        if matched is not None:
            excluded = False
            for idx, rule in enumerate(config["exclusions"]):
                if _matches(finding, rule):
                    matched.add(("exclusions", idx))
                    excluded = True
            if excluded:
                continue
        elif is_excluded(finding, config):
            continue
        copy = finding.model_copy(deep=True)
        for idx, rule in enumerate(config["overrides"]):
            if not _matches(copy, rule):
                continue
            if matched is not None:
                matched.add(("overrides", idx))
            if "severity" in rule:
                copy._reported_severity = copy._reported_severity or copy.severity
                copy.severity = rule["severity"]
                if copy.merge is not None:
                    copy.merge.severity = SeverityOrigin(value=copy.severity, source_tool="configuration override")
            if "tags" in rule:
                copy.tags = sorted(set(copy.tags).union(rule["tags"]))
        result.append(copy)
    return result


def split_triaged(
    findings: list[Finding],
    config: dict[str, Any],
    *,
    matched: set[tuple[str, int]] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """The open findings, and those that a `triage` rule or the scan file itself marks as not open.
    Run this before merging, like `apply_overrides`. The first matching rule wins."""
    rules = validate_config(config)["triage"]
    active: list[Finding] = []
    triaged: list[Finding] = []
    for finding in findings:
        hit = next(((idx, rule) for idx, rule in enumerate(rules) if _matches(finding, rule)), None)
        if hit is not None:
            idx, rule = hit
            if matched is not None:
                matched.add(("triage", idx))
            finding = finding.model_copy(update={"triage": Triage(status=rule["status"], reason=rule["reason"].strip())})
        (active if finding.triage is None else triaged).append(finding)
    return active, triaged


def unmatched_rules(config: dict[str, Any], matched: set[tuple[str, int]]) -> list[str]:
    """Compact labels for configuration rules that matched no findings."""
    valid = validate_config(config)
    missed: list[str] = []
    for idx, title in enumerate(valid["ignore_titles"]):
        if ("ignore_titles", idx) not in matched:
            missed.append(f"ignore_titles[{idx}] ({json.dumps(title, ensure_ascii=False)})")
    for section in ("overrides", "exclusions", "triage"):
        for idx, rule in enumerate(valid[section]):
            if (section, idx) not in matched:
                parts = ", ".join(
                    f"{key}={json.dumps(str(rule[key]), ensure_ascii=False)}"
                    for key in sorted(MATCH_KEYS) if key in rule
                )
                missed.append(f"{section}[{idx}] ({parts})")
    return missed


_GlobToken = str | tuple[str, str] | tuple[str, bool, frozenset[str], tuple[tuple[str, str], ...]]


def _tokenize_glob(pattern: str) -> list[_GlobToken]:
    tokens: list[_GlobToken] = []
    i, n = 0, len(pattern)
    last_close = pattern.rfind("]")
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if not tokens or tokens[-1] != "*":
                tokens.append("*")
            i += 1
        elif ch == "?":
            tokens.append("?")
            i += 1
        elif ch == "[":
            j = i + 1
            negate = False
            if j < n and pattern[j] == "!":
                negate = True
                j += 1
            start = j
            if j < n and pattern[j] == "]":
                j += 1
            end = -1 if j > last_close else pattern.find("]", j)
            if end == -1:
                tokens.append(("lit", "["))
                i += 1
                continue
            body = pattern[start:end]
            singles: set[str] = set()
            ranges: list[tuple[str, str]] = []
            p, blen = 0, len(body)
            while p < blen:
                if p + 2 < blen and body[p + 1] == "-":
                    ranges.append((body[p], body[p + 2]))
                    p += 3
                else:
                    singles.add(body[p])
                    p += 1
            tokens.append(("cls", negate, frozenset(singles), tuple(ranges)))
            i = end + 1
        else:
            tokens.append(("lit", ch))
            i += 1
    return tokens


def _token_matches(item: _GlobToken, ch: str) -> bool:
    if item == "?":
        return True
    if isinstance(item, tuple):
        if len(item) == 2:
            return ch == item[1]
        _, negate, singles, ranges = item
        hit = ch in singles or any(lo <= ch <= hi for lo, hi in ranges)
        return not hit if negate else hit
    return False


def glob_match(text: str, pattern: str) -> bool:
    """Case-sensitive wildcard match (`*`, `?`, and `[...]`) in O(n*m) without regex backtracking."""
    tokens = _tokenize_glob(pattern)
    ti = pi = 0
    star_pi = -1
    star_ti = 0
    tlen, plen = len(text), len(tokens)
    while ti < tlen:
        if pi < plen and tokens[pi] != "*" and _token_matches(tokens[pi], text[ti]):
            ti += 1
            pi += 1
        elif pi < plen and tokens[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < plen and tokens[pi] == "*":
        pi += 1
    return pi == plen


def _text_matches(actual: str, pattern: str, *, insensitive: bool = True) -> bool:
    if insensitive:
        actual, pattern = actual.casefold(), pattern.casefold()
    if pattern == actual:
        return True
    return glob_match(actual, pattern) if any(c in pattern for c in "*?[") else pattern in actual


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
        if not actual:
            return False
        if "/" not in wanted and actual.partition("/")[0] == wanted:
            pass
        elif wanted.endswith("/tcp") and "/" not in actual and actual == wanted.partition("/")[0]:
            pass
        elif wanted != actual:
            return False
    # A Nessus finding lists the IPv4 and IPv6 address of one host. Other findings with several
    # hosts were merged earlier: the rule must fit every host.
    one_host = finding.source_tool == "nessus" and not finding.sources
    wanted_host = _bare_host(str(rule.get("host", "")))

    def _host_matches(host: Host) -> bool:
        ip = _bare_host(host.ip)
        if ip and ip != "unknown" and glob_match(ip, wanted_host):
            return True
        name = _bare_host(host.hostname or "")
        return bool(name and glob_match(name, wanted_host))

    if "host" in rule and not (finding.hosts and (any if one_host else all)(_host_matches(host) for host in finding.hosts)):
        return False
    if "source_tool" in rule:
        pattern = str(rule["source_tool"])
        tools = [t.strip() for t in finding.source_tool.split(",") if t.strip()] or [finding.source_tool]
        if not all(_text_matches(tool, pattern) for tool in tools):
            return False
    if "title" in rule and not _text_matches(finding.title, str(rule["title"])):
        return False
    if "location" in rule:
        # Observations without a location only name a host; fall back to file URI (e.g. Trivy).
        locations = [
            loc for o in finding.observations
            if (loc := o.location or (o.physical_location.uri if o.physical_location else None))
        ]
        if not locations or not all(_text_matches(text, str(rule["location"]), insensitive=False) for text in locations):
            return False
    return any(key in rule for key in MATCH_KEYS)
