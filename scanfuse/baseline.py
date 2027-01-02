"""Compare reports using the same identity as finding deduplication."""
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanfuse.engine import SEVERITIES, SEVERITY_RANK, ScanfuseEngine
from scanfuse.models import Finding, Host, LogicalLocation, Observation, host_label
from scanfuse.parsers.nessus import site_name
from scanfuse.utils import (
    _explicit_tool_ids,
    _global_ids,
    _identity,
    _local_ids,
    _nonlocal_ids,
    _package_vulnerability,
    has_surrogates,
)

# Scope fields compared between baseline and retest. The tool version is stored but not compared.
SCOPE_FIELDS = ("scanner_families", "sarif_tools", "host_filter", "min_severity", "config_fingerprint")
_LABELS = {
    "scanner_families": "scanner families",
    "sarif_tools": "SARIF tools",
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
    previous: list[Finding] = field(default_factory=list)
    # Unchanged findings with the hosts they lost and gained.
    host_changes: list[tuple[Finding, list[str], list[str]]] = field(default_factory=list)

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
                    before, after = (_show(scope.get(name)) for scope in (self.baseline, self.current))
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
        and len(set(scope["scanner_families"])) == len(scope["scanner_families"])
        and isinstance(scope.get("sarif_tools", []), list)
        and all(isinstance(name, str) for name in scope.get("sarif_tools", []))
        and len(set(scope.get("sarif_tools", []))) == len(scope.get("sarif_tools", []))
        and (scope.get("host_filter") is None or isinstance(scope["host_filter"], str))
        and (scope.get("min_severity") is None or scope["min_severity"] in SEVERITIES)
        and isinstance(scope.get("config_fingerprint"), str)
    ):
        raise ValueError("baseline scope is invalid")
    if has_surrogates(scope):
        raise ValueError("baseline scope contains invalid Unicode surrogates")
    normalized: dict[str, Any] = {
        "scanner_families": scope["scanner_families"],
        "host_filter": scope.get("host_filter"),
        "min_severity": scope.get("min_severity"),
        "config_fingerprint": scope["config_fingerprint"],
    }
    if "sarif_tools" in scope:
        normalized["sarif_tools"] = scope["sarif_tools"]
    return normalized


def _as_today(f: Finding) -> Finding:
    """Older versions kept the address of a Tenable web application scan as the host name and the
    protocol as it was written (`80/TCP`). Other tools name a repository by its address."""
    if "nessus" not in {tool.strip() for tool in f.source_tool.split(",")}:
        return f

    def named(hosts: list[Host]) -> list[Host]:
        return [h.model_copy(update={"hostname": site_name(h.hostname)[0] or None}) for h in hosts]

    observations = []
    for o in f.observations:
        name, path = site_name(o.host)
        observations.append(o.model_copy(update={"host": name or None, "location": o.location or path or None}))
    evidence = [e.model_copy(update={"hosts": [site_name(name)[0] for name in e.hosts]}) for e in f.evidence]
    sources = [s.model_copy(update={"hosts": named(s.hosts)}) if s.hosts else s for s in f.sources]
    return f.model_copy(update={"hosts": named(f.hosts), "observations": observations, "evidence": evidence,
                                "sources": sources, "port": f.port and f.port.lower()})


def _tools(scope: dict[str, Any]) -> set[str]:
    return {*scope["scanner_families"], *(f"SARIF: {name}" for name in scope.get("sarif_tools", []))}


def _inside(finding: Finding, scope: dict[str, Any]) -> bool:
    """Whether the finding passes the host and severity filters of a scope."""
    host_filter = scope.get("host_filter")
    if host_filter and not ScanfuseEngine.filter_by_host([finding], host_filter):
        return False
    min_severity = scope.get("min_severity")
    return not min_severity or SEVERITY_RANK.get(finding.severity, 1) >= SEVERITY_RANK[min_severity]


def _compatible_findings(a: Finding, b: Finding, ignore: str | None = None) -> bool:
    """Whether the ids of the same tool agree. `ignore` leaves out ids with this prefix."""
    map_a, map_b = (
        {tool: {tuple(entry for entry in signature if entry[0] != ignore) for signature in signatures}
         for tool, signatures in _explicit_tool_ids(f).items()} for f in (a, b)
    )
    for tool in map_a.keys() & map_b.keys():
        if map_a[tool] != map_b[tool]:
            return False
    ids_a, ids_b = _local_ids(a), _local_ids(b)
    if ignore:
        ids_a.pop(ignore, None)
    return all(ids_a[prefix] == ids_b[prefix] for prefix in ids_a.keys() & ids_b.keys())


def _host_names(f: Finding) -> frozenset[str]:
    names = {name.strip().casefold() for h in f.hosts for name in (h.ip, h.hostname) if name}
    return frozenset(names - {"unknown"})


def _file_place(o: Observation) -> str | None:
    """The file of an observation without what changes from scan to scan: the folder that was
    scanned (SARIF `originalUriBaseIds`), the image name that Grype puts before the path, and the
    tag in the image name that Snyk Container writes as the file (`shop_1.0`)."""
    location, physical = o.base_location(), o.physical_location
    if physical and physical.uri_base:
        return physical.uri + (f":{physical.start_line}" if physical.start_line is not None else "")
    if location and o.source_tool.lower() == "grype":
        return re.sub(r"^(?!\w+://).*?//", "/", location, count=1)
    if location and o.source_tool.lower() == "snyk container":
        return re.sub(r"_[^/_:]+(:\d+)?$", r"\1", location)
    return location


def _stable_ids(tool: str, identifiers: list[str]) -> list[str]:
    """Ids without what a new version of the tool writes differently: Trivy calls `DS002` now
    `DS-0002`, and Nikto has a list of references in the id column of its CSV file."""
    tools = {part.strip().lower() for part in tool.split(",") if part.strip()}
    if any(part.startswith("trivy") for part in tools):
        identifiers = [re.sub(r"^(trivy[^:]*:)(?:AVD-)?([A-Z]+)-?0*(\d+)$", r"\1\2\3", i) for i in identifiers]
    if tools == {"nikto"}:
        identifiers = [i for i in identifiers if re.fullmatch(r"\d+|(CVE|CWE)-.+", i)]
    return identifiers


def _portable(f: Finding, loose: bool = False) -> Finding:
    """`f` with places that stay the same if the same code is scanned in another folder, if an
    image is built again. Logical names lose a version or digest (`bzip2@1.0.6`). `loose` also
    drops the tag of an image. That is only good enough for a hint: `shop:api` and `shop:web` can
    be two images."""
    observations = []
    for o in f.observations:
        tool = o.source_tool.lower()
        names = [re.sub(r"(?<=[^\s/])@(sha\d+:[0-9a-f]+|[^\s/:]+)(?=$|[:\s])", "", name) for item in o.logical_locations
                 if (name := item.fully_qualified_name or item.decorated_name or item.name)]
        if tool == "grype" or not o.logical_suffix():
            names = []
        place = _file_place(o)
        observations.append(o.model_copy(update={
            # Burp's method is that of the requests in the file, which can be left out.
            "method": None if tool == "burp" else o.method,
            "location": f"{place} [{', '.join(names)}]" if names and place else place,
            "logical_locations": [LogicalLocation(name=name) for name in names],
        }))
    hosts = f.hosts
    if loose and f.source_tool.lower() in {"trivy", "grype", "grype, trivy", "trivy, grype"}:
        # The host is the image: another tag or digest is a new build.
        hosts = [h.model_copy(update={"hostname": re.sub(r"(:[^/:@]+)?(@sha256:[0-9a-f]+)?$", "", h.hostname or "") or None})
                 for h in f.hosts]
    return f.model_copy(update={
        "observations": observations, "hosts": hosts, "identifiers": _stable_ids(f.source_tool.lower(), f.identifiers),
        "sources": [s.model_copy(update={"identifiers": _stable_ids(s.source_tool.lower(), s.identifiers)}) for s in f.sources],
    })


def look_alikes(resolved: list[Finding], new: list[Finding]) -> list[Finding]:
    """The resolved findings that have a new one with the same title or rule in the same file, on
    the same lines, or on the same host."""
    def marks(f: Finding) -> set[tuple[object, object]]:
        f = _portable(f, loose=True)
        names = {f.title.strip().casefold(), *(i for i in _nonlocal_ids(f) if not i.startswith(("cwe-", "wasc-")))}
        names |= {f"{prefix}:{value}" for prefix, values in _local_ids(f).items() if prefix != "cpe" for value in values}
        places: set[object] = set(_host_names(f) - {"local"})
        for o in f.observations:
            # Trivy JSON has no location, only the file and its lines.
            if o.physical_location and (file := _file_place(o) or o.physical_location.uri):
                places.add(re.sub(r":\d+$", "", file))
                places.add(o.region())
                if o.region() is None:
                    # A library that was updated: `jquery-1.0.0.js`, `npm/jquery@1.0.0`.
                    places.add(re.sub(r"\d+(\.\d+)+", "", file))
        found: set[tuple[object, object]] = {(name, place) for name in names for place in places - {None}}
        if "nmap" in f.source_tool.split(", "):
            # The title names the service, which Nmap knows better with `-sV`.
            found |= {("port", (host, f.port)) for host in _host_names(f)}
        return found

    appeared = {mark for f in new for mark in marks(f)}
    return [f for f in resolved if marks(f) & appeared]


def shifted(resolved: list[Finding], unchanged: list[Finding]) -> list[Finding]:
    """Resolved findings that have an unchanged one of the same kind in the same file or package:
    lines move up when one of several hits is removed, or an id is added and --merge-packages now
    puts it with another finding on the same host."""
    def marks(f: Finding) -> set[tuple[str | None, ...]]:
        found: set[tuple[str | None, ...]] = {
            (o.host.casefold() if o.host else None, f.title.strip().casefold(),
             re.sub(r":\d+(?::\d+)?$", "", _file_place(o) or o.physical_location.uri))
            for o in f.observations if o.physical_location and o.region() is not None
        }
        if _package_vulnerability(f):
            package = f.title.partition(" in ")[2].strip().casefold()
            hosts: set[str | None] = set(_host_names(f)) or {None}
            found |= {(host, i, package) for host in hosts for i in _nonlocal_ids(f) if not i.startswith(("cwe-", "wasc-"))}
        return found

    left = {mark for f in unchanged for mark in marks(f)}
    return [f for f in resolved if marks(f) & left]


def same_tool(resolved: list[Finding], new: list[Finding]) -> int:
    """How many resolved findings come from a tool that reports something new on the same host. A
    newer version of a scanner can give a problem another name and another ID."""
    def places(f: Finding) -> set[tuple[str, str]]:
        reports = [(s.source_tool, s.hosts or f.hosts) for s in f.sources] or [(f.source_tool, f.hosts)]
        return {(tool, name) for tool, hosts in reports if tool != "manual" for h in hosts or [Host(ip="local")]
                for name in ({h.ip.strip().casefold(), (h.hostname or h.ip).strip().casefold()} - {"unknown", ""})}

    appeared = {place for f in new for place in places(f)}
    return sum(bool(places(f) & appeared) for f in resolved)


def silent_tools(findings: list[Finding], resolved: list[Finding], was_seen: Callable[[Host], bool],
                 several_ips: Callable[[Host], bool] = lambda host: False) -> list[str]:
    """`tool: host` for each resolved finding whose tool has nothing more to say about that host. A
    web scanner is asked about the port as well, and a code scanner only whether it found anything.
    Hosts without any finding are left out: they have a note of their own."""
    def reports(f: Finding) -> set[tuple[str, str]]:
        found = set()
        for tool, hosts in [(s.source_tool, s.hosts or f.hosts) for s in f.sources] or [(f.source_tool, f.hosts)]:
            port = f" port {f.port}" if tool.lower() in {"burp", "nikto", "nuclei", "testssl.sh", "zap"} and f.port else ""
            if not hosts:
                found.add((tool, ""))
            for h in hosts:
                if h.ip == "local" or was_seen(h):
                    name = host_label(h) if several_ips(h) else h.hostname or h.ip
                    found.add((tool, "" if h.ip == "local" else name + port))
        return found

    heard = {(tool, host.casefold()) for f in findings for tool, host in reports(f)}
    # A scan can name a host only by its IP this time.
    for f in findings:
        for tool, hosts in [(s.source_tool, s.hosts or f.hosts) for s in f.sources] or [(f.source_tool, f.hosts)]:
            port = f" port {f.port}" if tool.lower() in {"burp", "nikto", "nuclei", "testssl.sh", "zap"} and f.port else ""
            for h in hosts:
                ip = h.ip.strip().casefold()
                if ip and ip != "unknown":
                    heard.add((tool, ip + port))
    # A tester takes a fixed finding out of the file: nothing was scanned.
    silent = dict.fromkeys(f"{tool}: {host}" if host else tool for f in resolved for tool, host in sorted(reports(f))
                           if tool != "manual" and (tool, host.casefold()) not in heard)
    return list(silent)


def _same_site(a: Finding, b: Finding) -> bool:
    """Whether one tool reported both, for the same host. Another name on the same IP is another
    host here: an exclusion for one site says nothing about the next."""
    if not {t.strip() for t in a.source_tool.split(",")} & {t.strip() for t in b.source_tool.split(",")}:
        return False
    hosts_a, hosts_b = ({(h.ip.strip().casefold(), (h.hostname or "").strip().casefold()) for h in f.hosts} for f in (a, b))
    if not hosts_a or not hosts_b or hosts_a & hosts_b:
        return True
    ips_a = {ip for ip, _ in hosts_a if ip and ip != "unknown"}
    ips_b = {ip for ip, _ in hosts_b if ip and ip != "unknown"}
    return any(not name and ip in ips_b for ip, name in hosts_a) or any(not name and ip in ips_a for ip, name in hosts_b)


def _same_file(a: Finding, b: Finding) -> bool:
    """False if both name only a file, without a place in it, and not the same (Trivy JSON)."""
    files_a, files_b = ({o.physical_location.uri for o in f.observations if o.physical_location and not o.location}
                        for f in (a, b))
    return not files_a or not files_b or bool(files_a & files_b)


def _place_keys(f: Finding, hosts: Iterable[str | None]) -> list[object]:
    base = (f.title.strip().casefold(), f.port)
    return [(*base, place, host) for place in f.places(logical=False) or [None] for host in hosts]


def _related(a: Finding, b: Finding, packages: bool) -> bool:
    """Whether two findings with the same title, port and at least one common place are the same
    finding with other further places or ids. Different hosts, CVE or tool ids, lines or functions
    mean different findings. CWE and WASC only classify a finding, and Nmap gives a CPE for the
    version it recognized: all three change when a scanner updates its database."""
    def overlap(x: frozenset, y: frozenset) -> bool:
        return not x or not y or bool(x & y)

    def other_ids(f: Finding) -> frozenset[str]:
        return frozenset(i for i in _nonlocal_ids(f) if not i.startswith(("cwe-", "wasc-")))

    if not _compatible_findings(a, b, ignore="cpe") or not overlap(_host_names(a), _host_names(b)):
        return False
    if not (_same_file(a, b) and overlap(a.regions(logical=False), b.regions(logical=False))
            and overlap(a.logical_places(), b.logical_places())):
        return False
    if packages and _package_vulnerability(a) and _package_vulnerability(b):
        return True
    return overlap(_global_ids(a), _global_ids(b)) and overlap(other_ids(a), other_ids(b))


class _KnownHosts:
    """The hosts of some findings. A host can get another IP or a name in between two reports, but
    two names on one IP, or two IPs with one name in the same report, are two hosts."""

    def __init__(self, findings: Iterable[Finding]) -> None:
        # The IP `local` marks files.
        self.hosts = [h for f in findings for h in f.hosts if h.ip != "local" and host_label(h)]
        self.pairs = {self.pair(h) for h in self.hosts}
        self.ips, self.names = {ip for ip, _ in self.pairs}, {name for _, name in self.pairs}
        first_ip: dict[str, str] = {}
        self.several = {name for ip, name in self.pairs if ip and name and first_ip.setdefault(name, ip) != ip}

    @staticmethod
    def pair(h: Host) -> tuple[str, str]:
        ip = h.ip.strip().casefold()
        return ("" if ip == "unknown" else ip, (h.hostname or "").strip().casefold())

    def has(self, h: Host, several: set[str]) -> bool:
        ip, name = self.pair(h)
        if not name:
            return ip in self.ips
        return (ip, name) in self.pairs or (ip != "" and (ip, "") in self.pairs) or ("", name) in self.pairs or (
            name in self.names and (not ip or (name not in several and name not in self.several)))

    def missing_in(self, *others: "_KnownHosts") -> list[str]:
        return list(dict.fromkeys(host_label(h) for h in self.hosts if not any(o.has(h, self.several) for o in others)))


def _host_changes(
    findings: list[Finding], not_open: list[Finding], previous: list[Finding], known_triaged: list[Finding], packages: bool,
) -> list[tuple[Finding, list[str], list[str]]]:
    """The hosts that unchanged findings lost and gained. `previous` are the baseline findings that
    still exist. Findings that are the same in every detail are compared one by one, the others by
    title and port. `not_open` are further findings of this run: a host that has one of them did not
    lose the finding, and `known_triaged` says the same about the baseline."""
    def exact(f: Finding) -> object:
        return (_identity(f, logical=False, packages=packages), f.logical_places(),
                frozenset((tool, frozenset(ids)) for tool, ids in _explicit_tool_ids(f).items()),
                frozenset(_local_ids(f).items()),
                frozenset(o.physical_location.uri for o in f.observations if o.physical_location))

    def grouped(items: Iterable[tuple[object, Finding]]) -> dict[object, list[Finding]]:
        groups: dict[object, list[Finding]] = {}
        for key, f in items:
            groups.setdefault(key, []).append(f)
        return groups

    unchanged = [f for f in findings if f.status == "unchanged"]
    still_open = {id(f) for f in unchanged}
    before = {id(f) for f in previous}
    now = grouped((exact(f), f) for f in [*unchanged, *not_open])
    then = grouped((exact(f), f) for f in [*previous, *known_triaged])
    both = now.keys() & then.keys()

    def by_title(side: dict[object, list[Finding]], is_exact: bool) -> dict[object, list[Finding]]:
        return grouped(((f.title.strip().casefold(), f.port), f)
                       for key, group in side.items() if (key in both) is is_exact for f in group)

    exact_now, exact_then, rest_now, rest_then = (by_title(now, True), by_title(then, True), by_title(now, False), by_title(then, False))
    known = {id(side): {title: _KnownHosts(group) for title, group in side.items()}
             for side in (exact_now, exact_then, rest_now, rest_then)}
    # One finding can be two now: `/a` on two hosts, and one of them also has `/b`. So the hosts of
    # the other findings with the title count too, but not those of another exact match.
    pairs = [(now[key], then[key], rest_now, rest_then) for key in now if key in both]
    pairs += [(rest_now.get(title, []), rest_then.get(title, []), exact_now, exact_then)
              for title in dict.fromkeys([*rest_now, *rest_then])]
    nothing = _KnownHosts([])
    changes = []
    for current, earlier, others_now, others_then in pairs:
        title = next((f.title.strip().casefold(), f.port) for f in [*current, *earlier])
        now_hosts = _KnownHosts(current), known[id(others_now)].get(title, nothing)
        then_hosts = _KnownHosts(earlier), known[id(others_then)].get(title, nothing)
        shown = [f for f in current if id(f) in still_open]
        named = shown or [f for f in others_now.get(title, []) if id(f) in still_open]
        # Without a host in one of the reports nothing is known about a change.
        if not named or not any(k.hosts for k in now_hosts) or not any(k.hosts for k in then_hosts):
            continue
        lost = _KnownHosts(f for f in earlier if id(f) in before).missing_in(*now_hosts)
        gained = _KnownHosts(shown).missing_in(*then_hosts)
        if lost or gained:
            changes.append((max(named, key=lambda f: SEVERITY_RANK[f.severity]), lost, gained))
    return changes


def compare_baseline(
    findings: list[Finding], path: Path, *, complete: bool = True,
    filter_previous: Callable[[list[Finding]], list[Finding]] | None = None,
    scope: ScopeCheck | None = None, merge_packages: bool = False, excluded: Iterable[Finding] = (),
    triaged: Iterable[Finding] = (),
) -> list[Finding]:
    """Mark findings unchanged or new and return the resolved baseline findings.

    `excluded` are the findings of this run that the configuration leaves out. They are not
    reported, but a baseline finding of which one is left is not resolved. `triaged` are those that
    still exist but are not open: a baseline finding that is one of them now is not resolved, and
    one that the baseline lists as triaged is not new when it is open again.

    With `scope`, a baseline whose scope differs from the current run is compared only inside
    the scope both runs share: a finding is `new` only if the baseline would have reported it
    (same configuration, no scanner family the baseline lacked, inside the baseline's --host
    and --min-severity), and baseline findings are `resolved` only if the retest ran every
    scanner family of the baseline with the same configuration. Other findings get no status.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except RecursionError as exc:
        raise ValueError("baseline JSON nesting is too deep") from exc
    # schema_version 3 was only written by unreleased 1.3.0 development builds; it is read like 2.
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data.get("schema_version") not in (2, 3):
        raise ValueError("baseline must be a schema_version 2 report")
    if data.get("complete") is not True:
        raise ValueError("baseline report must be complete")
    if not isinstance(data.get("findings"), list):
        raise ValueError("baseline findings must be a list")
    if not isinstance(data.get("triaged", []), list):
        raise ValueError("baseline triaged findings must be a list")
    baseline_scope = _read_scope(data)
    known_triaged = [_as_today(Finding.model_validate(item)) for item in data.get("triaged", [])]
    previous = [_as_today(Finding.model_validate(item)) for item in data["findings"]]
    if any(has_surrogates(finding.model_dump()) for finding in [*previous, *known_triaged]):
        raise ValueError("baseline contains findings with invalid Unicode surrogates")
    all_previous = previous
    if filter_previous is not None:
        previous, known_triaged = filter_previous(previous), filter_previous(known_triaged)

    # Without a scope difference, every unmatched finding is new and every missing one resolved.
    new_allowed, may_resolve = True, True
    new_limit: dict[str, Any] | None = None
    if scope is not None:
        scope.baseline = baseline_scope
        scope.previous = [*previous, *known_triaged]
        if baseline_scope is not None:
            current = scope.current
            if "sarif" in baseline_scope["scanner_families"] and "sarif_tools" not in baseline_scope:
                # Written before 1.5.0: only tools with findings are known. Whether another tool of
                # this run was missing or found nothing is unknown, so the scopes count as different.
                known = {tool.strip() for prev in all_previous for tool in prev.source_tool.split(",")}
                current_sarif = set(current.get("sarif_tools", []))
                known -= ({"", "scanfuse", "testssl.sh", *baseline_scope["scanner_families"]} - current_sarif)
                if known == current_sarif:
                    current = {name: value for name, value in current.items() if name != "sarif_tools"}
                else:
                    baseline_scope["sarif_tools"] = sorted(known)
            scope.differences = [name for name in SCOPE_FIELDS if baseline_scope.get(name) != current.get(name)]
            if scope.differences:
                same_config = baseline_scope["config_fingerprint"] == current["config_fingerprint"]
                before, after = _tools(baseline_scope), _tools(current)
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
                and _compatible_findings(a, b) and _same_file(a, b))

    # Findings without an exact partner. One that still exists can have other places or ids than
    # before: one ZAP alert lists every URL, and a scanner database adds a CWE. That is no fix.
    gone = [f for f in previous if not any(same(f, curr) for curr in current_by_id.get(key(f), ()))]
    added = [f for f in findings if not any(same(f, prev) for prev in before_by_id.get(key(f), ()))]

    def partners(items: list[Finding], others: list[Finding], same_site: bool = False) -> set[int]:
        def non_cpe_tool_sigs(f: Finding) -> dict[str, frozenset[tuple[tuple[str, tuple[str, ...]], ...]]]:
            return {
                tool: frozenset(tuple(entry for entry in signature if entry[0] != "cpe") for signature in signatures)
                for tool, signatures in _explicit_tool_ids(f).items()
            }

        # A finding without a host can belong to any host: it is stored under None, and all
        # findings are stored under "*", which no host is called.
        by_obj: dict[int, Finding] = {id(other): other for other in others}
        by_place: dict[object, list[Finding]] = {}
        by_region: dict[object, list[Finding]] = {}
        no_region: dict[object, list[Finding]] = {}
        by_global: dict[object, list[Finding]] = {}
        no_global: dict[object, list[Finding]] = {}
        by_tool: dict[object, dict[str, set[int]]] = {}
        by_tool_sig: dict[object, list[Finding]] = {}
        for other in others:
            oid = id(other)
            other_regions = other.regions(logical=False)
            other_globals = _global_ids(other)
            other_sigs = non_cpe_tool_sigs(other)
            for place in _place_keys(other, [*(_host_names(other) or [None]), "*"]):
                by_place.setdefault(place, []).append(other)
                if other_regions:
                    for region in other_regions:
                        by_region.setdefault((place, region), []).append(other)
                else:
                    no_region.setdefault(place, []).append(other)
                if other_globals:
                    for gid in other_globals:
                        by_global.setdefault((place, gid), []).append(other)
                else:
                    no_global.setdefault(place, []).append(other)
                for tool, sig in other_sigs.items():
                    by_tool.setdefault(place, {}).setdefault(tool, set()).add(oid)
                    by_tool_sig.setdefault((place, tool, sig), []).append(other)

        # Narrow large buckets using exact necessary conditions of _related() so matching
        # candidates are never silently dropped (including empty IDs, CPE changes, cross-tool
        # matches, missing regions, and --merge-packages).
        def has_partner(f: Finding) -> bool:
            names = _host_names(f)
            regions = f.regions(logical=False)
            gids = _global_ids(f)
            tool_sigs = non_cpe_tool_sigs(f)
            skip_global = merge_packages and bool(_package_vulnerability(f))
            candidates: dict[int, Finding] = {}
            for place in _place_keys(f, [*names, None] if names else ["*"]):
                group = by_place.get(place, [])
                if len(group) <= 50:
                    for other in group:
                        candidates[id(other)] = other
                    continue
                narrow: set[int] | None = None
                if regions:
                    allowed = {id(o) for r in regions for o in by_region.get((place, r), ())} | {
                        id(o) for o in no_region.get(place, ())
                    }
                    narrow = allowed if narrow is None else (narrow & allowed)
                if gids and not skip_global:
                    allowed = {id(o) for g in gids for o in by_global.get((place, g), ())} | {
                        id(o) for o in no_global.get(place, ())
                    }
                    narrow = allowed if narrow is None else (narrow & allowed)
                place_tools = by_tool.get(place, {})
                for tool, sig in tool_sigs.items():
                    if tool in place_tools:
                        same_tool_all = place_tools[tool]
                        same_tool_match = {id(o) for o in by_tool_sig.get((place, tool, sig), ())}
                        if narrow is None:
                            narrow = ({id(o) for o in group} - same_tool_all) | same_tool_match
                        else:
                            narrow = (narrow - same_tool_all) | (narrow & same_tool_match)
                if narrow is None:
                    for other in group:
                        candidates[id(other)] = other
                else:
                    for oid in narrow:
                        candidates[oid] = by_obj[oid]
            return any(_related(f, other, merge_packages) and (not same_site or _same_site(f, other))
                       for other in candidates.values())

        return {id(f) for f in items if has_partner(f)}

    excluded_list = list(excluded)
    # Findings with an exact partner count too: when one URL of a host is fixed, the rest can be
    # merged with the same finding of another host, and that one has a partner already.
    still_there = partners(gone, added) | partners(gone, findings) | partners(gone, excluded_list, same_site=True)
    unmatched = {id(f) for f in added} - partners(added, gone) - partners(added, previous)
    # The rest once more, only among each other: the same code in another folder, a new image build.
    old_rest = [(f, _portable(f)) for f in gone if id(f) not in still_there]
    new_rest = [(f, _portable(f)) for f in added if id(f) in unmatched]
    old_copies, new_copies = [copy for _, copy in old_rest], [copy for _, copy in new_rest]
    paired = partners(old_copies, new_copies) | partners(new_copies, old_copies)
    still_there |= {id(f) for f, copy in old_rest if id(copy) in paired}
    unmatched -= {id(f) for f, copy in new_rest if id(copy) in paired}

    def recognized(items: list[Finding], others: list[Finding]) -> set[int]:
        """The items that are among the others by any of the rules above, whatever the host."""
        by_id: dict[object, list[Finding]] = {}
        for other in others:
            by_id.setdefault(key(other), []).append(other)
        copies = [_portable(f) for f in items]
        moved = partners(copies, [_portable(f) for f in others])
        return partners(items, others) | {
            id(f) for f, copy in zip(items, copies, strict=True)
            if id(copy) in moved or any(same(f, other) for other in by_id.get(key(f), ()))
        }

    def without(items: list[Finding], ids: set[int]) -> list[Finding]:
        return [f for f in items if id(f) not in ids]

    # Triaged findings pair up with each other first, on the same host before any other. Only what
    # is left can explain an open finding of the other run: a finding that is accepted on one host
    # says nothing about the same one that was open on the next.
    now = list(triaged)
    still_there |= partners(gone, now, same_site=True)
    unmatched -= partners(added, known_triaged, same_site=True)
    now, earlier = (without(now, partners(now, known_triaged, same_site=True)),
                   without(known_triaged, partners(known_triaged, now, same_site=True)))
    now, earlier = without(now, recognized(now, earlier)), without(earlier, recognized(earlier, now))
    still_there |= recognized(without(gone, still_there), now)
    earlier = without(
        earlier,
        partners(earlier, findings, same_site=True) | partners(earlier, excluded_list, same_site=True),
    )
    open_again = [f for f in added if id(f) in unmatched]
    unmatched -= recognized(open_again, earlier)
    earlier = without(earlier, recognized(earlier, open_again))

    for finding in findings:
        if id(finding) not in unmatched:
            finding.status = "unchanged"
        elif new_allowed and (new_limit is None or _inside(finding, new_limit)):
            finding.status = "new"
        else:
            finding.status = None
    if scope is not None:
        fixed = {id(f) for f in gone} - still_there
        scope.host_changes = _host_changes(findings, [*triaged, *excluded_list], without(previous, fixed), known_triaged, merge_packages)
    if not complete or not may_resolve:
        return []
    resolved = []
    for finding in gone:
        if id(finding) not in still_there:
            finding.status = "resolved"
            resolved.append(finding)
    # A false positive that no scanner reports any more was never a problem to resolve.
    resolved += [f.model_copy(update={"status": "resolved", "triage": None}) for f in earlier
                 if f.triage and f.triage.status != "false_positive"]
    return resolved
