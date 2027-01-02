"""Display-only helpers shared by human-readable reporters (Markdown/HTML, PDF, Word)."""

from scanfuse.models import Evidence, Finding, Host, host_key, host_label
from scanfuse.utils import _record

RETEST_LABELS = {
    "new": "New",
    "unchanged": "Unchanged",
    "resolved": "Resolved",
    "uncompared": "Uncompared",
    "triaged": "Accepted / dismissed / suppressed",
}


def _merge_os(existing: str | None, new: str | None) -> str | None:
    if not existing:
        return new
    if not new or new == existing or new in existing.split(" / "):
        return existing
    return f"{existing} / {new}"


def _display_key(finding: Finding) -> tuple[object, ...]:
    return (
        finding.title.strip().casefold(),
        finding.severity,
        finding.port,
        finding.source_tool,
        finding.status,
        frozenset(ident.casefold() for ident in finding.identifiers),
        finding.cvss_score,
        finding.cvss_vector,
        finding.cvss_merge_conflict,
        finding.description,
        finding.remediation,
        (finding.triage.status, finding.triage.reason) if finding.triage else None,
    )


def _merge_for_display(members: list[Finding]) -> Finding:
    base = members[0].model_copy(deep=True)
    hosts: list[Host] = []
    by_ip: dict[str, set[int]] = {}
    by_name: dict[str | None, set[int]] = {}

    def index_host(pos: int) -> None:
        ip = (hosts[pos].ip or "unknown").strip().lower()
        name = (hosts[pos].hostname or "").strip().lower() or None
        if ip != "unknown":
            by_ip.setdefault(ip, set()).add(pos)
        if name or ip == "unknown":
            by_name.setdefault(name, set()).add(pos)

    names_by_ip: dict[str, set[str]] = {}
    for member in members:
        for host in member.hosts:
            if host.hostname:
                names_by_ip.setdefault(host.ip.strip().lower(), set()).add(host.hostname.strip().lower())

    evidence: list[Evidence] = []
    ev_index: dict[tuple[str, str, str | None], Evidence] = {}
    identifiers: list[str] = []
    seen_ident_cf: set[str] = set()
    sources = []
    seen_sources: set[str] = set()

    has_sources = any(member.sources for member in members)
    for member in members:
        for host in member.hosts:
            norm_ip = (host.ip or "unknown").strip().lower()
            norm_hn = (host.hostname or "").strip().lower() or None
            match_pos: int | None = None
            for pos in sorted(by_ip.get(norm_ip, set()) | by_name.get(norm_hn, set())):
                existing = hosts[pos]
                ex_ip = (existing.ip or "unknown").strip().lower()
                ex_hn = (existing.hostname or "").strip().lower() or None
                if (
                    (ex_ip == norm_ip and ex_hn == norm_hn)
                    or (ex_ip != "unknown" and ex_ip == norm_ip and (ex_hn is None or norm_hn is None))
                    or (norm_hn and ex_hn == norm_hn and (ex_ip == "unknown" or norm_ip == "unknown"))
                ):
                    match_pos = pos
                    break
            if match_pos is None:
                hosts.append(host.model_copy())
                index_host(len(hosts) - 1)
            else:
                target = hosts[match_pos]
                if not target.hostname and host.hostname:
                    target.hostname = host.hostname
                if (target.ip or "unknown").strip().lower() == "unknown" and norm_ip != "unknown":
                    target.ip = host.ip
                target.os = _merge_os(target.os, host.os)
                index_host(match_pos)

        only_key = host_key(member.hosts[0]) if len(member.hosts) == 1 else None
        is_shared_ip = bool(only_key and len(names_by_ip.get(only_key.lower(), ())) > 1)
        only_host = host_label(member.hosts[0]) if (only_key and is_shared_ip) else only_key
        for ev in member.evidence:
            if ev.hosts:
                ev_hosts = [
                    only_host if (only_key and only_host and h.strip().lower() == only_key.lower()) else h
                    for h in ev.hosts
                ]
            else:
                ev_hosts = [only_host] if only_host else []
            ev_key = (ev.type, ev.data, ev.code)
            tool = ev.source or member.source_tool
            inputs = list(ev.input_files) or ([member.input_file] if member.input_file else [])
            known = ev_index.get(ev_key)
            if known is None:
                tagged = ev.model_copy(update={"source": tool, "hosts": ev_hosts, "input_files": inputs})
                ev_index[ev_key] = tagged
                evidence.append(tagged)
            else:
                known.input_files = list(dict.fromkeys([*known.input_files, *inputs]))
                tools_seen = [t.strip() for t in (known.source or "").split(",") if t.strip()]
                for part in (p.strip() for p in tool.split(",") if p.strip()):
                    if part not in tools_seen:
                        tools_seen.append(part)
                known.source = ", ".join(tools_seen)
                if ev_hosts and known.hosts:
                    known.hosts = list(dict.fromkeys([*known.hosts, *ev_hosts]))
                elif not ev_hosts:
                    known.hosts = []

        for ident in member.identifiers:
            if ident.casefold() not in seen_ident_cf:
                seen_ident_cf.add(ident.casefold())
                identifiers.append(ident)
        member_sources = member.sources or ([_record(member)] if has_sources else [])
        for src in member_sources:
            key = src.model_dump_json()
            if key not in seen_sources:
                seen_sources.add(key)
                sources.append(src.model_copy(deep=True))

    # Normalize ev.hosts entries when an unknown-IP hostname or single-hostname IP maps to one label.
    norm_label: dict[str, str] = {}
    hn_candidates: dict[str, set[str]] = {}
    ip_candidates: dict[str, set[str]] = {}
    for host in hosts:
        ip_lc = (host.ip or "").strip().lower()
        if ip_lc not in ("", "unknown"):
            label = host_label(host)
            ip_candidates.setdefault(ip_lc, set()).add(label)
            if host.hostname:
                hn_candidates.setdefault(host.hostname.strip().lower(), set()).add(label)
    for mapping in (hn_candidates, ip_candidates):
        for key_name, labels in mapping.items():
            if len(labels) == 1:
                norm_label[key_name] = next(iter(labels))
    for ev in evidence:
        if ev.hosts:
            ev.hosts = list(dict.fromkeys(
                norm_label.get(h.strip().lower(), h) for h in ev.hosts
            ))

    unique_obs = {
        (
            o.host,
            o.method,
            o.location,
            o.source_tool,
            o.physical_location.model_dump_json() if o.physical_location else None,
            tuple(ll.model_dump_json() for ll in o.logical_locations),
        ): o
        for member in members for o in member.observations
    }
    base.hosts = hosts
    base.observations = [o.model_copy() for o in unique_obs.values()]
    base.evidence = evidence
    base.identifiers = identifiers
    base.references = list(dict.fromkeys(url for member in members for url in member.references))
    base.tags = list(dict.fromkeys(tag for member in members for tag in member.tags))
    base.sources = sources
    base.merge = None
    base.input_file = None
    return base


def group_findings_for_display(findings: list[Finding]) -> list[Finding]:
    """Collapse findings that match in every report field, triage included, except locations, hosts, evidence,
    references, or tags. Machine exports and baseline comparison stay ungrouped."""
    groups: dict[tuple[object, ...], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(_display_key(finding), []).append(finding)
    return [members[0] if len(members) == 1 else _merge_for_display(members) for members in groups.values()]


def retest_summary_rows(
    findings: list[Finding],
    resolved: list[Finding],
    triaged: list[Finding],
    *,
    active: bool,
    labels: dict[str, str] | None = None,
) -> list[tuple[str, int]]:
    """Rows for the Retest Overview table when a baseline or retest status is present."""
    if not active:
        return []
    names = labels or RETEST_LABELS
    rows: list[tuple[str, int]] = [
        (names["new"], sum(f.status == "new" for f in findings)),
        (names["unchanged"], sum(f.status == "unchanged" for f in findings)),
        (names["resolved"], len(resolved)),
    ]
    uncompared = sum(f.status is None for f in findings)
    if uncompared:
        rows.append((names["uncompared"], uncompared))
    if triaged:
        rows.append((names["triaged"], len(triaged)))
    return rows


def resolved_summary(
    finding: Finding,
    max_places: int = 3,
    *,
    port_prefix: str = "port",
    locations_template: str = "{count} locations",
) -> str:
    """Short host, port, and location summary for resolved findings; collapses long place lists."""
    places = finding.affected()
    if len(places) <= max_places and port_prefix == "port":
        return finding.resolved_context()
    hosts = [label for h in finding.hosts if (label := host_label(h))]
    non_local = [label for h in finding.hosts if h.ip.strip().lower() != "local" and (label := host_label(h))]
    chosen_hosts = list(dict.fromkeys(non_local or ([] if places else hosts)))
    parts: list[str] = []
    if chosen_hosts:
        parts.append(", ".join(chosen_hosts))
    if finding.port:
        parts.append(f"{port_prefix} {finding.port}")
    if places:
        if len(places) <= max_places:
            parts.append(", ".join(places))
        else:
            parts.append(locations_template.format(count=len(places)))
    return " | ".join(parts)
