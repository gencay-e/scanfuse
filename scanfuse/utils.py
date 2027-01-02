import re
from typing import Literal, cast

from scanfuse.models import (
    PACKAGE_MERGE_RULE,
    CvssOrigin,
    Evidence,
    Finding,
    Host,
    MergeExplanation,
    MergeKey,
    MergeOrigin,
    Observation,
    SeverityOrigin,
    SourceRecord,
    host_key,
    host_label,
    location_label,
)

# Names that must not be used as a file name on Windows, plus the files scanfuse writes itself.
RESERVED_SLUGS = frozenset(
    {"index", "report", "con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

SEVERITY_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Identifiers that name the same weakness in every tool. Only these (together with title and
# port) decide whether two findings are the same. Tool ids like 'nessus-plugin:123' do not.
_GLOBAL_ID = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3})$", re.IGNORECASE)


MAX_SLUG = 100

_CVSS_V3_V4 = re.compile(r"CVSS:(4\.0|3\.[01])/", re.IGNORECASE)
_CVSS_V2 = re.compile(r"\(?(?:CVSS2#)?AV:[LAN]/AC:[HML]/Au:[MSN]/", re.IGNORECASE)
_CVSS_RANK = {"4": 3, "3": 2, "2": 1}


def cvss_version(vector: str | None) -> Literal["4.0", "3.1", "3.0", "2.0"] | None:
    """CVSS version of a vector: '4.0', '3.1', '3.0' or '2.0', or None when it cannot be told.
    v3 and v4 vectors start with 'CVSS:3.x/' or 'CVSS:4.0/'; v2 vectors have no version prefix
    (sometimes 'CVSS2#') and use the 'Au:' metric."""
    text = (vector or "").strip()
    match = _CVSS_V3_V4.match(text)
    if match:
        return cast(Literal["4.0", "3.1", "3.0"], match.group(1))
    return "2.0" if _CVSS_V2.match(text) else None


def cvss_rank(vector: str | None) -> int:
    """v4.0 > v3 > v2 > unknown version (including a score without a vector)."""
    version = cvss_version(vector)
    return _CVSS_RANK[version[0]] if version else 0


def has_surrogates(value: object) -> bool:
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return False
        except UnicodeEncodeError:
            return True
    if isinstance(value, dict):
        return any(has_surrogates(k) or has_surrogates(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(has_surrogates(item) for item in value)
    return False

def slugify(text: str) -> str:
    """
    Convert text to a safe, lower-cased filename slug.
    Example: 'SQL Injection (Time-based)' -> 'sql-injection-time-based'
    """
    text = text.lower()
    text = re.sub(r'[^a-z0-9]+', '-', text)
    result = text[:MAX_SLUG].strip('-')
    return result if result else "unknown-finding"


def unique_slug(title: str, seen: set[str], counters: dict[str, int] | None = None) -> str:
    """Return a slug that is not in `seen` and is not a reserved file name. Adds it to `seen`.
    `counters` remembers the last number per name, so that thousands of equal titles stay fast."""
    base = slugify(title)
    slug = base
    counter = (counters or {}).get(base, 1)
    while slug in seen or slug in RESERVED_SLUGS:
        # Cut the base so that the suffix still fits into the 100 characters.
        suffix = f"-{counter}"
        slug = base[: MAX_SLUG - len(suffix)].strip("-") + suffix
        counter += 1
    if counters is not None:
        counters[base] = counter
    seen.add(slug)
    return slug


def _global_ids(f: Finding) -> frozenset[str]:
    return frozenset(i.upper() for i in f.identifiers if _GLOBAL_ID.match(i))


def _local_ids(f: Finding | SourceRecord) -> dict[str, frozenset[str]]:
    """Tool specific ids grouped by prefix, e.g. {'nessus-plugin': {'12345'}}."""
    grouped: dict[str, set[str]] = {}
    for ident in f.identifiers:
        if ":" in ident:
            prefix, _, value = ident.partition(":")
            grouped.setdefault(prefix, set()).add(value)
    return {k: frozenset(v) for k, v in grouped.items()}


def _nonlocal_ids(f: Finding) -> frozenset[str]:
    return frozenset(i.casefold() for i in f.identifiers if ":" not in i)


_Place = frozenset[tuple[str | None, str | None]]
_Regions = frozenset[tuple[str | None, str | None, tuple[int | None, ...]]]
_Identity = tuple[str, frozenset[str], frozenset[str], str | None, _Place, _Regions]


_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _package_vulnerability(f: Finding) -> str | None:
    """The id in the title `<id> in <package>` that --merge-packages gives, or None."""
    if f._package_id:
        return f._package_id
    tools = {tool.strip().lower() for tool in f.source_tool.split(",") if tool.strip()}
    if f._package is None and (not tools or not tools <= {"trivy", "grype"}):
        return None
    first, _, rest = f.title.partition(" in ")
    return first if rest and first.casefold() in {ident.casefold() for ident in f.identifiers} else None


def name_by_package(findings: list[Finding]) -> list[Finding]:
    """For --merge-packages: give Trivy and Grype package findings the title `<id> in <package>`,
    with the CVE as the id if the finding has exactly one, else the id the scanner gave."""
    result = []
    for finding in findings:
        if finding._package and finding.identifiers and not finding._package_id:
            cves = [i for i in finding.identifiers if _CVE.fullmatch(i)]
            title = f"{cves[0] if len(cves) == 1 else finding.identifiers[0]} in {finding._package}"
            if title != finding.title:
                reported = finding._reported_title or finding.title
                finding = finding.model_copy(update={"title": title})
                finding._reported_title = reported
        result.append(finding)
    return result


def _identity(f: Finding, regions: bool = True, logical: bool = True, packages: bool = False) -> _Identity:
    """The merge identity. Without `regions`, line and column ranges of file locations are left
    out; without `logical`, the SARIF logical names in brackets after a location are. The
    baseline comparison uses this for reports that recorded neither. With `packages`, the title
    alone identifies a package finding: the tools give different further ids (GHSA, CWE)."""
    if packages and _package_vulnerability(f):
        return (f.title.strip().casefold(), frozenset(), frozenset(), f.port, f.places(logical), frozenset())
    return (f.title.strip().casefold(), _global_ids(f), _nonlocal_ids(f), f.port, f.places(logical),
            f.regions(logical) if regions else frozenset())


def with_host_observations(f: Finding) -> Finding:
    """Give every host that has no observation one without method and location, so that each
    host of a finding is also named by an observation. Returns `f` itself if nothing is missing."""
    named = {o.host for o in f.observations}
    missing = [key for h in f.hosts if (key := host_key(h)) and key not in named]
    if not missing:
        return f
    extra = [Observation(host=key, source_tool=f.source_tool) for key in dict.fromkeys(missing)]
    return f.model_copy(update={"observations": [*f.observations, *extra]})


def mark_input(findings: list[Finding], input_file: str) -> list[Finding]:
    """Record the input file a finding and its evidence were read from (in place)."""
    for finding in findings:
        if finding.input_file is None and not finding.sources and finding.merge is None:
            finding.input_file = input_file
        for ev in finding.evidence:
            if not ev.input_files:
                ev.input_files = [input_file]
    return findings


_LocalIdSignature = tuple[tuple[str, tuple[str, ...]], ...]
_SourceIds = dict[str, frozenset[_LocalIdSignature]]


def _explicit_tool_ids(f: Finding) -> _SourceIds:
    """Keep every distinct local ID group reported by each source tool."""
    if not f.sources and "," in f.source_tool:
        return {}
    grouped: dict[str, set[_LocalIdSignature]] = {}
    records: list[Finding | SourceRecord] = list(f.sources) if f.sources else [f]
    for rec in records:
        signature = tuple(sorted((prefix, tuple(sorted(values))) for prefix, values in _local_ids(rec).items()))
        grouped.setdefault(rec.source_tool, set()).add(signature)
    return {tool: frozenset(signatures) for tool, signatures in grouped.items()}


def _compatible(group_ids: _SourceIds, f: Finding) -> bool:
    """Two findings of the same tool with different tool ids are different findings."""
    source_ids = _explicit_tool_ids(f)
    return all(source_ids[tool] == group_ids[tool] for tool in source_ids.keys() & group_ids.keys())


def _record(f: Finding) -> SourceRecord:
    return SourceRecord(
        source_tool=f.source_tool, title=f._reported_title or f.title, severity=f._reported_severity or f.severity,
        severity_override=f.severity if f._reported_severity else None,
        cvss_score=f.cvss_score, cvss_vector=f.cvss_vector, description=f.description,
        remediation=f.remediation, identifiers=list(f.identifiers), port=f.port,
        hosts=[h.model_copy() for h in f.hosts], references=list(f.references),
        tags=list(f.tags), cvss_merge_conflict=f.cvss_merge_conflict, input_file=f.input_file,
    )


def from_source(record: SourceRecord) -> Finding:
    """The finding that a source record was made of, without its evidence and observations."""
    finding = Finding.model_validate(record.model_dump())
    if record.severity_override:
        finding._reported_severity, finding.severity = finding.severity, record.severity_override
    return finding


def _merge_os(existing: str | None, new: str | None) -> str | None:
    if not existing:
        return new
    if not new or new == existing or new in existing.split(" / "):
        return existing
    return f"{existing} / {new}"


def deduplicate_findings(findings: list[Finding], packages: bool = False) -> list[Finding]:
    """
    Merge findings that are the same finding reported more than once.

    Two findings are the same if their titles are equal (ignoring case and surrounding space),
    they carry the same CVE/GHSA ids, they have the same port, they have the same HTTP method
    and location (URL path and parameter, compared exactly because both are case-sensitive;
    only if the tool gives them), and they do not carry different ids of the same tool.
    Findings without a location only merge with findings without a location, and the same holds
    for the method. Similar but not equal titles are never merged. The same title on different
    hosts is merged, and so are the instances of one scanner alert. The same title at different
    locations or with different methods is not.

    A merged finding keeps every host and every piece of evidence. Evidence is tagged with the
    tool that reported it. The description, remediation, severity and CVSS data of every
    original finding stay available in `sources`. The input objects are not modified. The order
    follows the first occurrence of each finding.

    With `packages` (--merge-packages), Trivy and Grype findings for the same vulnerability in the
    same package are the same finding, whatever title and further ids the tools give.
    """
    if packages:
        findings = _unify_package_titles(name_by_package(findings))
    # Group allocation must not depend on which tool's finding happened to arrive first:
    # a finding from a second tool can otherwise join either of two same-tool id groups.
    buckets: dict[_Identity, list[tuple[int, Finding]]] = {}
    for index, finding in enumerate(findings):
        f = with_host_observations(finding)
        buckets.setdefault(_identity(f, packages=packages), []).append((index, f))

    groups: list[tuple[int, Finding, list[Finding]]] = []
    for bucket in buckets.values():
        ordered = sorted(
            bucket,
            key=lambda item: (
                item[1].source_tool,
                tuple(sorted((tool, tuple(sorted(ids))) for tool, ids in _local_ids(item[1]).items())),
                tuple(sorted((tool, tuple(sorted(ids))) for tool, ids in _explicit_tool_ids(item[1]).items())),
            ),
        )
        compatible_groups: list[list] = []
        for index, f in ordered:
            target = next((group for group in compatible_groups if _compatible(group[2], f)), None)
            if target is None:
                compatible_groups.append([index, f, _explicit_tool_ids(f), [(index, f)]])
            else:
                target[0] = min(target[0], index)
                target[3].append((index, f))
                target[2].update(_explicit_tool_ids(f))
        for first_index, _first, _ids, indexed_originals in compatible_groups:
            originals = [f for _index, f in sorted(indexed_originals, key=lambda item: item[0])]
            merged = originals[0] if len(originals) == 1 else _merge_group(originals)
            groups.append((first_index, merged, originals))

    groups.sort(key=lambda group: group[0])
    if packages:
        return [_explain_package(finding, originals) for _index, finding, originals in groups]
    return [finding for _index, finding, _originals in groups]


def _unify_package_titles(findings: list[Finding]) -> list[Finding]:
    """Unify Trivy/Grype package findings in the same package, port and places when they share a
    global ID, agree on same-tool local IDs, and describe at most one CVE."""
    by_bucket: dict[tuple[str, str | None, _Place], list[int]] = {}
    for index, finding in enumerate(findings):
        if _package_vulnerability(finding):
            pkg = (finding._package or finding.title.partition(" in ")[2]).strip().casefold()
            if pkg:
                by_bucket.setdefault((pkg, finding.port, finding.places(logical=True)), []).append(index)

    result = list(findings)
    for indices in by_bucket.values():
        if len(indices) < 2:
            continue
        parent = {i: i for i in indices}

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        owner: dict[str, int] = {}
        for i in indices:
            for gid in _global_ids(result[i]):
                if gid in owner:
                    ra, rb = find(i), find(owner[gid])
                    if ra != rb:
                        parent[ra] = rb
                else:
                    owner[gid] = i

        components: dict[int, list[int]] = {}
        for i in indices:
            components.setdefault(find(i), []).append(i)
        for members in components.values():
            titles = {result[i].title for i in members}
            if len(titles) < 2:
                continue
            cves = sorted({ident.upper() for i in members for ident in result[i].identifiers if _CVE.fullmatch(ident)})
            if len(cves) > 1:
                continue
            comp_ids: _SourceIds = {}
            compatible = True
            for i in members:
                if not _compatible(comp_ids, result[i]):
                    compatible = False
                    break
                comp_ids.update(_explicit_tool_ids(result[i]))
            if not compatible:
                continue
            pkg_display = min(
                (result[i]._package or result[i].title.partition(" in ")[2] for i in members),
                key=lambda name: (name.casefold(), name),
            )
            if len(cves) == 1:
                canonical = f"{cves[0]} in {pkg_display}"
            else:
                canonical = min(titles, key=lambda t: (t.casefold(), t))
            canonical_id = canonical.partition(" in ")[0]
            for i in members:
                f = result[i]
                if f.title != canonical:
                    reported = f._reported_title or f.title
                    updated = f.model_copy(update={"title": canonical})
                    updated._reported_title = reported
                    updated._package_id = canonical_id
                    result[i] = updated
                elif not f._package_id:
                    updated = f.model_copy()
                    updated._package_id = canonical_id
                    result[i] = updated
    return result


def _explain_package(finding: Finding, originals: list[Finding]) -> Finding:
    """Keep what the common title of a package finding would hide."""
    vulnerability = _package_vulnerability(finding)
    if vulnerability is None:
        return finding
    if finding.merge is not None:
        finding.merge.rule = PACKAGE_MERGE_RULE
        finding.merge.key.identifiers = [vulnerability]
        # Grype often has no text for a distribution package; the longest one says most.
        finding.description = max((f.description for f in originals), key=lambda text: (len(text), text))
    elif finding._reported_title and finding._reported_title not in finding.description:
        text = f"{finding._reported_title}\n\n{finding.description}".strip()
        finding = finding.model_copy(update={"description": text})
    return finding


def _distinct_fixes(texts: dict[str, None]) -> list[str]:
    """The texts without lines that another text of several lines already has."""
    in_blocks = {line for text in texts if "\n" in text for line in text.split("\n")}
    return [text for text in texts if "\n" in text or text not in in_blocks]


def _merge_group(originals: list[Finding]) -> Finding:
    base = originals[0].model_copy(deep=True)

    unique_sources = []
    seen_sources = set()
    for f in originals:
        for rec in f.sources or [_record(f)]:
            s_key = rec.model_dump_json()
            if s_key not in seen_sources:
                seen_sources.add(s_key)
                unique_sources.append(rec.model_copy(deep=True))
    base.sources = unique_sources
    base.tags = list(dict.fromkeys(tag for f in originals for tag in f.tags))
    base.cvss_merge_conflict = any(f.cvss_merge_conflict for f in originals)

    tools: list[str] = []
    for f in originals:
        for tool in f.source_tool.split(","):
            tool = tool.strip()
            if tool and tool not in tools:
                tools.append(tool)
    base.source_tool = ", ".join(tools)

    # Virtual hosts: several names on one IP. Evidence then needs the name too.
    names_by_ip: dict[str, set[str]] = {}
    for f in originals:
        for host in f.hosts:
            if host.hostname:
                names_by_ip.setdefault(host.ip.strip().lower(), set()).add(host.hostname.strip().lower())

    base.hosts = []
    # Positions in base.hosts by IP and by host name; only these can be the same host.
    by_ip: dict[str, set[int]] = {}
    by_name: dict[str | None, set[int]] = {}

    def index_host(position: int) -> None:
        ip = (base.hosts[position].ip or "unknown").strip().lower()
        name = (base.hosts[position].hostname or "").strip().lower() or None
        if ip != "unknown":
            by_ip.setdefault(ip, set()).add(position)
        if name or ip == "unknown":
            by_name.setdefault(name, set()).add(position)

    evidence_index: dict[tuple[str, str, str | None], Evidence] = {}
    base.evidence = []
    identifiers: list[str] = []

    for f in originals:
        for host in f.hosts:
            norm_ip = (host.ip or "unknown").strip().lower()
            norm_hn = (host.hostname or "").strip().lower() or None

            match: Host | None = None
            for position in sorted(by_ip.get(norm_ip, set()) | by_name.get(norm_hn, set())):
                existing = base.hosts[position]
                ex_ip = (existing.ip or "unknown").strip().lower()
                ex_hn = (existing.hostname or "").strip().lower() or None

                # 1. Exact match on both IP and hostname
                if ex_ip == norm_ip and ex_hn == norm_hn:
                    match = existing
                    break

                # 2. Same IP, one has no hostname and the other has one -> enrich hostname
                if ex_ip != "unknown" and ex_ip == norm_ip and (ex_hn is None or norm_hn is None):
                    match = existing
                    break

                # 3. Same hostname, one has unknown IP and the other has known IP -> enrich IP
                if norm_hn and ex_hn == norm_hn and (ex_ip == "unknown" or norm_ip == "unknown"):
                    match = existing
                    break

            if match is None:
                copy = host.model_copy()
                base.hosts.append(copy)
                index_host(len(base.hosts) - 1)
            else:
                if not match.hostname and host.hostname:
                    match.hostname = host.hostname
                if (match.ip or "unknown").strip().lower() == "unknown" and norm_ip != "unknown":
                    match.ip = host.ip
                index_host(position)
                match.os = _merge_os(match.os, host.os)
        only_key = host_key(f.hosts[0]) if len(f.hosts) == 1 else None
        only_host = only_key
        if only_key and len(names_by_ip.get(only_key.lower(), ())) > 1:
            only_host = host_label(f.hosts[0])
        for ev in f.evidence:
            # Evidence of a finding with one host belongs to that host. This is what lets
            # --host drop the evidence of other hosts after a merge.
            if ev.hosts:
                ev_hosts = [
                    only_host if (only_key and only_host and h.strip().lower() == only_key.lower()) else h
                    for h in ev.hosts
                ]
            else:
                ev_hosts = [only_host] if only_host else []
            known_ev = evidence_index.get((ev.type, ev.data, ev.code))
            tool = ev.source or f.source_tool
            inputs = ev.input_files or ([f.input_file] if f.input_file else [])
            if known_ev is None:
                tagged = ev.model_copy(update={"source": tool, "hosts": list(ev_hosts), "input_files": list(inputs)})
                evidence_index[(ev.type, ev.data, ev.code)] = tagged
                base.evidence.append(tagged)
            else:
                known_ev.input_files = list(dict.fromkeys([*known_ev.input_files, *inputs]))
                # Same evidence from another tool or host: keep one copy and list every tool and host.
                tools_seen = [t.strip() for t in (known_ev.source or "").split(",") if t.strip()]
                for part in (p.strip() for p in tool.split(",") if p.strip()):
                    if part not in tools_seen:
                        tools_seen.append(part)
                known_ev.source = ", ".join(tools_seen)
                if ev_hosts and known_ev.hosts:
                    known_ev.hosts = list(dict.fromkeys([*known_ev.hosts, *ev_hosts]))
                elif not ev_hosts:
                    # One copy cannot be attributed to a host, so the merged copy cannot either.
                    known_ev.hosts = []
        for ident in f.identifiers:
            if ident not in identifiers:
                identifiers.append(ident)
    base.identifiers = identifiers
    unique_obs = {
        (o.host, o.method, o.location, o.source_tool,
         o.physical_location.model_dump_json() if o.physical_location else None,
         tuple(ll.model_dump_json() for ll in o.logical_locations)): o
        for f in originals for o in f.observations
    }
    base.observations = [o.model_copy() for o in unique_obs.values()]
    base.references = list(dict.fromkeys(url for f in originals for url in f.references))

    # Summary values: highest severity, highest CVSS score with its own vector. Ties are broken
    # in a stable order that ends with the input file, so the origin named in `merge` does not
    # depend on the order of the input files or records.
    summary_order = sorted(originals, key=lambda f: (
        f.source_tool, f.description, f.remediation or "", f.cvss_vector or "", f.input_file or "",
    ))
    severity_from = max(summary_order, key=lambda f: SEVERITY_ORDER.get(f.severity, 0))
    base.severity = severity_from.severity
    cvss_from: Finding | None = None
    # The newest CVSS version wins (v4.0 > v3 > v2 > unknown), then the highest score. Score and
    # vector always come from the same finding.
    scored = [f for f in summary_order if f.cvss_score is not None]
    if scored:
        def precedence(f: Finding) -> tuple[int, float]:
            return cvss_rank(f.cvss_vector), f.cvss_score or 0.0

        top = max(precedence(f) for f in scored)
        best = next((f for f in scored if precedence(f) == top and f.cvss_vector),
                    next(f for f in scored if precedence(f) == top))
        base.cvss_score = best.cvss_score
        base.cvss_vector = best.cvss_vector
        cvss_from = best
    else:
        base.cvss_score = None
        with_vector = [f for f in summary_order if f.cvss_vector]
        cvss_from = max(with_vector, key=lambda f: cvss_rank(f.cvss_vector)) if with_vector else None
        base.cvss_vector = cvss_from.cvss_vector if cvss_from else None

    # Mark CVSS vector conflict if merged findings had different base metrics.
    _CVSS_BASE_KEYS = frozenset({
        'AV', 'AC', 'AT', 'PR', 'UI', 'AU', 'S', 'C', 'I', 'A', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA',
    })

    def _cvss_base_metrics(vec: str | None) -> frozenset[tuple[str, str]]:
        if not vec:
            return frozenset()
        cleaned = re.sub(r"(?i)^CVSS2#", "", vec.strip().strip("()"))
        metrics = set()
        for part in cleaned.split("/"):
            if ":" in part:
                key, value = part.split(":", 1)
                norm_key = key.strip().upper()
                if norm_key in _CVSS_BASE_KEYS:
                    metrics.add((norm_key, value.strip().upper()))
        return frozenset(metrics)

    vectors = [f.cvss_vector for f in originals if f.cvss_vector]
    if len(vectors) > 1:
        base_metrics_sets = [_cvss_base_metrics(v) for v in vectors]
        if len(set(base_metrics_sets)) > 1:
            base.cvss_merge_conflict = True

    # Stable summary selection; every original text stays in `sources`.
    base.description = next((f.description for f in summary_order if f.description), base.description)
    fixes: dict[str, dict[str, None]] = {}
    # From the original reports, so that merging in several steps gives the same text.
    reports = [record for f in summary_order for record in f.sources or [_record(f)]]
    for record in sorted(reports, key=lambda r: (r.source_tool, r.description, r.remediation or "")):
        if text := (record.remediation or "").replace("\r\n", "\n").replace("\r", "\n").strip():
            fixes.setdefault(record.source_tool, {})[text] = None
    # One tool can name a fix for each package: the tool with the most fixes gives the text. The
    # advice of the other tools stays in `sources`.
    chosen = max(map(_distinct_fixes, fixes.values()), key=len, default=[])
    base.remediation = ("\n\n" if any("\n\n" in text for text in chosen) else "\n").join(chosen) or None
    base.input_file = None
    base.merge = _explanation(base, unique_sources, severity_from, cvss_from)
    return base


def _origin(f: Finding) -> MergeOrigin:
    return MergeOrigin(source_tool=f.source_tool, input_file=f.input_file)


def _explanation(merged: Finding, sources: list[SourceRecord], severity_from: Finding,
                 cvss_from: Finding | None) -> MergeExplanation:
    """Name the merge identity and the merged report that severity and CVSS come from. A value
    taken from a finding that was itself merged keeps the origin that finding recorded."""
    if severity_from._reported_severity is not None:
        severity = SeverityOrigin(value=severity_from.severity, source_tool="configuration override")
    elif severity_from.merge is not None and severity_from.merge.severity.value == severity_from.severity:
        severity = severity_from.merge.severity
    else:
        severity = SeverityOrigin(value=severity_from.severity, **_origin(severity_from).model_dump())
    cvss = None
    if cvss_from is not None:
        earlier = cvss_from.merge.cvss if cvss_from.merge is not None else None
        if earlier is not None and (earlier.score, earlier.vector) == (cvss_from.cvss_score, cvss_from.cvss_vector):
            cvss = earlier
        else:
            cvss = CvssOrigin(score=cvss_from.cvss_score, vector=cvss_from.cvss_vector,
                              version=cvss_version(cvss_from.cvss_vector), **_origin(cvss_from).model_dump())
    identifiers: dict[str, str] = {}
    for ident in merged.identifiers:
        if ":" not in ident:
            identifiers.setdefault(ident.casefold(), ident)
    key = MergeKey(
        title=merged.title.strip().casefold(),
        identifiers=sorted(identifiers.values(), key=str.casefold),
        port=merged.port,
        places=sorted(location_label(method, location) for method, location in merged.places()),
    )
    return MergeExplanation(
        key=key,
        merged=[MergeOrigin(source_tool=rec.source_tool, input_file=rec.input_file) for rec in sources],
        severity=severity.model_copy(), cvss=cvss.model_copy() if cvss else None,
    )
