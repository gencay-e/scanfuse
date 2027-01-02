from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: len(SEVERITIES) - i for i, name in enumerate(SEVERITIES)}


def location_label(method: str | None, location: str | None) -> str:
    """Text for a location as shown in reports, e.g. 'POST /account [id parameter]'."""
    return " ".join(part for part in (method, location) if part)


class Host(BaseModel):
    ip: str
    hostname: str | None = None
    os: str | None = None
    port: int | None = None


def host_key(host: Host) -> str | None:
    """How an observation names a host: the IP, or the host name if the IP is not known."""
    ip = (host.ip or "").strip()
    if ip and ip.lower() != "unknown":
        return ip
    return (host.hostname or "").strip() or None


def host_label(host: Host) -> str:
    """Host as one name: 'ip (hostname)', the IP, or the host name if the IP is not known."""
    ip_text = (host.ip or "").strip()
    ip = "" if ip_text.lower() == "unknown" else ip_text
    if ip and host.hostname and host.hostname != ip:
        return f"{ip} ({host.hostname})"
    return ip or host.hostname or ""


class LogicalLocation(BaseModel):
    """A SARIF logical location, such as a function or class, as the tool named it."""
    name: str | None = None
    fully_qualified_name: str | None = None
    decorated_name: str | None = None
    kind: str | None = Field(default=None, description="e.g. 'function', 'type', 'namespace'")


class PhysicalLocation(BaseModel):
    """A place in a file, as a SARIF physicalLocation: the artifact URI and the region in it."""
    uri: str = Field(..., description="URI reference of the file, relative to uri_base_id if that is set.")
    uri_base_id: str | None = Field(default=None, description="SARIF uriBaseId, e.g. 'SRCROOT'.")
    uri_base: str | None = Field(
        default=None, description="The URI that uri_base_id stands for, if the input names it.",
    )
    start_line: int | None = Field(default=None, ge=1)
    start_column: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    end_column: int | None = Field(default=None, ge=1)

    def region(self) -> tuple[int | None, int | None, int | None, int | None] | None:
        """Start line, start column, end line and end column, or None if none of them is known."""
        values = (self.start_line, self.start_column, self.end_line, self.end_column)
        return None if all(value is None for value in values) else values

    def region_text(self) -> str | None:
        """The region for reports, e.g. 'line 5, column 2 to line 5, column 9'. None when it
        says no more than the start line, which the location already names."""
        if self.start_column is None and self.end_line is None and self.end_column is None:
            return None

        def point(line: int | None, column: int | None) -> str:
            return ", ".join(part for part in (
                f"line {line}" if line is not None else "", f"column {column}" if column is not None else "",
            ) if part)

        start, end = point(self.start_line, self.start_column), point(self.end_line, self.end_column)
        return f"{start} to {end}" if start and end else start or end


class Observation(BaseModel):
    """One place where one tool saw a finding: a host, and for web findings a method and location."""
    host: str | None = Field(default=None, description="IP or host name, as in `hosts`. None if the tool names none.")
    method: str | None = Field(default=None, description="HTTP method, upper case.")
    location: str | None = Field(
        default=None,
        description="URL path, with the parameter if the tool names one (e.g. '/search [q parameter]'). Case-sensitive.",
    )
    source_tool: str
    logical_locations: list[LogicalLocation] = Field(
        default_factory=list,
        exclude_if=lambda value: not value,
        description="SARIF logical locations of this place. Left out of exports when empty.",
    )
    physical_location: PhysicalLocation | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="File and region for findings in source code or files. Left out of exports when unknown.",
    )

    @field_validator("host", "location")
    @classmethod
    def _strip(cls, value: str | None) -> str | None:
        # URL paths and parameter names are case-sensitive: only surrounding space is removed.
        return (value or "").strip() or None

    @field_validator("method")
    @classmethod
    def _normalize_method(cls, value: str | None) -> str | None:
        return (value or "").strip().upper() or None

    def place(self, logical: bool = True) -> tuple[str | None, str | None]:
        """Method and location. Without `logical`, the logical names that the SARIF parser adds to
        a file or URL location in brackets ('src/a.py:5 [pkg.func]') are left out."""
        return (self.method, self.location if logical else self.base_location())

    def logical_suffix(self) -> str | None:
        """The ' [name, ...]' part the SARIF parser adds to a location that also has logical
        locations, or None if the location has no such part."""
        names = [name for item in self.logical_locations
                 if (name := item.fully_qualified_name or item.decorated_name or item.name)]
        suffix = f" [{', '.join(names)}]" if names else None
        if suffix and self.location and self.location.endswith(suffix):
            return suffix
        return None

    def base_location(self) -> str | None:
        """The location without the logical names in brackets."""
        suffix = self.logical_suffix()
        return self.location[: -len(suffix)] if suffix and self.location else self.location

    def region(self) -> tuple[int | None, int | None, int | None, int | None] | None:
        return self.physical_location.region() if self.physical_location else None

    def label(self) -> str:
        """Host, method and location as one line, e.g. '10.0.0.1 POST /account', followed by
        the region of a file location, e.g. 'src/demo.py:5 (line 5, column 2 to line 5, column 9)'."""
        location, physical = self.location, self.physical_location
        region = physical.region_text() if physical else None
        if physical and not location:
            location = physical.uri if region or not physical.start_line else f"{physical.uri}:{physical.start_line}"
        text = " ".join(part for part in (self.host, self.method, location) if part)
        return f"{text} ({region})" if text and region else text


class Evidence(BaseModel):
    type: str = Field(..., description="e.g., 'http-request', 'port-scan'")
    data: str = Field(..., description="The raw evidence payload or output")
    code: str | None = Field(default=None, description="Code snippet or source line")
    source: str | None = Field(
        default=None,
        description="Tool that reported this evidence. Set when findings of several tools are merged.",
    )
    hosts: list[str] = Field(
        default_factory=list,
        description="Hosts this evidence belongs to. Set when findings are merged; empty if it cannot be attributed.",
    )
    input_files: list[str] = Field(
        default_factory=list,
        exclude_if=lambda value: not value,
        description="Input files this evidence was read from. Left out of exports when unknown.",
    )


class SourceRecord(BaseModel):
    """What one tool reported for a finding. Kept when findings are merged."""
    source_tool: str
    title: str
    severity: str = Field(..., pattern="^(Critical|High|Medium|Low|Info)$")
    severity_override: str | None = Field(
        default=None, pattern="^(Critical|High|Medium|Low|Info)$", exclude_if=lambda value: value is None,
        description="Severity from a configuration override. Left out without one.",
    )
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    description: str
    remediation: str | None = None
    identifiers: list[str] = Field(default_factory=list)
    port: str | None = None
    hosts: list[Host] | None = None
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    cvss_merge_conflict: bool = False
    input_file: str | None = Field(default=None, exclude_if=lambda value: value is None)


class MergeOrigin(BaseModel):
    """The merged report a value comes from: its tool and input file."""
    source_tool: str
    input_file: str | None = Field(default=None, exclude_if=lambda value: value is None)

    def label(self) -> str:
        return f"{self.source_tool} ({self.input_file})" if self.input_file else self.source_tool


class SeverityOrigin(MergeOrigin):
    value: str = Field(..., pattern="^(Critical|High|Medium|Low|Info)$")


class CvssOrigin(MergeOrigin):
    score: float | None = Field(default=None, ge=0.0, le=10.0)
    vector: str | None = None
    version: Literal["4.0", "3.1", "3.0", "2.0"] | None = Field(
        default=None, description="'4.0', '3.1', '3.0', '2.0', or None if unknown."
    )


class MergeKey(BaseModel):
    """The values of the merge identity that the merged findings share."""
    title: str = Field(..., description="Title as compared: without surrounding space, case folded.")
    identifiers: list[str] = Field(default_factory=list, description="Identifiers without a tool prefix.")
    port: str | None = None
    places: list[str] = Field(default_factory=list, description="(method, location) pairs, e.g. 'GET /login'.")


MERGE_RULE = (
    "same title (ignoring case and surrounding space), same identifiers without a tool prefix "
    "(CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, "
    "and no different ids of the same tool"
)


PACKAGE_MERGE_RULE = "same vulnerability in the same package (--merge-packages)"


class MergeExplanation(BaseModel):
    """Why findings were merged and which merged report each summary value comes from."""
    rule: str = MERGE_RULE
    key: MergeKey
    merged: list[MergeOrigin] = Field(default_factory=list, description="Each merged finding, in input order.")
    severity: SeverityOrigin
    cvss: CvssOrigin | None = None


class Triage(BaseModel):
    """Why a finding that still exists is not counted as open."""
    status: Literal["accepted", "false_positive", "suppressed"] = Field(
        ..., description="'accepted' and 'false_positive' come from the configuration, 'suppressed' from the scan file.",
    )
    reason: str = Field(..., min_length=1)

    def label(self) -> str:
        return {"accepted": "accepted risk", "false_positive": "false positive"}.get(self.status, self.status)


class Finding(BaseModel):
    status: Literal["new", "unchanged", "resolved"] | None = None
    title: str
    severity: str = Field(..., pattern="^(Critical|High|Medium|Low|Info)$")
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    description: str
    remediation: str | None = None
    hosts: list[Host] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    source_tool: str = Field(..., description="e.g., 'nmap', 'nuclei'")
    slug: str | None = None
    identifiers: list[str] = Field(
        default_factory=list,
        description="CVE/GHSA ids and tool ids such as 'nessus-plugin:12345' or 'CWE-89'",
    )
    references: list[str] = Field(default_factory=list, description="http(s) links the scanner gives for this finding")
    port: str | None = Field(default=None, description="e.g. '443/tcp'")
    observations: list[Observation] = Field(
        default_factory=list,
        description="Where each tool saw this finding: host, and for web findings method and location.",
    )
    sources: list[SourceRecord] = Field(
        default_factory=list,
        description="One record per merged finding. Empty if the finding was not merged.",
    )
    tags: list[str] = Field(default_factory=list)
    cvss_merge_conflict: bool = Field(
        default=False,
        description="True when merged findings had incompatible CVSS vectors (different base metrics)",
    )
    input_file: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Input file the finding was read from. Left out for merged findings, see `merge`.",
    )
    merge: MergeExplanation | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Merge rule and the origin of severity and CVSS. Only on merged findings.",
    )
    triage: Triage | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Set on accepted, dismissed and suppressed findings. Left out for open ones.",
    )

    # Set by the Trivy and Grype parsers for a vulnerable package, for --merge-packages. Not exported.
    _package: str | None = PrivateAttr(default=None)
    _package_id: str | None = PrivateAttr(default=None)
    _reported_title: str | None = PrivateAttr(default=None)
    # Set when a configuration override changed the severity.
    _reported_severity: str | None = PrivateAttr(default=None)

    def merge_lines(self, language: str = "en") -> list[str]:
        """The merge explanation as short lines for the detail reports. Empty if not merged."""
        m = self.merge
        if m is None:
            return []
        key = m.key
        if language == "de":
            from scanfuse.i18n import get_strings, localize_merge_rule

            t = get_strings("de")
            matched = [f'Titel "{key.title}"']
            if key.identifiers:
                matched.append("Kennungen " + ", ".join(key.identifiers))
            if key.port:
                matched.append(f"Port {key.port}")
            if key.places:
                matched.append("Stellen " + ", ".join(key.places))
            lines = [
                f"Regel: {localize_merge_rule(m.rule, 'de')}",
                "Abgeglichen über: " + "; ".join(matched),
                "Zusammengeführt aus: " + ", ".join(origin.label() for origin in m.merged),
                f"Schweregrad: {t.severity_label(m.severity.value)} aus {m.severity.label()}",
            ]
            if m.cvss is not None:
                value = " ".join(str(part) for part in (m.cvss.score, m.cvss.vector) if part is not None)
                version = f"v{m.cvss.version}" if m.cvss.version else "unbekannte Version"
                lines.append(f"CVSS: {value} ({version}) aus {m.cvss.label()}")
            for number, ev in enumerate(self.evidence, 1):
                inputs = ", ".join(ev.input_files) or "unbekannt"
                lines.append(f"Beleg {number} ({ev.type}): Quelle: {ev.source or self.source_tool}; Eingabe: {inputs}")
            return lines
        matched = [f'title "{key.title}"']
        if key.identifiers:
            matched.append("identifiers " + ", ".join(key.identifiers))
        if key.port:
            matched.append(f"port {key.port}")
        if key.places:
            matched.append("places " + ", ".join(key.places))
        lines = [
            f"Rule: {m.rule}",
            "Matched on: " + "; ".join(matched),
            "Merged from: " + ", ".join(origin.label() for origin in m.merged),
            f"Severity: {m.severity.value} from {m.severity.label()}",
        ]
        if m.cvss is not None:
            value = " ".join(str(part) for part in (m.cvss.score, m.cvss.vector) if part is not None)
            version = f"v{m.cvss.version}" if m.cvss.version else "unknown version"
            lines.append(f"CVSS: {value} ({version}) from {m.cvss.label()}")
        for number, ev in enumerate(self.evidence, 1):
            inputs = ", ".join(ev.input_files) or "unknown"
            lines.append(f"Evidence {number} ({ev.type}): Source: {ev.source or self.source_tool}; Input: {inputs}")
        return lines

    def evidence_hosts(self, evidence: Evidence) -> list[str]:
        """The hosts an evidence item belongs to, as 'ip (hostname)'. Evidence of a finding with
        one host belongs to that host. Empty if the evidence cannot be attributed to a host."""
        keys = list(evidence.hosts)
        if not keys and len(self.hosts) == 1 and (only := host_key(self.hosts[0])):
            keys = [only]
        labels: dict[str, str] = {}
        for host in self.hosts:
            key = host_key(host)
            if key:
                # Several names on one IP: the IP alone does not say which one it was.
                label = host_label(host)
                labels[key.lower()] = key if labels.get(key.lower(), label) != label else label
        return list(dict.fromkeys(labels.get(key.strip().lower(), key) for key in keys))

    def evidence_origin(self, evidence: Evidence, language: str = "en") -> str:
        """Tool and hosts of an evidence item, e.g. 'Source: nuclei; Hosts: 192.0.2.1 (a.test)'.
        'Hosts: unknown' when the evidence cannot be attributed to a host."""
        hosts = self.evidence_hosts(evidence)
        if language == "de":
            return f"Quelle: {evidence.source or self.source_tool}; Hosts: {', '.join(hosts) if hosts else 'unbekannt'}"
        return f"Source: {evidence.source or self.source_tool}; Hosts: {', '.join(hosts) if hosts else 'unknown'}"

    def places(self, logical: bool = True) -> frozenset[tuple[str | None, str | None]]:
        """The (method, location) pairs of the observations. Part of the merge identity. Without
        `logical`, locations leave out the logical names in brackets (see Observation.place)."""
        return frozenset(o.place(logical) for o in self.observations if o.method or o.location)

    def regions(self, logical: bool = True) -> frozenset[tuple[str | None, str | None, tuple[int | None, ...]]]:
        """The file regions (start and end line and column) of the observations that have a place
        or a file. Part of the merge identity: two hits of a rule on one line in different columns
        differ, and so do two hits in different files that carry only a file location (Trivy
        secrets and misconfigurations)."""
        return frozenset(
            (o.method, o.place(logical)[1] or (o.physical_location.uri if o.physical_location else None), region)
            for o in self.observations
            if (o.method or o.location or o.physical_location) and (region := o.region()) is not None
        )

    def logical_places(self) -> frozenset[tuple[str | None, str | None, str]]:
        """Method, location without logical names, and the logical names, for the observations
        whose location carries logical names in brackets."""
        return frozenset(
            (o.method, o.base_location(), suffix)
            for o in self.observations if (suffix := o.logical_suffix())
        )

    def affected(self) -> list[str]:
        """Affected host, method and location lines as shown in reports. Observations that
        name only a host are not listed: the hosts have their own section."""
        return list(dict.fromkeys(o.label() for o in self.observations
                                  if o.method or o.location or o.physical_location))

    def resolved_context(self) -> str:
        """Short host, port and affected location summary for lists of resolved and triaged findings."""
        places = self.affected()
        hosts = [label for h in self.hosts if (label := host_label(h))]
        non_local = [label for h in self.hosts if h.ip.strip().lower() != "local" and (label := host_label(h))]
        chosen_hosts = list(dict.fromkeys(non_local or ([] if places else hosts)))
        parts: list[str] = []
        if chosen_hosts:
            parts.append(", ".join(chosen_hosts))
        if self.port:
            parts.append(f"port {self.port}")
        if places:
            parts.append(", ".join(places))
        return " | ".join(parts)

    def place_labels(self) -> list[str]:
        """Distinct method and location pairs without the host, e.g. 'POST /account'."""
        return list(dict.fromkeys(
            location_label(o.method, o.location)
            for o in self.observations if o.method or o.location
        ))


class Report(BaseModel):
    title: str
    findings: list[Finding] = Field(default_factory=list)
