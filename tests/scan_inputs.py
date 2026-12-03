"""Hypothesis strategies that write small, valid raw scanner files for all 11 input formats.

The layout of each format follows the real samples in tests/fixtures/public/ (Nmap, Nessus,
ZAP, Burp, Trivy) and tests/fixtures/public/extended/ (Nuclei, SARIF, Semgrep, Grype, Nikto
JSON/XML/CSV, testssl.sh flat and pretty JSON). The strategies draw small pools of targets
(IPv4 address and host name), issues (tool id, title, severity, CVE, CVSS), ports and paths
and combine them into records, so that duplicates and merges across files happen often.

Every property of a file that is not part of a record (the host of a Nessus ReportHost, the
artifact of a Trivy report, ...) is derived from the target or from the file, never from the
first record, so that reordering records changes only the order in the raw file.

Also holds the CLI helper and the normalization that the metamorphic suites share.
"""

from __future__ import annotations

import csv
import io
import json
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from hypothesis import settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from scanfuse.cli import app

FORMATS = ("nmap", "nuclei", "zap", "burp", "nessus", "trivy", "sarif", "semgrep", "grype", "nikto", "testssl")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SUFFIX = {
    "nmap": ".xml", "nuclei": ".jsonl", "zap": ".xml", "burp": ".xml", "nessus": ".nessus",
    "trivy": ".json", "sarif": ".sarif", "semgrep": ".json", "grype": ".json", "nikto": ".txt",
    "testssl": ".json",
}
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

# The suites run few examples by default (each one runs the CLI several times). Set
# SCANFUSE_METAMORPHIC_EXAMPLES to run more, e.g. 200 for a long local run.
EXAMPLES = int(os.environ.get("SCANFUSE_METAMORPHIC_EXAMPLES", "0"))


def examples(default: int) -> settings:
    return settings(max_examples=EXAMPLES or default, deadline=None)


@dataclass(frozen=True)
class Target:
    ip: str
    hostname: str
    flag: bool  # per target choice of shape, e.g. ZAP site named by IP, Nessus host-fqdn tag


@dataclass(frozen=True)
class Issue:
    ident: int
    title: str
    severity: str
    cve: str | None
    cvss: float | None


@dataclass(frozen=True)
class Record:
    issue: Issue
    target: Target
    port: int
    word: str  # URL path segment or file name
    line: int
    column: int
    method: str
    variant: bool  # per record choice of shape, e.g. Nuclei web or network template


@dataclass(frozen=True)
class ScanFile:
    fmt: str
    style: int  # Nikto: JSON, XML or CSV; testssl.sh: flat or pretty; SARIF/Semgrep: columns
    artifact: Target  # Trivy and Grype: the scanned image
    records: tuple[Record, ...]

    def with_records(self, records: tuple[Record, ...] | list[Record]) -> ScanFile:
        return replace(self, records=tuple(records))


# Titles: letters (also non-ASCII), digits and punctuation that the formats must escape
# (&, <, >, quotes, ;, comma). No backslash (Nikto CSV escape character), no braces (SARIF
# message placeholders) and no square brackets (location suffixes).
_ALPHABET = "abcXYZ019 äöüßéÅЖ漢-_.:()/&<>'\";,#*+=@!?%"
titles = st.text(alphabet=_ALPHABET, min_size=1, max_size=20).map(str.strip).filter(bool)
hostnames = st.from_regex(r"[a-z][a-z0-9]{0,6}(\.[a-z][a-z0-9]{0,6}){0,2}\.(test|example)", fullmatch=True)
ipv4 = st.ip_addresses(v=4).map(str)
targets = st.lists(
    st.builds(Target, ip=ipv4, hostname=hostnames, flag=st.booleans()),
    min_size=1, max_size=3, unique_by=(lambda t: t.ip, lambda t: t.hostname),
)
issues = st.lists(
    st.builds(
        Issue,
        ident=st.integers(1, 99999),
        title=titles,
        severity=st.sampled_from(SEVERITIES),
        cve=st.one_of(st.none(), st.integers(1000, 99999).map(lambda n: f"CVE-2024-{n}")),
        cvss=st.one_of(st.none(), st.integers(0, 100).map(lambda n: n / 10)),
    ),
    min_size=1, max_size=3, unique_by=lambda i: i.ident,
)
words = st.lists(st.from_regex(r"[a-z][a-z0-9]{0,6}", fullmatch=True), min_size=1, max_size=2, unique=True)
ports = st.lists(st.integers(1, 65535), min_size=1, max_size=2, unique=True)


@st.composite
def scan_files(draw: st.DrawFn, formats: tuple[str, ...], both: bool = False,
               max_files: int = 3, max_records: int = 5) -> list[ScanFile]:
    """One to `max_files` files of the given formats that share pools of targets, issues,
    ports and paths. With `both`, every record names its host by IP and host name."""
    pool_targets = draw(targets)
    pool_issues = draw(issues)
    pool_ports = draw(ports)
    pool_words = draw(words)
    record = st.builds(
        Record,
        issue=st.sampled_from(pool_issues),
        target=st.sampled_from(pool_targets),
        port=st.sampled_from(pool_ports),
        word=st.sampled_from(pool_words),
        line=st.integers(1, 3),
        column=st.integers(1, 3),
        method=st.sampled_from(("GET", "POST")),
        variant=st.just(True) if both else st.booleans(),
    )
    count = draw(st.integers(1, max_files))
    return [
        ScanFile(
            fmt=draw(st.sampled_from(formats)),
            style=draw(st.integers(0, 2)),
            artifact=draw(st.sampled_from(pool_targets)),
            records=tuple(draw(st.lists(record, min_size=1, max_size=max_records))),
        )
        for _ in range(count)
    ]


# ------------------------------------------------------------------ renderers


def _groups(records: tuple[Record, ...], key: Any) -> dict[Any, list[Record]]:
    """Records grouped by `key`, groups in order of their first record."""
    grouped: dict[Any, list[Record]] = {}
    for rec in records:
        grouped.setdefault(key(rec), []).append(rec)
    return grouped


def _t(value: object) -> str:
    return escape(str(value))


def _a(value: object) -> str:
    return quoteattr(str(value))


def _nmap(f: ScanFile) -> str:
    hosts = []
    for target, recs in _groups(f.records, lambda r: r.target).items():
        ports = "".join(
            f'<port protocol="tcp" portid="{r.port}"><state state="open" reason="syn-ack" reason_ttl="64"/>'
            f'<service name={_a(f"svc{r.issue.ident}")} product={_a(r.issue.title)} version="1.{r.line}" method="probed" conf="10">'
            f"<cpe>cpe:/a:vendor:p{r.issue.ident}:1.{r.line}</cpe></service></port>"
            for r in recs
        )
        hosts.append(
            '<host starttime="1" endtime="2"><status state="up" reason="syn-ack" reason_ttl="0"/>'
            f'<address addr="{target.ip}" addrtype="ipv4"/>'
            f'<hostnames><hostname name="{target.hostname}" type="user"/></hostnames>'
            f"<ports>{ports}</ports></host>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<nmaprun scanner="nmap" args="nmap -sV" start="1" version="7.94" xmloutputversion="1.05">'
        '<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>'
        + "".join(hosts)
        + '<runstats><finished time="2" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>\n'
    )


_NESSUS_SEVERITY = {"Info": "0", "Low": "1", "Medium": "2", "High": "3", "Critical": "4"}


def _nessus(f: ScanFile) -> str:
    hosts = []
    for target, recs in _groups(f.records, lambda r: r.target).items():
        # flag: ReportHost named by IP with a host-fqdn tag; otherwise named by the host name
        # with only host-ip (the S11 fallback).
        name = target.ip if target.flag else target.hostname
        fqdn = f'<tag name="host-fqdn">{target.hostname}</tag>' if target.flag else ""
        items = "".join(
            f'<ReportItem port="{r.port}" svc_name="www" protocol="tcp" severity="{_NESSUS_SEVERITY[r.issue.severity]}" '
            f'pluginID="{r.issue.ident}" pluginName={_a(r.issue.title)} pluginFamily="General">'
            f"<description>{_t(r.issue.title)} description</description>"
            f"<solution>Fix {_t(r.issue.title)}</solution><synopsis>Synopsis {r.issue.ident}</synopsis>"
            + (f"<cvss_base_score>{r.issue.cvss}</cvss_base_score>" if r.issue.cvss is not None else "")
            + (f"<cve>{r.issue.cve}</cve>" if r.issue.cve else "")
            + f"<plugin_output>/{r.word} line {r.line}</plugin_output></ReportItem>"
            for r in recs
        )
        hosts.append(
            f'<ReportHost name="{name}"><HostProperties><tag name="host-ip">{target.ip}</tag>{fqdn}'
            f"</HostProperties>{items}</ReportHost>"
        )
    return (
        '<?xml version="1.0" ?>\n<NessusClientData_v2><Policy><policyName>Scan</policyName></Policy>'
        f'<Report name="scan">{"".join(hosts)}</Report></NessusClientData_v2>\n'
    )


def _nuclei(f: ScanFile) -> str:
    lines = []
    for r in f.records:
        info: dict[str, Any] = {
            "name": r.issue.title, "author": ["scanfuse"], "severity": r.issue.severity.lower(),
            "description": f"{r.issue.title} description", "reference": [f"https://ref.example/{r.issue.ident}"],
            "classification": {
                "cve-id": [r.issue.cve] if r.issue.cve else None, "cwe-id": [f"CWE-{r.issue.ident % 900 + 1}"],
                **({"cvss-score": r.issue.cvss, "cvss-metrics": VECTOR} if r.issue.cvss is not None else {}),
            },
        }
        if r.variant:  # web template: URL with the host name, ip field with the address
            base = f"https://{r.target.hostname}:{r.port}"
            entry = {"template-id": f"tpl-{r.issue.ident}", "info": info, "type": "http", "host": base,
                     "matched-at": f"{base}/{r.word}", "ip": r.target.ip, "timestamp": "2024-01-01T00:00:00Z"}
        else:  # network template: ip:port only
            entry = {"template-id": f"tpl-{r.issue.ident}", "info": info, "type": "tcp",
                     "host": f"{r.target.ip}:{r.port}", "matched-at": f"{r.target.ip}:{r.port}", "ip": r.target.ip,
                     "port": str(r.port), "timestamp": "2024-01-01T00:00:00Z"}
        lines.append(json.dumps(entry))
    return "\n".join(lines) + "\n"


_ZAP_RISK = {"Info": "0", "Low": "1", "Medium": "2", "High": "3", "Critical": "3"}


def _zap(f: ScanFile) -> str:
    sites = []
    for (target, port), recs in _groups(f.records, lambda r: (r.target, r.port)).items():
        host = target.ip if target.flag else target.hostname
        alerts = "".join(
            f"<alertitem><pluginid>{r.issue.ident}</pluginid><alertRef>{r.issue.ident}</alertRef>"
            f"<alert>{_t(r.issue.title)}</alert><name>{_t(r.issue.title)}</name>"
            f"<riskcode>{_ZAP_RISK[r.issue.severity]}</riskcode><confidence>2</confidence>"
            f"<desc>{_t(f'<p>{r.issue.title} description</p>')}</desc>"
            f"<instances><instance><uri>https://{host}:{port}/{r.word}</uri><method>{r.method}</method>"
            f"<param>p{r.line}</param><attack></attack><evidence>e{r.column}</evidence></instance></instances>"
            f"<count>1</count><solution>{_t(f'<p>Fix {r.issue.title}</p>')}</solution>"
            f"<reference>{_t(f'<p>https://ref.example/{r.issue.ident}</p>')}</reference>"
            f"<cweid>{r.issue.ident % 900 + 1}</cweid><wascid>15</wascid><sourceid>3</sourceid></alertitem>"
            for r in recs
        )
        sites.append(f'<site name="https://{host}:{port}" host="{host}" port="{port}" ssl="true"><alerts>{alerts}</alerts></site>')
    return (
        '<?xml version="1.0"?>\n<OWASPZAPReport programName="ZAP" version="2.14.0" generated="Mon, 1 Jan 2024 00:00:00">'
        + "".join(sites) + "</OWASPZAPReport>\n"
    )


_BURP_SEVERITY = {"Critical": "High", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "Information"}


def _burp(f: ScanFile) -> str:
    issues = []
    for r in f.records:
        ip = f' ip="{r.target.ip}"' if r.variant else ""
        request = f"{r.method} /{r.word} HTTP/1.1\r\nHost: {r.target.hostname}\r\n\r\n"
        issues.append(
            f"<issue><serialNumber>{r.issue.ident}</serialNumber><type>{r.issue.ident}</type>"
            f"<name>{_t(r.issue.title)}</name><host{ip}>https://{r.target.hostname}:{r.port}</host>"
            f"<path>/{r.word}</path><location>/{r.word}</location>"
            f"<severity>{_BURP_SEVERITY[r.issue.severity]}</severity><confidence>Certain</confidence>"
            f"<issueBackground>{_t(f'<p>{r.issue.title} background</p>')}</issueBackground>"
            f"<remediationBackground>{_t('<p>Fix it.</p>')}</remediationBackground>"
            f"<vulnerabilityClassifications>{_t(f'<ul><li>CWE-{r.issue.ident % 900 + 1}</li></ul>')}</vulnerabilityClassifications>"
            f'<requestresponse><request method="{r.method}" base64="false">{_t(request)}</request>'
            f'<response base64="false">{_t("HTTP/1.1 200 OK")}</response></requestresponse></issue>'
        )
    return '<?xml version="1.0"?>\n<issues burpVersion="2023.1" exportTime="Mon Jan 01 00:00:00 UTC 2024">' + "".join(issues) + "</issues>\n"


def _cve(issue: Issue) -> str:
    return issue.cve or f"CVE-2023-{10000 + issue.ident}"


def _trivy(f: ScanFile) -> str:
    image = f"{f.artifact.hostname}:latest"

    def target(r: Record) -> str:
        return f"{image} (debian 12.5)" if r.variant else f"{r.word}/Dockerfile"

    results = []
    for name, recs in _groups(f.records, target).items():
        if recs[0].variant:
            vulns = [
                {"VulnerabilityID": _cve(r.issue), "PkgName": f"pkg-{r.word}", "InstalledVersion": f"1.{r.line}",
                 "FixedVersion": f"1.{r.line + 1}", "Severity": r.issue.severity.upper().replace("INFO", "UNKNOWN"),
                 "Title": r.issue.title, "Description": f"{r.issue.title} description",
                 "PrimaryURL": f"https://avd.example/{r.issue.ident}",
                 **({"CVSS": {"nvd": {"V3Vector": VECTOR, "V3Score": r.issue.cvss}}} if r.issue.cvss is not None else {})}
                for r in recs
            ]
            results.append({"Target": name, "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": vulns})
        else:
            misconfs = [
                {"Type": "Dockerfile Security Check", "ID": f"DS{r.issue.ident:05d}", "Title": r.issue.title,
                 "Description": f"{r.issue.title} description", "Message": "message", "Resolution": "Fix it",
                 "Severity": r.issue.severity.upper().replace("INFO", "LOW"), "Status": "FAIL",
                 "CauseMetadata": {"Provider": "Dockerfile", "Service": "general",
                                   "StartLine": r.line, "EndLine": r.line + 1}}
                for r in recs
            ]
            results.append({"Target": name, "Class": "config", "Type": "dockerfile", "Misconfigurations": misconfs})
    return json.dumps({"SchemaVersion": 2, "ArtifactName": image, "ArtifactType": "container_image",
                       "Metadata": {"RepoTags": [image]}, "Results": results}, indent=2)


_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def _sarif(f: ScanFile) -> str:
    rules = []
    for issue in _groups(f.records, lambda r: r.issue):
        rules.append({
            "id": f"rule/{issue.ident}", "name": f"Rule{issue.ident}",
            "shortDescription": {"text": issue.title}, "fullDescription": {"text": f"{issue.title} description"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[issue.severity]},
            "properties": {"tags": ["security"], **({"security-severity": str(issue.cvss)} if issue.cvss is not None else {})},
        })
    results = []
    for r in f.records:
        region: dict[str, int] = {"startLine": r.line}
        if f.style:
            region.update(startColumn=r.column, endLine=r.line, endColumn=r.column + 4)
        results.append({
            "ruleId": f"rule/{r.issue.ident}", "level": _SARIF_LEVEL[r.issue.severity],
            "message": {"text": f"{r.issue.title} at {r.word}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"src/{r.word}.py", "uriBaseId": "%SRCROOT%"},
                                                "region": region}}],
        })
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": rules}}, "results": results}]}, indent=2)


_SEMGREP_SEVERITY = {"Critical": "CRITICAL", "High": "ERROR", "Medium": "WARNING", "Low": "LOW", "Info": "INFO"}


def _semgrep(f: ScanFile) -> str:
    results = []
    for r in f.records:
        start: dict[str, int] = {"line": r.line}
        end: dict[str, int] = {"line": r.line}
        if f.style:
            start.update(col=r.column, offset=0)
            end.update(col=r.column + 4, offset=0)
        results.append({
            "check_id": f"python.lang.security.rule-{r.issue.ident}", "path": f"src/{r.word}.py", "start": start, "end": end,
            "extra": {"message": r.issue.title, "severity": _SEMGREP_SEVERITY[r.issue.severity],
                      "metadata": {"cwe": [f"CWE-{r.issue.ident % 900 + 1}: Weakness"],
                                   "references": [f"https://ref.example/{r.issue.ident}"]},
                      "lines": "code()", "fingerprint": "requires login"},
        })
    return json.dumps({"version": "1.50.0", "results": results, "errors": [], "paths": {"scanned": []}}, indent=2)


_GRYPE_SEVERITY = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "Negligible"}


def _grype(f: ScanFile) -> str:
    matches = []
    for r in f.records:
        cvss = ([{"source": "nvd", "type": "Primary", "version": "3.1", "vector": VECTOR,
                  "metrics": {"baseScore": r.issue.cvss}}] if r.issue.cvss is not None else [])
        matches.append({
            "vulnerability": {"id": _cve(r.issue), "dataSource": f"https://nvd.example/{r.issue.ident}",
                              "namespace": "debian:distro:debian:12", "severity": _GRYPE_SEVERITY[r.issue.severity],
                              "urls": [f"https://ref.example/{r.issue.ident}"], "description": r.issue.title,
                              "cvss": cvss, "fix": {"versions": [f"1.{r.line + 1}"], "state": "fixed"}},
            "relatedVulnerabilities": [], "matchDetails": [],
            "artifact": {"name": f"pkg-{r.word}", "version": f"1.{r.line}", "type": "deb"},
        })
    return json.dumps({"matches": matches, "source": {"type": "image", "target": {"userInput": f"{f.artifact.hostname}:latest"}},
                       "descriptor": {"name": "grype", "version": "0.74.0"}}, indent=2)


def _nikto(f: ScanFile) -> str:
    groups = _groups(f.records, lambda r: (r.target, r.port))
    if f.style == 0:  # JSON
        hosts = [
            {"host": target.hostname, "ip": target.ip, "port": str(port), "banner": "",
             "vulnerabilities": [{"id": str(r.issue.ident), "OSVDB": "0", "method": r.method,
                                  "url": f"/{r.word}", "msg": r.issue.title} for r in recs]}
            for (target, port), recs in groups.items()
        ]
        return json.dumps(hosts[0] if len(hosts) == 1 else hosts, indent=2)
    if f.style == 1:  # XML
        details = "".join(
            f'<scandetails targetip="{target.ip}" targethostname="{target.hostname}" targetport="{port}" '
            f'targetbanner="" sitename="http://{target.hostname}:{port}/">'
            + "".join(
                f'<item id="{r.issue.ident}" osvdbid="0" osvdblink="http://osvdb.org/0" method="{r.method}">'
                f"<description>{_t(r.issue.title)}</description><uri>/{r.word}</uri>"
                f"<namelink>http://{target.hostname}:{port}/{r.word}</namelink></item>"
                for r in recs
            ) + "</scandetails>"
            for (target, port), recs in groups.items()
        )
        return f'<?xml version="1.0" ?>\n<niktoscan version="2.1.6">{details}</niktoscan>\n'
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(["Nikto - v2.6.1/"])
    for r in f.records:
        writer.writerow([r.target.hostname, r.target.ip, str(r.port), f"https://ref.example/{r.issue.ident}",
                         r.method, f"/{r.word}", r.issue.title])
    return buffer.getvalue()


_TESTSSL_SEVERITY = {"Critical": "CRITICAL", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Info": "LOW"}


def _testssl_check(r: Record) -> dict[str, str]:
    return {"id": f"check_{r.issue.ident}", "severity": _TESTSSL_SEVERITY[r.issue.severity],
            "cve": r.issue.cve or "", "cwe": f"CWE-{r.issue.ident % 900 + 1}", "finding": r.issue.title}


def _testssl(f: ScanFile) -> str:
    if f.style % 2 == 0:  # --jsonfile: flat list, ip is "host/ip"
        return json.dumps([{"ip": f"{r.target.hostname}/{r.target.ip}", "port": str(r.port), **_testssl_check(r)}
                           for r in f.records], indent=2)
    scan = [
        {"targetHost": target.hostname, "ip": target.ip, "port": str(port), "rDNS": "", "service": "HTTP",
         "vulnerabilities": [_testssl_check(r) for r in recs]}
        for (target, port), recs in _groups(f.records, lambda r: (r.target, r.port)).items()
    ]
    return json.dumps({"Invocation": "testssl.sh --jsonfile-pretty", "version": "3.2", "scanResult": scan,
                       "scanTime": 1}, indent=2)


_RENDER = {
    "nmap": _nmap, "nuclei": _nuclei, "zap": _zap, "burp": _burp, "nessus": _nessus, "trivy": _trivy,
    "sarif": _sarif, "semgrep": _semgrep, "grype": _grype, "nikto": _nikto, "testssl": _testssl,
}


def render(f: ScanFile) -> str:
    return _RENDER[f.fmt](f)


def write_files(directory: Path, files: list[ScanFile], order: list[int] | None = None) -> list[Path]:
    """Write file `i` as `in{i}<suffix>` and return the paths in `order` (default: as given).
    The name stays with the file, so a different order changes only the argument order."""
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for index, f in enumerate(files):
        path = directory / f"in{index}{SUFFIX[f.fmt]}"
        path.write_text(render(f), encoding="utf-8")
        paths.append(path)
    return [paths[i] for i in (order if order is not None else range(len(files)))]


# ------------------------------------------------------------------ CLI and normalization

_runner = CliRunner()


def run_cli(inputs: list[Path], out: Path, *options: str) -> None:
    """Run `scanfuse parse` and require a complete run."""
    result = _runner.invoke(app, [*map(str, inputs), "-o", str(out), *options])
    assert result.exit_code == 0, result.output


def read_report(out: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((out / "report.json").read_text(encoding="utf-8"))
    return data


def canonical(value: object, key: str | None = None) -> object:
    """`value` with every list read as a multiset (sorted) and the joined tool names of merged
    findings and evidence (`"nmap, nessus"`) read as sets. Two reports with the same canonical
    form contain the same findings with the same fields, in any order."""
    if isinstance(value, dict):
        return {k: canonical(v, k) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return sorted((canonical(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if key in ("source_tool", "source") and isinstance(value, str):
        return sorted(value.split(", "))
    return value
