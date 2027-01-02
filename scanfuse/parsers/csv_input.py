"""Generic finding CSV parser and shared CSV format/delimiter detection helpers."""

import csv
import io
import ipaddress
import json
import math
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from scanfuse.models import Evidence, Finding, Host, Observation, host_key
from scanfuse.parsers.base import (
    HTTP_METHOD_PREFIX,
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    cwe_ids_from_text,
    decode_scan_text,
    extract_urls,
    has_explicit_url_port,
)
from scanfuse.parsers.nuclei import split_endpoint

_DELIMITERS = (",", ";", "\t")

_TESTSSL_HEADERS = frozenset({"id", "fqdn/ip", "ip", "port", "severity", "finding", "cve", "cwe"})
_NESSUS_HEADERS = frozenset({
    "plugin id", "definition id", "plugin", "name", "plugin name", "definition name",
    "risk", "severity", "risk factor", "synopsis", "definition synopsis",
    "description", "definition description", "solution", "definition solution",
    "plugin output", "plugin text", "output", "host", "target", "scan name",
    "ip address", "asset ipv4", "asset ipv6", "dns name", "fqdn", "netbios name",
    "asset name", "port", "protocol", "uri", "url", "cve", "cwe", "xref",
    "cross references", "see also", "compliance result",
})

_TITLE_ALIASES = (
    "title", "name", "nvt name", "finding", "vulnerability", "issue", "summary",
    "alert", "rule", "check", "plugin name", "vulnerability name",
    "titel", "schwachstelle", "befund", "fund",
)
_SEVERITY_ALIASES = ("severity", "risk", "risk factor", "level", "priority", "criticality",
                     "schweregrad", "risiko", "kritikalität")
_DESCRIPTION_ALIASES = ("description", "desc", "details", "synopsis", "message", "msg", "summary", "beschreibung")
_REMEDIATION_ALIASES = ("remediation", "solution", "recommendation", "fix", "mitigation",
                        "empfehlung", "maßnahme", "behebung")
_IP_ALIASES = ("ip", "ip address", "ipv4", "host ip", "asset ipv4")
_HOSTNAME_ALIASES = ("hostname", "host name", "fqdn", "dns name", "domain")
_HOSTS_ALIASES = ("hosts", "host", "target", "asset", "asset name", "zielsystem", "ziel", "system")
_PORT_ALIASES = ("port", "ports", "target port")
_PROTOCOL_ALIASES = ("protocol", "proto", "port protocol")
_METHOD_ALIASES = ("method", "http method")
_LOCATION_ALIASES = ("location", "url", "uri", "affected", "path", "endpoint", "resource", "betroffen", "stelle", "pfad")
_IDENTIFIERS_ALIASES = ("identifiers", "identifier", "ids", "id", "rule id", "plugin id", "check id", "nvt oid", "kennungen", "kennung")
_CVE_ALIASES = ("cve", "cves", "cve id")
_CWE_ALIASES = ("cwe", "cwes", "cwe id")
_REFERENCES_ALIASES = ("references", "reference", "see also", "links", "urls", "advisory", "referenzen", "referenz")
_EVIDENCE_ALIASES = ("evidence", "output", "plugin output", "proof", "poc", "details output", "specific result", "beleg", "belege", "nachweis")
_SOURCE_ALIASES = ("source tool", "source", "tool", "scanner", "quelle")
_TAGS_ALIASES = ("tags", "tag", "labels")

_CVSS_PAIRS = (
    (("cvss v4 base score", "cvss4 base score", "cvss v4 0 base score"),
     ("cvss v4 vector", "cvss4 vector", "cvss v4 0 vector")),
    (("cvss v3 1 base score",), ("cvss v3 1 vector",)),
    (("cvss v3 0 base score",), ("cvss v3 0 vector",)),
    (("cvss v3 base score", "cvss3 base score", "cvss3 score", "cvss v3 score"),
     ("cvss v3 vector", "cvss3 vector")),
    (("cvss v2 0 base score", "cvss v2 base score", "cvss2 base score", "cvss2 score"),
     ("cvss v2 0 vector", "cvss v2 vector", "cvss2 vector")),
    (("cvss", "cvss score", "cvss base score"), ("cvss vector",)),
)
_GENERIC_TITLE_HEADERS = frozenset(_TITLE_ALIASES)
_GENERIC_OTHER_HEADERS = frozenset({
    *_SEVERITY_ALIASES, *_DESCRIPTION_ALIASES, *_REMEDIATION_ALIASES,
    *_IP_ALIASES, *_HOSTNAME_ALIASES, *_HOSTS_ALIASES,
    *_PORT_ALIASES, *_PROTOCOL_ALIASES, *_METHOD_ALIASES, *_LOCATION_ALIASES,
    *_IDENTIFIERS_ALIASES, *_CVE_ALIASES, *_CWE_ALIASES,
    *_REFERENCES_ALIASES, *_EVIDENCE_ALIASES, *_SOURCE_ALIASES, *_TAGS_ALIASES,
    *(key for score_keys, vector_keys in _CVSS_PAIRS for key in (*score_keys, *vector_keys)),
})
_ALL_KNOWN_HEADERS = _TESTSSL_HEADERS | _NESSUS_HEADERS | _GENERIC_TITLE_HEADERS | _GENERIC_OTHER_HEADERS

_SEVERITY_MAP = {
    "critical": "Critical", "crit": "Critical",
    "high": "High", "severe": "High", "error": "High",
    "medium": "Medium", "med": "Medium", "moderate": "Medium", "warning": "Medium", "warn": "Medium",
    "low": "Low", "minor": "Low",
    "info": "Info", "informational": "Info", "information": "Info",
    "none": "Info", "negligible": "Info", "note": "Info", "log": "Info", "": "Info",
    "kritisch": "Critical", "hoch": "High", "mittel": "Medium", "niedrig": "Low", "gering": "Low", "hinweis": "Info", "keine": "Info",
}
_MAX_CSV_FIELD_BYTES = 4 * 1024 * 1024
_PORT_RE = re.compile(r"^([0-9]{1,5})(?:/([a-zA-Z0-9]+))?$")
_COMMA_FLOAT = re.compile(r"^\d+,\d+$")


def read_csv_rows(text: str, delimiter: str, *, escapechar: str | None = None) -> tuple[list[list[str]], list[str]]:
    """The rows, and a problem if the file ends inside a quoted field. That last row is left out."""
    end = "scanfuse-end-of-file"
    if escapechar:
        # A single one at the end would escape the line break that follows.
        line = text.removesuffix("\n")
        if (len(line) - len(line.rstrip(escapechar))) % 2:
            text += "\n" if text.endswith("\n") else escapechar
    rows = list(_open_csv_reader(f"{text if text.endswith(chr(10)) else text + chr(10)}{end}", delimiter, escapechar))
    last = rows.pop()
    return rows, [] if last == [end] else ["CSV file is cut off: it ends inside a quoted field"]


def _open_csv_reader(text: str, delimiter: str, escapechar: str | None) -> Iterator[list[str]]:
    """Create a csv.reader with a bounded 4 MiB field limit for large plugin output/evidence."""
    if csv.field_size_limit() < _MAX_CSV_FIELD_BYTES:
        csv.field_size_limit(_MAX_CSV_FIELD_BYTES)
    stream = io.StringIO(text, newline="")
    if escapechar is not None:
        return csv.reader(stream, delimiter=delimiter, escapechar=escapechar)
    return csv.reader(stream, delimiter=delimiter)


def normalize_header(cell: str) -> str:
    """Lower-case a CSV header cell and collapse spaces, underscores, hyphens and dots."""
    return re.sub(r"[\s_\-.]+", " ", cell.strip().lower()).strip()


def _first_row(text: str, delimiter: str) -> list[str] | None:
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
        for row in reader:
            if row and any(cell.strip() for cell in row):
                return row
    except csv.Error:
        return None
    return None


def detect_csv_delimiter(text: str, known_headers: set[str] | frozenset[str] = _ALL_KNOWN_HEADERS) -> str:
    """Pick ',', ';', or '\\t' based on which produces >= 2 columns with the most known headers."""
    best_delim = ","
    best_score = (-1, -1)
    for idx, delim in enumerate(_DELIMITERS):
        row = _first_row(text, delim)
        if not row or len(row) < 2:
            continue
        hits = sum(normalize_header(cell) in known_headers for cell in row)
        score = (hits, -idx)
        if score > best_score:
            best_score = score
            best_delim = delim
    return best_delim


def _classify_headers(headers: set[str]) -> str | None:
    if {"id", "fqdn/ip", "port", "severity", "finding"} <= headers:
        return "testssl"
    if (
        {"id", "ip", "port", "severity", "finding"} <= headers
        and ("cve" in headers or "cwe" in headers)
        and "plugin id" not in headers
    ):
        return "testssl"
    if "plugin id" in headers and bool(
        {"name", "plugin name", "synopsis", "risk", "risk factor", "plugin output", "plugin text", "definition name"}
        & headers
    ):
        return "nessus"
    if (
        {"risk", "host", "port", "name", "synopsis"} <= headers
        or {"scan name", "target", "risk", "name"} <= headers
        or {"plugin name", "severity", "ip address"} <= headers
        or {"definition id", "definition name"} <= headers
    ):
        return "nessus"
    if (
        {"targethostname", "targetip", "targetport"} <= headers
        or (
            ({"host", "port", "id", "method", "uri", "msg"} <= headers or {"ip", "port", "id", "method", "uri", "msg"} <= headers)
            and "severity" not in headers
            and "plugin id" not in headers
        )
    ):
        return "nikto"
    title_hits = _GENERIC_TITLE_HEADERS & headers
    other_hits = headers & _GENERIC_OTHER_HEADERS
    if title_hits and (other_hits - title_hits if len(title_hits) == 1 else other_hits):
        return "csv"
    return None


def detect_csv_format(header_text: str) -> str | None:
    """Return 'testssl', 'nessus', 'csv', or None from the header row of a CSV file."""
    best_headers: set[str] | None = None
    best_score = (-1, -1)
    for idx, delim in enumerate(_DELIMITERS):
        row = _first_row(header_text, delim)
        if not row or len(row) < 2:
            continue
        normalized = {normalize_header(cell) for cell in row}
        hits = sum(name in _ALL_KNOWN_HEADERS for name in normalized)
        score = (hits, -idx)
        if score > best_score:
            best_score = score
            best_headers = normalized
    if not best_headers:
        return None
    return _classify_headers(best_headers)


def _is_ip(value: str) -> bool:
    text = value.strip()
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _bare_ip(value: str) -> str:
    text = value.strip()
    return text[1:-1] if text.startswith("[") and text.endswith("]") and ":" in text else text


def _pick(
    col_map: dict[str, int],
    row: list[str],
    aliases: tuple[str, ...],
    *,
    exclude_idx: int | None = None,
) -> str:
    for alias in aliases:
        idx = col_map.get(alias)
        if idx is not None and idx != exclude_idx and idx < len(row):
            value = row[idx].strip()
            if value:
                return value
    return ""


def _parse_host_token(token: str) -> tuple[Host | None, str | None]:
    text = token.strip()
    if not text:
        return None, None
    if text.endswith(")"):
        left, sep, right = text[:-1].rpartition("(")
        if sep and "(" not in left and ")" not in left and "(" not in right and ")" not in right:
            left, right = left.strip(), right.strip()
            if left.lower() == "unknown" and right:
                return Host(ip="unknown", hostname=right), None
            if _is_ip(left):
                return Host(ip=_bare_ip(left), hostname=right or None), None
            if left:
                return Host(ip="unknown", hostname=left), None
    inferred_port: str | None = None
    if text.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(text)
            if parsed.hostname:
                text = parsed.hostname
            try:
                url_port = parsed.port
            except ValueError:
                url_port = None
            if url_port is not None and 1 <= url_port <= 65535:
                inferred_port = f"{url_port}/tcp"
        except ValueError:
            pass
    elif not _is_ip(text):
        ep_match = re.fullmatch(r"\[([^\]]+)\]:([0-9]+)(?:/(tcp|udp))?", text, re.IGNORECASE) or re.fullmatch(
            r"([^:]+):([0-9]+)(?:/(tcp|udp))?", text, re.IGNORECASE
        )
        if ep_match:
            text = ep_match[1]
            port_digits = ep_match[2].lstrip("0") or "0"
            if len(port_digits) <= 5:
                port_num = int(port_digits)
                if 1 <= port_num <= 65535:
                    proto = (ep_match[3] or "tcp").lower()
                    inferred_port = f"{port_num}/{proto}"
        else:
            ep_host, ep_port, _ = split_endpoint(text)
            if ep_host and ep_port is not None:
                text = ep_host
                inferred_port = f"{ep_port}/tcp"
    if _is_ip(text):
        return Host(ip=_bare_ip(text)), inferred_port
    if text.lower() == "unknown":
        return Host(ip="unknown"), inferred_port
    return Host(ip="unknown", hostname=text), inferred_port


def _parse_hosts(col_map: dict[str, int], row: list[str]) -> tuple[list[Host], str | None]:
    ip_raw = _pick(col_map, row, _IP_ALIASES)
    hostname_raw = _pick(col_map, row, _HOSTNAME_ALIASES)
    hosts_raw = _pick(col_map, row, _HOSTS_ALIASES)
    if ip_raw:
        parsed, inferred_port = _parse_host_token(ip_raw)
        if parsed is not None and parsed.ip != "unknown":
            hostname = hostname_raw or parsed.hostname
            if not hostname and hosts_raw and not re.search(r"[,;\n]", hosts_raw):
                extra, candidate_port = _parse_host_token(hosts_raw)
                if extra and extra.ip == "unknown" and extra.hostname:
                    hostname = extra.hostname
                    inferred_port = inferred_port or candidate_port
                elif (
                    extra
                    and extra.ip != "unknown"
                    and _is_ip(extra.ip)
                    and ipaddress.ip_address(extra.ip) == ipaddress.ip_address(parsed.ip)
                ):
                    inferred_port = inferred_port or candidate_port
            return [Host(ip=parsed.ip, hostname=hostname)], inferred_port
        if hostname_raw:
            port_out = (
                inferred_port
                if (parsed is None or not parsed.hostname or parsed.hostname.casefold() == hostname_raw.casefold())
                else None
            )
            return [Host(ip="unknown", hostname=hostname_raw)], port_out
        if parsed is not None and not (parsed.ip == "unknown" and not parsed.hostname and hosts_raw):
            return [parsed], inferred_port
    elif hostname_raw:
        return [Host(ip="unknown", hostname=hostname_raw)], None
    if hosts_raw:
        hosts: list[Host] = []
        seen: set[tuple[str, str | None]] = set()
        inferred_port = None
        for part in re.split(r"[,;\n]+", hosts_raw):
            host, token_port = _parse_host_token(part)
            if inferred_port is None and token_port is not None:
                inferred_port = token_port
            if host is not None:
                key = (host.ip.lower(), (host.hostname or "").lower() or None)
                if key not in seen:
                    seen.add(key)
                    hosts.append(host)
        if hosts:
            return hosts, inferred_port
    return [Host(ip="unknown")], None


def _parse_port(raw_port: str, raw_proto: str) -> tuple[str | None, int | None, str | None]:
    text = raw_port.strip()
    if not text or text == "0":
        return None, None, None
    match = _PORT_RE.fullmatch(text)
    if not match or not 1 <= int(match[1]) <= 65535:
        return None, None, f"invalid port {text!r}"
    port_num = int(match[1])
    proto = (match[2] or raw_proto.strip() or "tcp").lower()
    return f"{port_num}/{proto}", port_num, None


def _parse_cvss(raw: str) -> tuple[float | None, str | None]:
    text = raw.strip()
    if not text:
        return None, None
    normalized = text.replace(",", ".") if _COMMA_FLOAT.fullmatch(text) else text
    try:
        score = float(normalized)
    except ValueError:
        return None, f"invalid CVSS score {text!r}"
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None, f"invalid CVSS score {text!r}"
    return score, None


def _select_cvss(col_map: dict[str, int], row: list[str]) -> tuple[float | None, str | None, str | None]:
    fallback_vector: str | None = None
    for score_keys, vector_keys in _CVSS_PAIRS:
        raw_score = _pick(col_map, row, score_keys)
        vector = _pick(col_map, row, vector_keys) or None
        if raw_score:
            score, err = _parse_cvss(raw_score)
            if err:
                return None, None, err
            return score, vector, None
        fallback_vector = fallback_vector or vector
    return None, fallback_vector, None


def _parse_observations(
    raw_location: str,
    raw_method: str,
    hosts: list[Host],
    source_tool: str,
) -> tuple[list[Observation], str | None, str | None, list[Host]]:
    text = raw_location.strip()
    if not text:
        return [], None, None, []
    method_default = raw_method.strip().upper() or None
    default_host = host_key(hosts[0]) if len(hosts) == 1 else None
    known_hosts = {
        name.lower()
        for host in hosts
        for name in (host.ip, _bare_ip(host.ip), host.hostname or "")
        if name and name.lower() != "unknown"
    }
    observations: list[Observation] = []
    discovered_hosts: list[Host] = []
    explicit_port: str | None = None
    scheme_port: str | None = None
    for line in [part.strip() for part in text.splitlines() if part.strip()]:
        obs_host = default_host
        explicit_prefix = False
        obs_method = method_default
        rest = line
        # Handle scanfuse's own Affected column format: "<host> [METHOD] <path>".
        first_word, sep, remainder = rest.partition(" ")
        if sep and remainder.strip() and not remainder.startswith("("):
            if _is_ip(first_word):
                obs_host = _bare_ip(first_word)
                explicit_prefix = True
                rest = remainder.strip()
            elif first_word.lower() in known_hosts:
                obs_host = first_word
                explicit_prefix = True
                rest = remainder.strip()
        method_match = HTTP_METHOD_PREFIX.fullmatch(rest)
        if method_match:
            obs_method = method_match[1]
            rest = method_match[2].strip()
        if rest.lower().startswith(("http://", "https://")):
            try:
                parsed = urlsplit(rest)
                url_host = _bare_ip(parsed.hostname) if parsed.hostname else None
                foreign_url = False
                if explicit_prefix and url_host and obs_host:
                    obs_aliases = {_bare_ip(obs_host).lower()}
                    for h in hosts:
                        h_ip, h_name = _bare_ip(h.ip).lower(), (h.hostname or "").lower()
                        if obs_aliases & ({h_ip, h_name} - {"", "unknown"}):
                            obs_aliases |= ({h_ip, h_name} - {"", "unknown"})
                    foreign_url = url_host.lower() not in obs_aliases
                if not foreign_url:
                    try:
                        url_port = parsed.port
                    except ValueError:
                        url_port = None
                    if url_port is not None and 1 <= url_port <= 65535:
                        explicit_port = explicit_port or f"{url_port}/tcp"
                    elif url_port is None and not has_explicit_url_port(rest):
                        if parsed.scheme.lower() == "https":
                            scheme_port = scheme_port or "443/tcp"
                        elif parsed.scheme.lower() == "http":
                            scheme_port = scheme_port or "80/tcp"
                    if url_host and not explicit_prefix:
                        matched = next(
                            (
                                h for h in hosts
                                if url_host.lower() in {
                                    _bare_ip(h.ip).lower(),
                                    (h.hostname or "").lower(),
                                } - {"", "unknown"}
                            ),
                            None,
                        )
                        if matched is not None:
                            obs_host = host_key(matched)
                        else:
                            obs_host = url_host
                            discovered_hosts.append(
                                Host(ip=url_host) if _is_ip(url_host) else Host(ip="unknown", hostname=url_host)
                            )
                    rest = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            except ValueError:
                pass
        if obs_host is None and hosts:
            for host in hosts:
                observations.append(Observation(host=host_key(host), method=obs_method, location=rest, source_tool=source_tool))
        else:
            observations.append(Observation(host=obs_host, method=obs_method, location=rest, source_tool=source_tool))
    return observations, explicit_port, scheme_port, discovered_hosts


def _split_list(raw: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,;\n]+", raw) if part.strip()]


def _report_is_incomplete(file_path: str, rows: list[list[str]], status_idx: int) -> bool:
    """True if scanfuse wrote this report.csv in an incomplete run. Without findings, only the status
    file next to it says so."""
    if any(len(row) > status_idx and row[status_idx].startswith("incomplete") for row in rows):
        return True
    try:
        status = json.loads(Path(f"{file_path}.status.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True  # A status file that cannot be read must not pass for a clean scan.
    return not isinstance(status, dict) or status.get("complete") is not True


class CsvParser(BaseParser):
    """Parse generic finding CSV files (comma, semicolon, or tab delimited)."""

    def parse(self, file_path: str) -> list[Finding]:
        try:
            text = decode_scan_text(Path(file_path).read_bytes())
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid CSV text in {file_path}: {exc}") from exc
        except OSError as exc:
            raise ValueError(f"File I/O error reading {file_path}: {exc}") from exc
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if not text.strip():
            raise ValueError(f"{file_path} is empty")
        delim = detect_csv_delimiter(text)
        try:
            rows, parse_errors = read_csv_rows(text, delim)
        except csv.Error as exc:
            raise ValueError(f"Invalid CSV in {file_path}: {exc}") from exc

        header_idx = next((i for i, row in enumerate(rows) if row and any(c.strip() for c in row)), None)
        if header_idx is None:
            raise ValueError(parse_errors[0] if parse_errors else f"{file_path} is empty")
        header = rows[header_idx]
        col_map: dict[str, int] = {}
        for idx, cell in enumerate(header):
            col_map.setdefault(normalize_header(cell), idx)
        if not (_GENERIC_TITLE_HEADERS & col_map.keys()):
            raise ValueError("Not a valid finding CSV report: missing a title column")

        findings: list[Finding] = []
        expected_cols = len(header)
        status_idx = col_map.get(normalize_header("Import Status"))
        # "Other Reports" is a column that only scanfuse writes.
        if status_idx is not None and normalize_header("Other Reports") in col_map and _report_is_incomplete(file_path, rows[header_idx + 1 :], status_idx):
            parse_errors.append("this scanfuse report was written by an incomplete run")
        for line_no, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
            if not row or all(not cell.strip() for cell in row):
                continue
            if len(row) != expected_cols:
                parse_errors.append(f"CSV row {line_no}: expected {expected_cols} columns, got {len(row)}")
                continue
            title_idx = next(
                (
                    col_idx for alias in _TITLE_ALIASES
                    if (col_idx := col_map.get(alias)) is not None and col_idx < len(row) and row[col_idx].strip()
                ),
                None,
            )
            title = row[title_idx].strip() if title_idx is not None else ""
            if not title:
                parse_errors.append(f"CSV row {line_no}: title is empty")
                continue
            raw_sev = _pick(col_map, row, _SEVERITY_ALIASES)
            severity = _SEVERITY_MAP.get(raw_sev.lower())
            if severity is None:
                parse_errors.append(f"CSV row {line_no}: unknown severity {raw_sev!r}")
                continue
            cvss_score, cvss_vector, cvss_err = _select_cvss(col_map, row)
            if cvss_err:
                parse_errors.append(f"CSV row {line_no}: {cvss_err}")
                continue
            port, port_num, port_err = _parse_port(
                _pick(col_map, row, _PORT_ALIASES), _pick(col_map, row, _PROTOCOL_ALIASES)
            )
            if port_err:
                parse_errors.append(f"CSV row {line_no}: {port_err}")
                continue

            source_tool = _pick(col_map, row, _SOURCE_ALIASES) or "csv"
            hosts, host_inferred_port = _parse_hosts(col_map, row)
            raw_location = _pick(col_map, row, _LOCATION_ALIASES)
            observations, obs_explicit_port, obs_scheme_port, discovered_hosts = _parse_observations(
                raw_location, _pick(col_map, row, _METHOD_ALIASES), hosts, source_tool
            )
            if discovered_hosts:
                if (
                    len(hosts) == 1
                    and hosts[0].ip == "unknown"
                    and not hosts[0].hostname
                    and not any(o.host is None for o in observations)
                ):
                    hosts = []
                seen_hosts = {(h.ip.lower(), (h.hostname or "").lower() or None) for h in hosts}
                for extra_host in discovered_hosts:
                    key = (extra_host.ip.lower(), (extra_host.hostname or "").lower() or None)
                    if key not in seen_hosts:
                        seen_hosts.add(key)
                        hosts.append(extra_host)
            if port is None:
                port = obs_explicit_port or host_inferred_port or obs_scheme_port
                if port is not None and port_num is None:
                    port_num = int(port.split("/", 1)[0])
            if port_num is not None and len(hosts) == 1 and hosts[0].port is None:
                hosts[0] = hosts[0].model_copy(update={"port": port_num})
            description = _pick(col_map, row, _DESCRIPTION_ALIASES, exclude_idx=title_idx) or title
            remediation = _pick(col_map, row, _REMEDIATION_ALIASES) or None
            raw_ids = [
                (cwe_id(item) or item) if item.upper().startswith("CWE-")
                else (item.upper() if item.upper().startswith("CVE-") else item)
                for item in _split_list(_pick(col_map, row, _IDENTIFIERS_ALIASES))
            ]
            raw_cves = cve_ids(_pick(col_map, row, _CVE_ALIASES))
            raw_cwe_text = _pick(col_map, row, _CWE_ALIASES)
            cwes: list[str] = []
            for part in _split_list(raw_cwe_text):
                normalized_cwe = cwe_id(part)
                if normalized_cwe:
                    cwes.append(normalized_cwe)
                else:
                    cwes.extend(cwe_ids_from_text(part))
            identifiers = clean_ids(raw_ids, raw_cves, cwes)
            references = extract_urls(_pick(col_map, row, _REFERENCES_ALIASES))
            ev_text = _pick(col_map, row, _EVIDENCE_ALIASES)
            evidence = [Evidence(type="csv", data=ev_text)] if ev_text else []
            tags = list(dict.fromkeys(_split_list(_pick(col_map, row, _TAGS_ALIASES))))

            findings.append(Finding(
                title=" ".join(title.split()),
                severity=severity,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                description=description,
                remediation=remediation,
                hosts=hosts,
                evidence=evidence,
                source_tool=source_tool,
                identifiers=identifiers,
                references=references,
                port=port,
                observations=observations,
                tags=tags,
            ))

        if parse_errors:
            message = "; ".join(dict.fromkeys(parse_errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings
