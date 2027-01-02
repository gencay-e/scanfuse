import csv
import io
import ipaddress
import json
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as ET

from scanfuse.models import Evidence, Finding, Host, Observation, host_key
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_ids_from_text,
    decode_scan_text,
    extract_urls,
)
from scanfuse.parsers.csv_input import read_csv_rows

# Nikto 2.1.5 writes IP and port as one broken CSV field, "192.0.2.1SCALAR(0x56321acc4790)"8081",
# which the csv module reads as '192.0.2.1SCALAR(0x56321acc4790)8081"'.
_SCALAR_FIELD = re.compile(r'(?P<ip>[^\s",]+)SCALAR\(0x[0-9a-fA-F]+\)(?P<port>[0-9]{1,5})"')

# Start of a JSON report: an object, or a list of objects, lists or strings (or an empty list).
# A CSV row can start with "[" only for a bracketed IPv6 address such as [2001:db8::1].
_JSON_START = re.compile(r'\{|\[\s*(?:[\[{"\]]|$)')


_NIKTO_HEADERS = frozenset({
    "host", "ip", "targetip", "targethostname", "hostname", "targetport", "port",
    "id", "osvdb", "method", "uri", "url", "msg", "message", "description", "severity",
})
_NIKTO_CORE_HEADERS = frozenset({"host", "ip", "targetip", "targethostname", "hostname", "msg", "description"})


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _findtext_local(elem: Element, name: str) -> str | None:
    for child in elem:
        if _local(child.tag) == name:
            return child.text
    return None


def _is_ascii_port(value: str) -> bool:
    port_str = value.strip().split("/", 1)[0].strip()
    return port_str.isascii() and port_str.isdigit() and len(port_str) <= 5 and 1 <= int(port_str) <= 65535


_IP_KEYS = ("ip", "targetip")
_HOST_KEYS = ("host", "hostname", "targethostname")
_PORT_KEYS = ("port", "targetport")
_TARGET_GROUPS = (_IP_KEYS, _HOST_KEYS, _PORT_KEYS)
_ALL_TARGET_KEYS = (*_IP_KEYS, *_HOST_KEYS, *_PORT_KEYS)


def _has_val(value: object) -> bool:
    return not isinstance(value, bool) and value is not None and str(value).strip() != ""


def _text_val(value: object) -> str:
    return str(value).strip() if _has_val(value) else ""


def _merge_target(parent: Mapping[str, object], child: Mapping[str, object]) -> dict[str, object]:
    """Merge target fields across alias groups so a child alias overrides parent aliases of the same group."""
    filtered = dict(parent)
    for group in _TARGET_GROUPS:
        if any(_has_val(child.get(key)) for key in group):
            for key in group:
                filtered.pop(key, None)
    if any(_has_val(child.get(key)) for key in _IP_KEYS):
        if _has_val(filtered.get("host")) and _is_ip_addr(str(filtered["host"])):
            filtered.pop("host", None)
    if _has_val(child.get("host")) and _is_ip_addr(str(child["host"])):
        for key in _IP_KEYS:
            filtered.pop(key, None)
    merged_child = {
        key: val
        for key, val in child.items()
        if not (key in _ALL_TARGET_KEYS and key in filtered and not _has_val(val))
    }
    return {**filtered, **merged_child}


def _bare_host(value: str) -> str:
    text = value.strip()
    return text[1:-1] if text.startswith("[") and text.endswith("]") and ":" in text else text


def _is_ip_addr(value: str) -> bool:
    text = value.strip()
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _header_to_finding_key(name: str) -> str:
    key = name.strip().lower()
    if key == "message":
        return "msg"
    if key == "osvdb":
        return "id"
    return key


def split_scalar_field(cell: str) -> tuple[str, str] | None:
    """IP and port from the broken Nikto 2.1.5 field, or None if the cell is not that field."""
    match = _SCALAR_FIELD.fullmatch(cell)
    if match is None or not 0 < int(match["port"]) < 65536:
        return None
    return match["ip"], match["port"]


class NiktoParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        path = Path(file_path)
        try:
            raw = path.read_bytes()
            text = decode_scan_text(raw)
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid Nikto text in {file_path}: {exc}") from exc
        stripped = text.lstrip()
        if stripped.startswith("<"):
            return self._xml(raw, text)
        try:
            data = json.loads(text)
        except RecursionError as exc:
            raise ValueError("Nikto JSON nesting is too deep") from exc
        except (json.JSONDecodeError, ValueError) as exc:
            # A broken JSON report must not be read as CSV: that hides the error or makes up a finding.
            if _JSON_START.match(stripped):
                raise ValueError(f"Invalid Nikto JSON: {exc}") from exc
            return self._csv(text)

        findings: list[Finding] = []
        parse_errors: list[str] = []

        def unpack(value: object, target: dict[str, object], depth: int = 0) -> None:
            if depth > 128:
                raise ValueError("Nikto JSON nesting is too deep")
            if isinstance(value, list):
                for entry in value:
                    unpack(entry, target, depth + 1)
            elif isinstance(value, dict):
                inherited = _merge_target(
                    target,
                    {key: value[key] for key in _ALL_TARGET_KEYS if key in value},
                )
                found_container = False
                for key in ("vulnerabilities", "items", "scanDetails"):
                    if key in value:
                        found_container = True
                        child = value[key]
                        if key in ("vulnerabilities", "items"):
                            if not isinstance(child, list):
                                parse_errors.append(f"Nikto '{key}' must be a list")
                                continue
                        elif not isinstance(child, (list, dict)):
                            parse_errors.append(f"Nikto '{key}' must be a list or object")
                            continue
                        unpack(child, inherited, depth + 1)
                if found_container:
                    return
                if value:
                    findings.append(self._finding(_merge_target(inherited, value)))
                else:
                    parse_errors.append("Nikto entry must not be empty")
            else:
                parse_errors.append("Nikto entry must be an object")

        if isinstance(data, dict):
            if not any(key in data for key in ("vulnerabilities", "items", "scanDetails")):
                raise ValueError("Not a valid Nikto JSON report")
            unpack(data, {})
        elif isinstance(data, list):
            unpack(data, {})
        else:
            raise ValueError("Not a valid Nikto JSON report")
        if parse_errors:
            message = "; ".join(dict.fromkeys(parse_errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings

    def _finding(self, item: Mapping[str, object]) -> Finding:
        ip_raw = _text_val(item.get("ip")) or _text_val(item.get("targetip"))
        host_raw = _text_val(item.get("host"))
        hostname = (
            _text_val(item.get("targethostname"))
            or _text_val(item.get("hostname"))
            or (host_raw if ip_raw else "")
            or None
        )
        if ip_raw:
            host = _bare_host(ip_raw)
        elif host_raw:
            bare_raw = _bare_host(host_raw)
            if _is_ip_addr(host_raw) or host_raw.lower() == "unknown":
                host = bare_raw
            else:
                host = "unknown"
                hostname = hostname or host_raw
        else:
            host = "unknown"
        port_raw = item.get("port")
        port_val = port_raw if _has_val(port_raw) else item.get("targetport")
        port: int | None = None
        if not isinstance(port_val, bool) and port_val is not None:
            port_str = str(port_val).strip().split("/", 1)[0].strip()
            if port_str.isascii() and port_str.isdigit() and len(port_str) <= 5:
                candidate = int(port_str)
                if 1 <= candidate <= 65535:
                    port = candidate

        title = str(item.get("msg") or item.get("description") or item.get("id") or "Nikto finding")
        url = str(item.get("url") or item.get("uri") or item.get("namelink") or "")
        location = url
        if url.startswith(("http://", "https://")):
            try:
                parsed = urlsplit(url)
                location = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            except ValueError:
                location = url
        method = str(item.get("method") or "").strip().upper() or None
        observations = [Observation(host=host_key(Host(ip=host, hostname=hostname)), method=method, location=location or None, source_tool="nikto")]
        return Finding(title=title, severity=self._severity(item.get("severity")),
                       description=str(item.get("description") or item.get("msg") or title),
                       hosts=[Host(ip=host, hostname=hostname, port=port)], evidence=[Evidence(type="nikto", data=str(item))],
                       source_tool="nikto", identifiers=clean_ids(item.get("id"), cve_ids(item.get("id")),
                                                                    cve_ids(item.get("references")),
                                                                    cwe_ids_from_text(item.get("references"))),
                       port=f"{port}/tcp" if port is not None else None,
                       references=list(dict.fromkeys([
                           *extract_urls(item.get("url"), item.get("uri"), item.get("namelink"), in_text=False),
                           *extract_urls(item.get("references"))])), observations=observations)

    @staticmethod
    def _severity(value: object) -> str:
        return {"critical": "Critical", "high": "High", "medium": "Medium",
                "low": "Low", "info": "Info"}.get(str(value or "info").lower(), "Info")

    def _xml(self, raw: bytes, text: str) -> list[Finding]:
        root = None
        completed_items = set()
        parse_error = None
        decl = re.match(r"<\?xml\b[^?]*\bencoding\s*=\s*(['\"])([^'\"]+)\1", text.lstrip(), re.IGNORECASE)
        use_raw = decl is not None and decl.group(2).strip().lower() not in {"utf-8", "utf8"}
        stream: io.BytesIO | io.StringIO = io.BytesIO(raw) if use_raw else io.StringIO(text)
        try:
            for event, element in ET.iterparse(stream, events=("start", "end")):
                if root is None:
                    root = element
                if event == "end" and _local(element.tag) == "item":
                    completed_items.add(element)
        except ET.ParseError as exc:
            parse_error = exc
        if root is None:
            raise ValueError(f"Invalid Nikto XML: {parse_error}")
        root_name = _local(root.tag)
        if root_name not in {"niktoscan", "niktoscans", "scandetails"}:
            raise ValueError(f"Not a valid Nikto XML report: unexpected root {root_name!r}")
        findings: list[Finding] = []
        scan_details = [elem for elem in root.iter() if _local(elem.tag) == "scandetails"]
        root_host = _findtext_local(root, "host")
        for scandetails in scan_details:
            target_ip = scandetails.attrib.get("targetip") or _findtext_local(scandetails, "host") or root_host or "unknown"
            target_host = scandetails.attrib.get("targethostname") or None
            target_port = scandetails.attrib.get("targetport")
            for item in scandetails:
                if _local(item.tag) != "item" or item not in completed_items:
                    continue
                msg = _findtext_local(item, "description") or item.text or "Nikto finding"
                item_id = item.attrib.get("id")
                findings.append(self._finding({
                    "id": item_id,
                    "msg": msg,
                    "host": target_ip,
                    "targethostname": target_host,
                    "port": target_port,
                    "url": _findtext_local(item, "uri"),
                    "references": _findtext_local(item, "references"),
                    "method": item.attrib.get("method"),
                    "namelink": _findtext_local(item, "namelink"),
                }))
        if not findings:
            for item in root.iter():
                if _local(item.tag) != "item" or item not in completed_items:
                    continue
                findings.append(self._finding({
                    "id": item.attrib.get("id"),
                    "msg": _findtext_local(item, "description") or item.text,
                    "host": root_host or root.attrib.get("host") or "unknown",
                    "port": root.attrib.get("targetport") or root.attrib.get("port"),
                    "url": _findtext_local(item, "uri"),
                    "references": _findtext_local(item, "references"),
                    "method": item.attrib.get("method"),
                    "namelink": _findtext_local(item, "namelink"),
                }))
        if parse_error is not None:
            if findings:
                raise PartialImportError(f"Invalid Nikto XML: {parse_error}", findings)
            raise ValueError(f"Invalid Nikto XML: {parse_error}")
        return findings

    def _csv(self, text: str) -> list[Finding]:
        # Split strictly on CR+LF or LF so Latin-1 0x85 inside quoted fields is preserved.
        raw_lines = re.split(r"\r\n|\n", text.lstrip("\r\n"))
        non_empty_start = 0
        while non_empty_start < len(raw_lines) and not raw_lines[non_empty_start].strip():
            non_empty_start += 1
        trimmed = "\n".join(raw_lines[non_empty_start:])
        if not trimmed.strip():
            return []
        # Nikto escapes only quotes, not the backslash in `/..\\winnt`; avoid matching internal newlines.
        escaped = re.sub(
            r'\\(?!"(?!,"|\r?\n(?:[ \t]*(?:\r?\n|$)|"|[^"\r\n]+,\d{1,5},)|\r?$))',
            r"\\\\",
            trimmed,
        )
        try:
            rows, parse_errors = read_csv_rows(escaped, ",", escapechar="\\")
        except csv.Error as exc:
            raise ValueError(f"Invalid Nikto CSV: {exc}") from exc
        if not rows:
            if parse_errors:
                raise ValueError(parse_errors[0])
            return []
        findings: list[Finding] = []
        names = {cell.strip().lower() for cell in rows[0]}
        has_banner = bool(rows[0]) and bool(re.match(r"nikto\s+-\s+v", rows[0][0].strip(), re.IGNORECASE))
        is_scalar = len(rows[0]) == 6 and split_scalar_field(rows[0][1]) is not None
        if has_banner or is_scalar:
            has_header = False
        elif len(rows[0]) == 7:
            has_header = len(names & _NIKTO_HEADERS) >= 2 or (
                bool(names & _NIKTO_CORE_HEADERS) and not _is_ascii_port(rows[0][2])
            )
        else:
            has_header = bool(names & _NIKTO_CORE_HEADERS)

        if has_banner or (not has_header and (len(rows[0]) == 7 or is_scalar)):
            col_map: list[str] | None = None
            for line_no, row in enumerate(rows[has_banner:], start=1 + has_banner):
                if not row or all(not cell.strip() for cell in row):
                    continue
                if len(row) == 1 and re.match(r"nikto\s+-\s+v", row[0].strip(), re.IGNORECASE):
                    continue
                recovered = split_scalar_field(row[1]) if len(row) == 6 else None
                if recovered is not None:
                    row = [row[0], *recovered, *row[2:]]
                if len(row) == 7:
                    row_names = {cell.strip().lower() for cell in row}
                    if col_map is None and len(row_names & _NIKTO_HEADERS) >= 2 and not _is_ascii_port(row[2]):
                        col_map = [_header_to_finding_key(cell) for cell in row]
                        continue
                    if col_map is not None:
                        mapped = [_header_to_finding_key(cell) for cell in row]
                        if mapped == col_map:
                            continue
                        record: dict[str, object] = dict(zip(col_map, row, strict=True))
                        if (
                            (str(record.get("targethostname") or "").strip()
                             or str(record.get("hostname") or "").strip()
                             or str(record.get("host") or "").strip()
                             or str(record.get("ip") or "").strip()
                             or str(record.get("targetip") or "").strip())
                            and not any(str(record.get(k) or "").strip() for k in ("id", "method", "uri", "url"))
                        ):
                            continue
                        if not (str(record.get("msg") or "").strip() or str(record.get("description") or "").strip()):
                            parse_errors.append(f"Invalid Nikto CSV row {line_no}")
                            continue
                        if not record.get("references") and record.get("id"):
                            record["references"] = record["id"]
                        findings.append(self._finding(record))
                        continue
                    if line_no == 1 and (
                        (row[2].strip() and not _is_ascii_port(row[2]))
                        or (not row[2].strip() and any(c.strip() for c in row)
                            and all(c.strip().isalpha() for idx, c in enumerate(row) if idx != 2))
                    ):
                        parse_errors.append("Unknown header in Nikto CSV")
                        continue
                    # The banner row (server banner, no ID, method or URI) is not a finding.
                    if (row[0].strip() or row[1].strip()) and not any(cell.strip() for cell in row[3:6]):
                        continue
                    if row[6]:
                        findings.append(self._finding({
                            "targethostname": row[0], "ip": row[1], "port": row[2],
                            "id": row[3], "references": row[3], "method": row[4], "uri": row[5], "msg": row[6],
                        }))
                    else:
                        parse_errors.append(f"Invalid Nikto CSV row {line_no}")
                else:
                    parse_errors.append(f"Invalid Nikto CSV row {line_no}: expected 7 columns, got {len(row)}")
        else:
            if has_header:
                fieldnames = [_header_to_finding_key(name) for name in rows[0]]
                data_rows = rows[1:]
                start_line = 2
            else:
                fieldnames = ["host", "port", "id", "severity", "msg", "description"]
                data_rows = rows
                start_line = 1
            for line_no, row in enumerate(data_rows, start=start_line):
                if not row or all(not cell.strip() for cell in row):
                    continue
                if len(row) > len(fieldnames):
                    parse_errors.append(f"Invalid Nikto CSV row {line_no}")
                    continue
                if has_header and len(row) < len(fieldnames):
                    parse_errors.append(f"Invalid Nikto CSV row {line_no}")
                    continue
                if not has_header and len(row) < len(fieldnames) - 1:
                    parse_errors.append(f"Invalid Nikto CSV row {line_no}")
                    continue
                record = {fieldnames[i]: row[i] for i in range(len(row))}
                if has_header:
                    if [_header_to_finding_key(cell) for cell in row] == fieldnames:
                        continue
                    if (
                        len(fieldnames) == 7
                        and (
                            str(record.get("targethostname") or "").strip()
                            or str(record.get("hostname") or "").strip()
                            or str(record.get("ip") or "").strip()
                            or str(record.get("targetip") or "").strip()
                            or str(record.get("host") or "").strip()
                        )
                        and not any(str(record.get(k) or "").strip() for k in ("id", "method", "uri", "url"))
                    ):
                        continue
                    if not record.get("references") and record.get("id"):
                        record["references"] = record["id"]
                findings.append(self._finding(record))
        if parse_errors:
            message = "; ".join(dict.fromkeys(parse_errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings
