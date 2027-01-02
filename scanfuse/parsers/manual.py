import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from scanfuse.config import read_yaml, require_text
from scanfuse.models import SEVERITIES, Evidence, Finding, Host, Observation
from scanfuse.parsers.base import (
    HTTP_METHOD_PREFIX,
    BaseParser,
    PartialImportError,
    clean_ids,
    cwe_id,
    decode_scan_text,
    extract_urls,
)
from scanfuse.utils import cvss_version

_KEYS = {
    "title", "severity", "description", "remediation", "hosts", "port", "locations", "cvss_score",
    "cvss_vector", "identifiers", "references", "tags", "evidence",
}
_PORT = re.compile(r"([0-9]{1,5})(?:/(tcp|udp))?", re.IGNORECASE)


class ManualParser(BaseParser):
    """Findings that a tester wrote down in a YAML file."""

    def parse(self, file_path: str) -> list[Finding]:
        try:
            data = read_yaml(decode_scan_text(Path(file_path).read_bytes()))
        except ValueError as exc:
            raise ValueError(f"{file_path}: {exc}") from exc
        if not isinstance(data, dict) or set(data) != {"findings"} or not isinstance(data["findings"], list):
            raise ValueError(f"{file_path}: a file with manual findings must contain a 'findings' list and nothing else")
        findings: list[Finding] = []
        errors: list[str] = []
        for number, item in enumerate(data["findings"], 1):
            try:
                findings.append(_finding(item))
            except ValueError as exc:
                errors.append(f"Finding {number}: {exc}")
        if errors:
            raise PartialImportError("; ".join(errors), findings)
        return findings


def _finding(item: object) -> Finding:
    if not isinstance(item, dict):
        raise ValueError("must be a mapping")
    if unknown := sorted(str(key) for key in set(item) - _KEYS):
        raise ValueError(f"unknown field(s): {', '.join(unknown)}")
    severity = {name.lower(): name for name in SEVERITIES}.get(require_text(item.get("severity"), "severity").lower())
    if severity is None:
        raise ValueError(f"severity must be one of: {', '.join(SEVERITIES)}")
    vector = _optional_text(item, "cvss_vector")
    if vector is not None and cvss_version(vector) is None:
        raise ValueError("cvss_vector is not a CVSS vector")

    hosts = [_host(entry) for entry in _list(item, "hosts")]
    names: list[str | None] = [_key(host) for host in hosts]
    port = _port(item.get("port"))
    observations: list[Observation] = []
    url_ports: set[str] = set()
    for text in _texts(item, "locations"):
        match = re.fullmatch(HTTP_METHOD_PREFIX.pattern, text, re.DOTALL)
        method, place = (match[1], match[2]) if match else (None, text)
        if not place.lower().startswith(("http://", "https://")):
            observations += [Observation(host=name, method=method, location=place, source_tool="manual") for name in names or [None]]
            continue
        try:
            url = urlsplit(place)
            raw_port = url.port
            if raw_port is not None and not 1 <= raw_port <= 65535:
                raise ValueError("locations contains an invalid URL")
            name, url_port = url.hostname, raw_port if raw_port is not None else (443 if url.scheme.lower() == "https" else 80)
        except ValueError as exc:
            raise ValueError("locations contains an invalid URL") from exc
        if not name:
            raise ValueError("locations contains a URL without a host")
        url_ports.add(f"{url_port}/tcp")
        candidate = _host(name)
        host = next(
            (
                h for h in hosts
                if (candidate.ip != "unknown" and candidate.ip.lower() == h.ip.lower())
                or (candidate.hostname and candidate.hostname.lower() == (h.hostname or "").lower())
            ),
            None,
        )
        if host is None:
            host = candidate
            hosts.append(host)
        observations.append(Observation(host=_key(host), method=method, source_tool="manual",
                                        location=(url.path or "/") + (f"?{url.query}" if url.query else "")
                                        + (f"#{url.fragment}" if url.fragment else "")))
    if len(url_ports | ({port} if port else set())) > 1:
        raise ValueError("a finding has one port: write a finding of its own for each port of the URLs in locations")
    if url_ports:
        port = url_ports.pop()

    references = _texts(item, "references")
    if any(extract_urls(ref, in_text=False) != [ref] for ref in references):
        raise ValueError("references must be http or https addresses")
    return Finding(
        title=" ".join(require_text(item.get("title"), "title").split()),
        severity=severity,
        description=require_text(item.get("description"), "description"),
        remediation=_optional_text(item, "remediation"),
        cvss_score=_score(item.get("cvss_score")),
        cvss_vector=vector,
        hosts=hosts,
        port=port,
        observations=observations,
        evidence=[_evidence(entry) for entry in _list(item, "evidence")],
        source_tool="manual",
        identifiers=clean_ids([_identifier(text) for text in _texts(item, "identifiers")]),
        references=references,
        tags=_texts(item, "tags"),
    )


def _optional_text(item: dict[Any, Any], key: str) -> str | None:
    return None if item.get(key) is None else require_text(item[key], key)


def _list(item: dict[Any, Any], key: str) -> list[Any]:
    """A list, or a single entry without the list around it."""
    value = item.get(key)
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _texts(item: dict[Any, Any], key: str) -> list[str]:
    return [require_text(entry, key) for entry in _list(item, key)]


def _host(entry: object) -> Host:
    """An IP, a host name, or a mapping with both."""
    if isinstance(entry, dict):
        if not entry or set(entry) - {"ip", "hostname"}:
            raise ValueError("a host mapping can have ip and hostname")
        ip = _optional_text(entry, "ip")
        if ip is not None and _host(ip).ip == "unknown":
            raise ValueError("the ip of a host is not an IP address")
        hostname = _optional_text(entry, "hostname")
        if ip is None and hostname is None:
            raise ValueError("a host needs an ip or a hostname")
        if hostname is not None:
            _host(hostname)
        return Host(ip=_host(ip).ip if ip else "unknown", hostname=hostname)
    text = require_text(entry, "hosts")
    if any(char.isspace() or char == "/" for char in text):
        raise ValueError("a host must be an IP address or a host name; addresses with a path belong into locations")
    bare = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        return Host(ip=str(ipaddress.ip_address(bare)))
    except ValueError:
        return Host(ip="unknown", hostname=text)


def _key(host: Host) -> str | None:
    return host.hostname if host.ip == "unknown" else host.ip


def _port(value: object) -> str | None:
    if value is None:
        return None
    match = _PORT.fullmatch(str(value).strip()) if isinstance(value, (int, str)) and not isinstance(value, bool) else None
    if match is None or not 1 <= int(match[1]) <= 65535:
        raise ValueError("port must be a number from 1 to 65535, with /tcp or /udp if needed")
    return f"{int(match[1])}/{(match[2] or 'tcp').lower()}"


def _score(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10:
        raise ValueError("cvss_score must be a number from 0 to 10")
    return float(value)


def _identifier(text: str) -> str:
    """Written like the scanner ids, so that the same problem can merge."""
    if text.upper().startswith("CWE-"):
        return cwe_id(text) or text
    return text.upper() if text.upper().startswith("CVE-") else text


def _evidence(entry: object) -> Evidence:
    if not isinstance(entry, dict):
        return Evidence(type="manual", data=require_text(entry, "evidence"))
    if set(entry) - {"type", "data", "code"}:
        raise ValueError("evidence can have type, data and code")
    return Evidence(type=_optional_text(entry, "type") or "manual", data=require_text(entry.get("data"), "evidence.data"),
                    code=_optional_text(entry, "code"))
