import csv
import ipaddress
import json
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from scanfuse.models import Evidence, Finding, Host
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_ids_from_text,
    decode_scan_text,
)
from scanfuse.parsers.csv_input import (
    detect_csv_delimiter,
    detect_csv_format,
    normalize_header,
    read_csv_rows,
)

_TESTSSL_CSV_HEADERS = frozenset({"id", "fqdn/ip", "ip", "port", "severity", "finding", "cve", "cwe"})


class TestsslParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        try:
            with open(file_path, "rb") as stream:
                head = stream.read(65536)
                is_complete = len(head) < 65536
        except OSError as exc:
            raise ValueError(f"Invalid testssl.sh JSON: {exc}") from exc
        try:
            probe = decode_scan_text(head, complete=is_complete)
        except UnicodeDecodeError:
            probe = head.decode("latin-1")
        stripped = probe.lstrip()
        if stripped and not stripped.startswith(("{", "[")) and detect_csv_format(stripped) == "testssl":
            try:
                text = decode_scan_text(Path(file_path).read_bytes())
            except (OSError, UnicodeDecodeError) as exc:
                raise ValueError(f"Invalid testssl.sh CSV: {exc}") from exc
            return self._parse_csv(text, file_path)

        try:
            data = json.loads(Path(file_path).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid testssl.sh JSON: {exc}") from exc

        if isinstance(data, list):
            items: list[Any] = data
        elif isinstance(data, dict):
            container_key = next((k for k in ("scanResult", "results", "findResults") if k in data), None)
            if container_key is not None:
                raw_items = data[container_key]
                if not isinstance(raw_items, list):
                    raise ValueError(f"Not a valid testssl.sh JSON report: '{container_key}' must be a list")
                items = raw_items
            elif any(key in data for key in ("id", "finding", "severity", "severityLevel", "findingSeverity")):
                items = [data]
            else:
                raise ValueError("Not a valid testssl.sh JSON report")
        else:
            raise ValueError("Not a valid testssl.sh JSON report")

        parse_errors: list[str] = []
        items = _flatten_pretty(items, parse_errors)
        # The pretty format has the end of the scan at the top.
        unclear_end = False
        if isinstance(data, dict) and _is_interrupted(data.get("scanTime")):
            if re.search(r"\s(--file|-iL)\b", str(data.get("Invocation"))):
                unclear_end = True
            else:
                parse_errors.append(_INTERRUPTED)

        return self._parse_items(items, file_path, unclear_end=unclear_end, parse_errors=parse_errors)

    def _parse_csv(self, text: str, file_path: str) -> list[Finding]:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        delim = detect_csv_delimiter(text, _TESTSSL_CSV_HEADERS)
        try:
            rows, parse_errors = read_csv_rows(text, delim)
        except csv.Error as exc:
            raise ValueError(f"Invalid testssl.sh CSV: {exc}") from exc
        header_idx = next((i for i, row in enumerate(rows) if row and any(c.strip() for c in row)), None)
        if header_idx is None:
            if parse_errors:
                raise ValueError(parse_errors[0])
            return []
        header = [normalize_header(cell) for cell in rows[header_idx]]
        items: list[Any] = []
        for line_no, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
            if not row or all(not cell.strip() for cell in row):
                continue
            if len(row) != len(header):
                parse_errors.append(f"Invalid testssl.sh CSV row {line_no}: expected {len(header)} columns, got {len(row)}")
                continue
            record: dict[str, Any] = {}
            for key, value in zip(header, row, strict=True):
                mapped = "ip" if key == "fqdn/ip" else key
                if mapped not in record:
                    record[mapped] = value
            items.append(record)
        return self._parse_items(items, file_path, parse_errors=parse_errors)

    def _parse_items(
        self,
        items: list[Any],
        file_path: str,
        *,
        unclear_end: bool = False,
        parse_errors: list[str] | None = None,
    ) -> list[Finding]:
        errors = list(parse_errors) if parse_errors else []
        unfinished: list[str] = []
        findings: list[Finding] = []
        severity_map = {
            "CRITICAL": "Critical",
            "HIGH": "High",
            "MEDIUM": "Medium",
            "LOW": "Low",
            "OK": "Info",
            "INFO": "Info",
        }

        for item in items:
            if not isinstance(item, dict):
                errors.append("testssl.sh entry must be an object")
                continue
            if not any(key in item for key in ("id", "finding")):
                errors.append("testssl.sh entry must contain an id or finding")
                continue
            sev_raw = str(item.get("severity") or item.get("severityLevel") or item.get("findingSeverity") or "OK").strip().upper()
            # OK/INFO/DEBUG are not findings. WARN marks a check without a result, or a notice
            # about the local OpenSSL or the command line. FATAL marks scan failure.
            if item.get("id") == "scanTime" and _is_interrupted(item.get("finding")):
                if item.get("ip") == "/":
                    unclear_end = True
                else:
                    errors.append(_INTERRUPTED)
                continue
            if (
                sev_raw in {"WARN", "WARNING"}
                and str(item.get("id")) not in {"engine_problem", "cmdline_ip-target", "QUIC"}
            ):
                unfinished.append(str(item.get("id") or item.get("finding")))
            if sev_raw in {"OK", "INFO", "DEBUG", "NONE", "WARN", "WARNING"}:
                continue
            if sev_raw == "FATAL":
                errors.append(f"testssl.sh scan failed: {item.get('finding') or item.get('id')}")
                continue
            severity = severity_map.get(sev_raw, "Info")
            id_ = str(item.get("id") or item.get("finding") or "testssl")
            finding_text = str(item.get("finding") or item.get("desc") or item.get("details") or "")
            title = id_
            description = finding_text or id_

            target_host = (
                str(item.get("ip") or "").strip()
                or str(item.get("targetHost") or "").strip()
                or str(item.get("host") or "").strip()
                or "unknown"
            )
            hostname: str | None = None
            ip = target_host
            is_url_target = target_host.lower().startswith(("http://", "https://"))
            url_port: int | None = None
            if is_url_target:
                try:
                    parsed_target = urlsplit(target_host)
                    if parsed_target.hostname:
                        target_host = parsed_target.hostname
                        ip = target_host
                    try:
                        candidate_url_port = parsed_target.port
                    except ValueError:
                        candidate_url_port = None
                    if candidate_url_port is not None and 1 <= candidate_url_port <= 65535:
                        url_port = candidate_url_port
                except ValueError:
                    pass
            if "/" in target_host:
                parts = target_host.split("/", 1)
                hostname = parts[0].strip() or None
                ip = parts[1].strip()
            elif is_url_target and target_host and target_host.lower() != "unknown":
                bare = target_host[1:-1] if target_host.startswith("[") and target_host.endswith("]") else target_host
                try:
                    ipaddress.ip_address(bare)
                    ip = bare
                except ValueError:
                    ip = "unknown"
                    hostname = target_host
            if ip.startswith("[") and ip.endswith("]") and ":" in ip:
                ip = ip[1:-1]

            port_val = item.get("port")
            port_proto = None
            if isinstance(port_val, str) and "/" in port_val:
                port_val, port_proto = port_val.split("/", 1)
                port_proto = port_proto.strip().lower() or None
            port: int | None = None
            if isinstance(port_val, float) and not math.isfinite(port_val):
                errors.append("testssl.sh port must be a finite number")
                continue
            if isinstance(port_val, bool) or (isinstance(port_val, float) and not port_val.is_integer()):
                port = None
            elif isinstance(port_val, str):
                port_text = port_val.strip()
                if port_text.isascii() and port_text.isdigit() and len(port_text) <= 5:
                    candidate = int(port_text)
                    if 1 <= candidate <= 65535:
                        port = candidate
            elif port_val is not None:
                try:
                    candidate = int(port_val)
                    if 1 <= candidate <= 65535:
                        port = candidate
                except OverflowError:
                    errors.append("testssl.sh port must be a finite number")
                    continue
                except (TypeError, ValueError):
                    port = None
            if port is None and url_port is not None:
                port = url_port

            cve_val = item.get("cve")
            cwe_val = item.get("cwe")
            identifiers = clean_ids(id_, cve_ids(cve_val), cwe_ids_from_text(cwe_val))

            findings.append(Finding(
                title=title,
                severity=severity,
                description=description,
                hosts=[Host(ip=ip or "unknown", hostname=hostname, port=port)],
                evidence=[Evidence(type="tls", data=json.dumps(item))],
                source_tool="testssl.sh",
                identifiers=identifiers,
                port=f"{port}/{port_proto}" if port is not None and port_proto else (
                    str(port) if port is not None else None
                ),
            ))
        notes = []
        if unfinished:
            names = ", ".join(unfinished[:5]) + (" ..." if len(unfinished) > 5 else "")
            notes.append(f"{Path(file_path).name}: testssl.sh has no clear result for {len(unfinished)} check(s): {names}. "
                          "With --baseline, their earlier findings count as resolved.")
        if unclear_end:
            # testssl.sh 3.2 writes this at the end of every scan with --file, also of a complete one.
            notes.append(f"{Path(file_path).name}: testssl.sh ends every --file scan with 'Scan interrupted'. "
                         "Check that all targets are in the file.")
        self.notes = tuple(notes)
        if errors:
            message = "; ".join(dict.fromkeys(errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings


_INTERRUPTED = "testssl.sh was interrupted; the checks after that are missing"


def _is_interrupted(value: object) -> bool:
    return isinstance(value, str) and "interrupted" in value.lower()


_PRETTY_CATEGORIES = frozenset({
    "pretest", "protocols", "grease", "ciphers", "pfs", "serverPreferences",
    "serverDefaults", "headerResponse", "vulnerabilities", "cipherTests",
    "browserSimulations", "clientSimulations", "fs", "rating", "singleCipher",
})


def _has_port(value: object) -> bool:
    return not isinstance(value, bool) and value is not None and str(value).strip() != ""


def _flatten_pretty(items: list[Any], parse_errors: list[str]) -> list[Any]:
    """`--jsonfile-pretty` nests the checks per target: scanResult[].{protocols,ciphers,...}[].
    Each nested check gets the target's ip and port, so it looks like a `--jsonfile` line."""
    flat: list[Any] = []
    for entry in items:
        if (
            not isinstance(entry, dict)
            or "targetHost" not in entry
            or any(key in entry for key in ("id", "finding", "severity", "severityLevel", "findingSeverity"))
        ):
            flat.append(entry)
            continue
        # With `--mx`, `targetHost` is the domain and `hostname` the mail server.
        target = str(entry.get("hostname") or entry.get("targetHost") or "").strip()
        ip = str(entry.get("ip") or "").strip()
        entry_port = entry.get("port")
        from_url = False
        if target.lower().startswith(("http://", "https://")):
            try:
                parsed_target = urlsplit(target)
                if parsed_target.hostname:
                    target = parsed_target.hostname
                    from_url = True
                try:
                    if not _has_port(entry_port) and parsed_target.port is not None and 1 <= parsed_target.port <= 65535:
                        entry_port = str(parsed_target.port)
                except ValueError:
                    pass
            except ValueError:
                pass
        bare_ip = ip[1:-1] if ip.startswith("[") and ip.endswith("]") and ":" in ip else ip
        if target and ip:
            combined = f"{target}/{ip}" if target != ip and target != bare_ip else ip
        elif ip:
            combined = ip
        elif from_url and target and target.lower() != "unknown":
            try:
                ipaddress.ip_address(target)
                combined = target
            except ValueError:
                combined = f"{target}/unknown"
        else:
            combined = target
        for key, value in entry.items():
            if not isinstance(value, list):
                if key in _PRETTY_CATEGORIES:
                    parse_errors.append(f"testssl.sh category '{key}' must be a list")
                continue
            if key not in _PRETTY_CATEGORIES and not (
                value and any(isinstance(check, dict) and "id" in check for check in value)
            ):
                continue
            for check in value:
                if isinstance(check, dict) and "id" in check:
                    merged = {**check}
                    if not merged.get("ip") and combined:
                        merged["ip"] = combined
                    if not _has_port(merged.get("port")) and _has_port(entry_port):
                        merged["port"] = entry_port
                    flat.append(merged)
                else:
                    parse_errors.append(f"testssl.sh category '{key}' entry must be an object with an id")
    return flat
