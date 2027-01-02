import ipaddress
import json
import math
from urllib.parse import urlsplit

from pydantic import ValidationError

from scanfuse.models import Evidence, Finding, Host, Observation, host_key
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    cwe_ids_from_text,
    extract_urls,
    has_explicit_url_port,
)


class NucleiParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        try:
            return self._parse(file_path)
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid Nuclei text encoding: {exc}") from exc

    def _parse(self, file_path: str) -> list[Finding]:
        findings = []
        invalid_lines: list[int] = []
        unmatched = False
        saw_non_empty = False
        saw_recursion = False

        with open(file_path, encoding="utf-8-sig") as f:
            for line_idx, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                saw_non_empty = True

                try:
                    data = json.loads(line)
                    if not self._looks_like_nuclei(data):
                        invalid_lines.append(line_idx)
                        continue
                    if _is_unmatched(data):
                        unmatched = True
                        continue
                    findings.append(self._parse_dict(data))
                except RecursionError:
                    saw_recursion = True
                    invalid_lines.append(line_idx)
                except (json.JSONDecodeError, ValidationError, ValueError, TypeError, AttributeError):
                    invalid_lines.append(line_idx)

        # Nuclei writes an empty file when nothing matched.
        if not findings and not invalid_lines and (unmatched or not saw_non_empty):
            return []
        if not findings or invalid_lines:
            # Fallback: maybe it's a JSON array instead of JSONL
            with open(file_path, encoding="utf-8-sig") as f:
                try:
                    data = json.load(f)
                    if isinstance(data, list):
                        if not data:
                            return []
                        findings = []
                        invalid_items = []
                        for index, item in enumerate(data, start=1):
                            if not self._looks_like_nuclei(item):
                                invalid_items.append(index)
                                continue
                            if _is_unmatched(item):
                                unmatched = True
                                continue
                            try:
                                findings.append(self._parse_dict(item))
                            except (ValidationError, ValueError, TypeError, AttributeError):
                                invalid_items.append(index)
                        if findings and invalid_items:
                            raise PartialImportError(
                                f"Invalid Nuclei finding at array position {invalid_items[0]}",
                                findings,
                            )
                        if unmatched and not findings and not invalid_items:
                            return []
                    elif self._looks_like_nuclei(data):
                        if _is_unmatched(data):
                            return []
                        try:
                            findings = [self._parse_dict(data)]
                        except (ValidationError, ValueError, TypeError, AttributeError):
                            pass
                    invalid_lines = []
                except PartialImportError:
                    raise
                except RecursionError:
                    saw_recursion = True
                except (json.JSONDecodeError, ValueError):
                    pass
            if not findings:
                if saw_recursion:
                    raise RecursionError("JSON nesting is too deep")
                raise ValueError("Not a valid Nuclei JSON/JSONL file. The file may be cut off. If it is another tool's output, set --format.")

        if invalid_lines:
            raise PartialImportError(f"Invalid JSON on line {invalid_lines[0]}", findings)

        return findings

    @staticmethod
    def _looks_like_nuclei(data: object) -> bool:
        """A Nuclei result has at least one of these keys. Other JSON objects are not findings;
        Postman/OpenAPI files have an `info` as well, and `-stats-json` emits run counters."""
        if not isinstance(data, dict):
            return False
        if {"duration", "rps", "requests"} <= data.keys():
            return False
        if any(key in data for key in ("template-id", "templateID", "matched-at")):
            return True
        matched = data.get("matched")
        if isinstance(matched, str) and any(token in matched for token in ("://", ":", "/")):
            return True
        return isinstance(data.get("info"), dict) and not any(
            key in data for key in ("item", "openapi", "swagger", "paths")
        )

    def _parse_dict(self, data: dict) -> Finding:
        # Older Nuclei versions used other names.
        data = {_OLD_KEYS.get(key, key): value for key, value in data.items()}
        info = data.get("info")
        if not isinstance(info, dict):
            info = {}
        template_id = str(data.get("template-id") or "unknown")
        name = str(info.get("name") or template_id or "unknown")

        severity_raw = info.get("severity") or "info"
        if not isinstance(severity_raw, str):
            severity_raw = str(severity_raw)
        severity_raw = severity_raw.lower()

        # Map Nuclei severity to Finding severity model
        severity_map = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
            "unknown": "Info"
        }
        severity = severity_map.get(severity_raw, "Info")

        description = info.get("description") or f"Nuclei template {template_id} matched."
        remediation = info.get("remediation")
        if not isinstance(description, str):
            description = str(description)
        if remediation is not None and not isinstance(remediation, str):
            remediation = str(remediation)

        classification = info.get("classification")
        if not isinstance(classification, dict):
            classification = {}
        cvss_score_raw = classification.get("cvss-score")
        try:
            cvss_score = (
                float(cvss_score_raw)
                if cvss_score_raw is not None and not isinstance(cvss_score_raw, bool)
                else None
            )
            if cvss_score is not None and (not math.isfinite(cvss_score) or cvss_score < 0.0 or cvss_score > 10.0):
                cvss_score = None
        except (ValueError, TypeError, OverflowError):
            cvss_score = None

        cvss_vector = classification.get("cvss-metrics")
        if not isinstance(cvss_vector, str):
            cvss_vector = None

        # Handle host extraction (URLs, host:port, [ipv6]:port, bare IPv4/IPv6/hostname)
        ip = data.get("ip")
        host_raw = data.get("host")
        if host_raw is not None and not isinstance(host_raw, str):
            raise ValueError("Nuclei 'host' must be a string")
        matched_at = data.get("matched-at") or data.get("matched") or data.get("url")
        if isinstance(matched_at, str) and matched_at.startswith(("/http://", "/https://")):
            matched_at = matched_at[1:]  # as some versions write `url`
        hostname = None
        host_val, host_port, host_is_url = (
            split_endpoint(host_raw) if isinstance(host_raw, str) else (None, None, False)
        )
        matched_host, matched_port, matched_is_url = (
            split_endpoint(matched_at) if isinstance(matched_at, str) else (None, None, False)
        )
        port = host_port
        transport = "udp" if str(data.get("protocol") or "").strip().lower() == "udp" else "tcp"
        raw_port = data.get("port")
        if port is None and raw_port is not None and not isinstance(raw_port, bool):
            raw_port_str = str(raw_port)
            parsed_raw_port = _ascii_port(raw_port_str)
            if parsed_raw_port is not None:
                port = parsed_raw_port
                if "/" in raw_port_str:
                    suffix = raw_port_str.split("/", 1)[1].strip().lower()
                    if suffix in {"tcp", "udp"}:
                        transport = suffix
        # `host` and `port` are the target. What was checked can have another port on the same host:
        # a template with its own port (`{{Host}}:8009`) or a redirect to https.
        same_host = matched_host and matched_host.casefold() in {str(n).casefold() for n in (host_val, ip) if n}
        if same_host or port is None:
            if matched_port is not None:
                port = matched_port
            elif matched_is_url and matched_host and not has_explicit_url_port(str(matched_at)):
                port = 443 if str(matched_at).strip().lower().startswith("https:") else 80
        if port is None:
            for endpoint in (matched_at, host_raw):
                if isinstance(endpoint, str):
                    try:
                        parsed_endpoint = urlsplit(endpoint.strip())
                        if (parsed_endpoint.scheme in {"http", "https"} and parsed_endpoint.hostname
                                and not has_explicit_url_port(endpoint)):
                            port = 443 if parsed_endpoint.scheme == "https" else 80
                            break
                    except ValueError:
                        continue

        if not ip and host_val:
            if _is_ip(host_val):
                ip = host_val
            else:
                ip = "unknown"
                hostname = host_val
        elif host_val and ip and host_val != ip:
            hostname = host_val
        elif not host_val and matched_host and not _is_ip(matched_host):
            hostname = matched_host
        if not ip:
            ip = "unknown"
        if ip == "unknown" and not hostname and matched_host:
            if _is_ip(matched_host):
                ip = matched_host
            else:
                hostname = matched_host
        host_model = Host(ip=str(ip), hostname=hostname, port=port)

        # Handle evidence
        evidence_list = []
        req = data.get("request")
        resp = data.get("response")

        if req or resp:
            ev_text = ""
            if req:
                ev_text += f"Request:\n{req}\n"
            if resp:
                ev_text += f"\nResponse:\n{resp}"
            evidence_list.append(Evidence(type="http-request", data=ev_text.strip()))
        # A redirect can lead to another host than the target.
        elsewhere = matched_host and matched_host.casefold() not in {
            str(name).casefold() for name in (ip, hostname, host_val)
        }
        if matched_at and (elsewhere or not (req or resp)):
            evidence_list.append(Evidence(type="match", data=f"Matched at: {matched_at}"))

        # One template can report several results at the same URL that differ only here, for
        # example one per missing header. They merge into one finding, so each needs its evidence.
        details = [
            f"{label}: {data[key]}"
            for label, key in (("Matcher", "matcher-name"), ("Extractor", "extractor-name"))
            if data.get(key)
        ]
        extracted = data.get("extracted-results")
        if extracted:
            values = extracted if isinstance(extracted, list) else [extracted]
            details.append("Extracted: " + ", ".join(str(value) for value in values))
        if details:
            evidence_list.append(Evidence(type="matcher", data="\n".join(details)))

        cwe_raw = classification.get("cwe-id")
        cwe_items = cwe_raw if isinstance(cwe_raw, list) else [cwe_raw]
        cwes: list[str] = []
        for c in cwe_items:
            normalized = cwe_id(c)
            if normalized:
                cwes.append(normalized)
            else:
                cwes.extend(cwe_ids_from_text(c))
        identifiers = clean_ids(
            f"nuclei-template:{template_id}" if data.get("template-id") else None,
            cve_ids(classification.get("cve-id")) or cve_ids(template_id),
            cwes,
        )

        # Web templates match at a URL; network templates match at host:port, which has no path.
        location = None
        if isinstance(matched_at, str) and matched_at.lower().startswith(("http://", "https://")):
            try:
                parsed = urlsplit(matched_at.strip())
                location = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            except ValueError:
                location = None

        return Finding(
            title=name,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            description=description,
            remediation=remediation,
            hosts=[host_model],
            observations=[Observation(host=host_key(host_model), location=location, source_tool="nuclei")],
            evidence=evidence_list,
            identifiers=identifiers,
            references=extract_urls(info.get("reference")),
            port=f"{port}/{transport}" if port is not None else None,
            source_tool="nuclei"
        )


_OLD_KEYS = {"templateID": "template-id", "matched": "matched-at", "matcher_name": "matcher-name",
             "extractor_name": "extractor-name", "extracted_results": "extracted-results"}


def _is_unmatched(data: dict) -> bool:
    """With `-matcher-status` Nuclei also writes a result for every template that did not match."""
    return data.get("matcher-status") is False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ascii_port(value: str) -> int | None:
    text = value.split("/", 1)[0]
    if text.isascii() and text.isdigit() and len(text) <= 5:
        candidate = int(text)
        if 1 <= candidate <= 65535:
            return candidate
    return None


def split_endpoint(raw: str) -> tuple[str | None, int | None, bool]:
    """Return `(host, port, is_http_url)` from a URL or network `host:port` string."""
    text = raw.strip()
    if not text:
        return None, None, False
    is_http = text.lower().startswith(("http://", "https://"))
    if "://" in text:
        try:
            parsed = urlsplit(text)
            hostname = parsed.hostname
        except ValueError:
            return None, None, is_http
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is not None and not 1 <= port <= 65535:
            port = None
        return hostname, port, is_http
    if text.startswith("["):
        if "]:" in text:
            host_part, _, port_part = text[1:].partition("]:")
            return host_part or None, _ascii_port(port_part), False
        if text.endswith("]"):
            return text[1:-1] or None, None, False
    if text.count(":") == 1:
        host_part, _, port_part = text.partition(":")
        port_num = _ascii_port(port_part)
        if port_num is not None:
            return host_part or None, port_num, False
    return text, None, False
