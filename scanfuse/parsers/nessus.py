import csv
import ipaddress
import math
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

import defusedxml.ElementTree as defused_et

from scanfuse.models import Evidence, Finding, Host, Observation, host_key
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    cwe_ids_from_text,
    decode_scan_text,
    extract_urls,
)
from scanfuse.parsers.csv_input import (
    detect_csv_delimiter,
    detect_csv_format,
    normalize_header,
    read_csv_rows,
)

_COMPLIANCE = "{http://www.nessus.org/cm}compliance-"

# Score and vector elements per CVSS version, newest first.
_CVSS_FIELDS = (("cvss4_base_score", "cvss4_vector"), ("cvssv4", "cvssv4_vector"),
                ("cvss3_base_score", "cvss3_vector"), ("cvssv3", "cvssv3_vector"),
                ("cvss_base_score", "cvss_vector"), ("cvss", "cvss_vector"))


def _select_nessus_cvss(item: ET.Element) -> tuple[float | None, str | None]:
    """The newest CVSS version with a valid score, with the vector of the same version. Without
    any valid score, the vector of the newest version."""
    fallback_vector: str | None = None
    for score_tag, vector_tag in _CVSS_FIELDS:
        vector = item.findtext(vector_tag, default="").strip() or None
        try:
            score = float(item.findtext(score_tag, default=""))
        except ValueError:
            score = math.nan
        if math.isfinite(score) and 0.0 <= score <= 10.0:
            return score, vector
        fallback_vector = fallback_vector or vector
    return None, fallback_vector


def site_name(value: str | None) -> tuple[str, str | None]:
    """Host name and path. Tenable Web App Scanning writes the address of the site
    (`https://shop.test/app1`) as the name of the host."""
    text = (value or "").strip()
    if not text.lower().startswith(("http://", "https://")):
        return text, None
    try:
        address = urlsplit(text)
        return address.hostname or text, address.path if address.path != "/" else None
    except ValueError:
        return text, None


def _bare_ip(value: str) -> str:
    text = value.strip()
    return text[1:-1] if text.startswith("[") and text.endswith("]") and ":" in text else text


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(_bare_ip(value))
        return True
    except ValueError:
        return False


_NESSUS_CSV_RISK = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "none": "Info",
    "info": "Info",
    "informational": "Info",
    "": "Info",
}
_NESSUS_CSV_CVSS_FIELDS = (
    (("cvss v4 base score", "cvss4 base score", "cvss v4 0 base score"),
     ("cvss v4 vector", "cvss4 vector", "cvss v4 0 vector")),
    (("cvss v3 1 base score",), ("cvss v3 1 vector",)),
    (("cvss v3 0 base score",), ("cvss v3 0 vector",)),
    (("cvss v3 base score", "cvss3 base score", "cvss3 score"),
     ("cvss v3 vector", "cvss3 vector")),
    (("cvss v2 0 base score", "cvss v2 base score", "cvss2 base score", "cvss2 score"),
     ("cvss v2 0 vector", "cvss v2 vector", "cvss2 vector")),
    (("cvss", "cvss base score", "cvss score"), ("cvss vector",)),
)


def _csv_pick(col_map: dict[str, int], row: list[str], aliases: tuple[str, ...]) -> str:
    for alias in aliases:
        idx = col_map.get(alias)
        if idx is not None and idx < len(row):
            value = row[idx].strip()
            if value:
                return value
    return ""


def _select_csv_cvss(col_map: dict[str, int], row: list[str]) -> tuple[float | None, str | None]:
    fallback_vector: str | None = None
    for score_keys, vector_keys in _NESSUS_CSV_CVSS_FIELDS:
        vector = _csv_pick(col_map, row, vector_keys) or None
        raw_score = _csv_pick(col_map, row, score_keys)
        try:
            score = float(raw_score) if raw_score else math.nan
        except ValueError:
            score = math.nan
        if math.isfinite(score) and 0.0 <= score <= 10.0:
            return score, vector
        fallback_vector = fallback_vector or vector
    return None, fallback_vector


class NessusParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        try:
            with open(file_path, "rb") as stream:
                head = stream.read(65536)
                is_complete = len(head) < 65536
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")
        try:
            probe = decode_scan_text(head, complete=is_complete)
        except UnicodeDecodeError:
            probe = head.decode("latin-1")
        stripped = probe.lstrip()
        if stripped and not stripped.startswith("<") and detect_csv_format(stripped) == "nessus":
            try:
                text = decode_scan_text(Path(file_path).read_bytes())
            except (OSError, UnicodeDecodeError) as e:
                raise ValueError(f"File I/O error reading {file_path}: {e}") from e
            return self._parse_csv(text, file_path)

        findings = []
        passed = 0
        try:
            context = iter(defused_et.iterparse(file_path, events=("start", "end")))

            try:
                event, root = next(context)
            except StopIteration:
                raise ValueError("Empty XML file")

            if "}" in root.tag:
                root.tag = root.tag.rsplit("}", 1)[-1]
            if root.tag != "NessusClientData_v2":
                raise ValueError("Not a valid Nessus file (missing <NessusClientData_v2> root tag)")

            severity_map = {
                "0": "Info",
                "1": "Low",
                "2": "Medium",
                "3": "High",
                "4": "Critical"
            }

            for event, report_host in context:
                if event == "start" and "}" in report_host.tag and not report_host.tag.startswith(_COMPLIANCE):
                    report_host.tag = report_host.tag.rsplit("}", 1)[-1]
                if event == "end" and report_host.tag == "ReportHost":
                    # Extract Host Properties
                    host_ips: list[str] = []
                    host_fqdn = None
                    host_os = None

                    host_props = report_host.find("HostProperties")
                    if host_props is not None:
                        for tag in host_props.findall("tag"):
                            name = tag.get("name")
                            if name in ("host-ip", "host-ipv6"):
                                value = _bare_ip(tag.text or "")
                                if value and value.lower() != "unknown" and value not in host_ips:
                                    host_ips.append(value)
                            elif name == "host-fqdn":
                                candidate_fqdn = site_name(tag.text)[0] or None
                                if candidate_fqdn and not _is_ip(candidate_fqdn):
                                    host_fqdn = candidate_fqdn
                            elif name == "operating-system":
                                host_os = tag.text

                    # ReportHost names are commonly DNS names even when host-ip is present
                    # without a separate host-fqdn tag. Keep a non-IP name as fallback FQDN.
                    report_name, site_path = site_name(report_host.get("name"))
                    if not host_fqdn and report_name and report_name.lower() != "unknown":
                        if not _is_ip(report_name):
                            host_fqdn = report_name

                    if not host_ips:
                        if report_name and _is_ip(report_name):
                            host_ips.append(_bare_ip(report_name))
                        else:
                            host_ips.append("unknown")

                    hosts = [Host(ip=ip, hostname=host_fqdn, os=host_os) for ip in host_ips]

                    # Extract Report Items (Findings)
                    for item in report_host.findall("ReportItem"):
                        # A passed check is no finding. It would merge with the same check that
                        # failed on another host, and that host would count as affected.
                        if item.findtext(f"{_COMPLIANCE}result", default="").strip().upper() == "PASSED":
                            passed += 1
                            continue
                        sev_num = item.get("severity", "0")
                        severity = severity_map.get(sev_num, "Info")

                        # Every check of a compliance scan has the same plugin name and id.
                        check = item.findtext(f"{_COMPLIANCE}check-name", default="").strip()
                        name = check or item.get("pluginName", "Unknown Plugin")

                        description = item.findtext("description", default="").strip()
                        synopsis = item.findtext("synopsis", default="").strip()
                        if synopsis and synopsis not in description:
                            description = f"{synopsis}\n\n{description}".strip()
                        solution = (item.findtext("solution", default="").strip()
                                    or item.findtext(f"{_COMPLIANCE}solution", default="").strip())
                        if solution.lower() in ("n/a", "none", "na"):
                            solution = ""
                        plugin_output = item.findtext("plugin_output", default="").strip()
                        cvss_val, cvss_vector = _select_nessus_cvss(item)

                        evidence_list = []

                        port = (item.get("port") or "0").strip()
                        protocol = item.get("protocol", "").lower()
                        if port and port != "0":
                            port_text = f"Port: {port}/{protocol}"
                            svc_name = item.get("svc_name")
                            if svc_name:
                                port_text += f"\nService: {svc_name}"
                            evidence_list.append(Evidence(type="port-info", data=port_text))

                        if plugin_output:
                            evidence_list.append(Evidence(type="plugin-output", data=plugin_output))

                        compliance = [
                            f"{label}: {value}"
                            for label, tag in (("Result", "result"), ("Actual value", "actual-value"),
                                               ("Policy value", "policy-value"), ("Info", "info"))
                            if (value := item.findtext(_COMPLIANCE + tag, default="").strip())
                        ]
                        if compliance:
                            evidence_list.append(Evidence(type="compliance", data="\n".join(compliance)))

                        plugin_id = item.get("pluginID")
                        identifiers = clean_ids(
                            f"nessus-plugin:{plugin_id}" if plugin_id else None,
                            cve_ids([c.text for c in item.findall("cve")]),
                            [cwe_id(c.text) for c in item.findall("cwe")],
                            cwe_ids_from_text(*(x.text for x in item.findall("xref"))),
                        )

                        finding = Finding(
                            title=name,
                            severity=severity,
                            description=description,
                            remediation=solution if solution else None,
                            cvss_score=cvss_val,
                            cvss_vector=cvss_vector,
                            hosts=hosts,
                            observations=[Observation(host=host_key(host), location=site_path, source_tool="nessus")
                                          for host in hosts] if site_path else [],
                            evidence=evidence_list,
                            source_tool="nessus",
                            identifiers=identifiers,
                            references=extract_urls([link.text for link in item.findall("see_also")]),
                            port=f"{port}/{protocol}" if port and port != "0" else None,
                        )
                        findings.append(finding)

                    report_host.clear()
                    root.clear()

        except ET.ParseError as e:
            self.notes = (f"{Path(file_path).name}: {passed} passed compliance check(s) are not in the report.",) if passed else ()
            message = f"Invalid XML in {file_path}: {e}"
            if findings:
                raise PartialImportError(message, findings) from e
            raise ValueError(message) from e
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

        self.notes = (f"{Path(file_path).name}: {passed} passed compliance check(s) are not in the report.",) if passed else ()
        return findings

    def _parse_csv(self, text: str, file_path: str) -> list[Finding]:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        delim = detect_csv_delimiter(text)
        try:
            rows, parse_errors = read_csv_rows(text, delim)
        except csv.Error as exc:
            raise ValueError(f"Invalid Nessus CSV in {file_path}: {exc}") from exc
        header_idx = next((i for i, row in enumerate(rows) if row and any(c.strip() for c in row)), None)
        if header_idx is None:
            if parse_errors:
                raise ValueError(parse_errors[0])
            return []
        header = rows[header_idx]
        col_map: dict[str, int] = {}
        for idx, cell in enumerate(header):
            col_map.setdefault(normalize_header(cell), idx)

        findings: list[Finding] = []
        passed = 0
        expected_cols = len(header)
        for line_no, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
            if not row or all(not cell.strip() for cell in row):
                continue
            if len(row) != expected_cols:
                parse_errors.append(f"Invalid Nessus CSV row {line_no}: expected {expected_cols} columns, got {len(row)}")
                continue
            if _csv_pick(col_map, row, ("compliance result",)).upper() == "PASSED":
                passed += 1
                continue
            raw_risk = _csv_pick(col_map, row, ("risk", "severity", "risk factor"))
            severity = _NESSUS_CSV_RISK.get(raw_risk.lower())
            if severity is None:
                parse_errors.append(f"Invalid Nessus CSV row {line_no}: unknown risk {raw_risk!r}")
                continue
            name = _csv_pick(col_map, row, ("name", "plugin name", "definition name")) or "Unknown Plugin"
            synopsis = _csv_pick(col_map, row, ("synopsis", "definition synopsis"))
            description = _csv_pick(col_map, row, ("description", "definition description"))
            if synopsis and synopsis not in description:
                description = f"{synopsis}\n\n{description}".strip()
            solution = _csv_pick(col_map, row, ("solution", "definition solution"))
            if solution.lower() in ("n/a", "none", "na"):
                solution = ""
            plugin_output = _csv_pick(col_map, row, ("plugin output", "plugin text", "output"))
            cvss_val, cvss_vector = _select_csv_cvss(col_map, row)

            raw_ip4 = _csv_pick(col_map, row, ("ip address", "asset ipv4", "ip"))
            raw_ip6 = _csv_pick(col_map, row, ("asset ipv6",))
            raw_dns = _csv_pick(col_map, row, ("dns name", "fqdn", "netbios name", "asset name", "hostname"))
            raw_host = _csv_pick(col_map, row, ("host", "target"))
            raw_uri = _csv_pick(col_map, row, ("uri", "url"))
            host_name_clean, host_path = site_name(raw_host)
            dns_clean, dns_path = site_name(raw_dns)
            _, uri_path = site_name(raw_uri)
            site_path = uri_path or host_path or dns_path

            # Prefer explicit IP columns over host_name_clean when at least one IP column matched.
            explicit_ips = list(dict.fromkeys(_bare_ip(v) for v in (raw_ip4, raw_ip6) if v and _is_ip(v)))
            if explicit_ips:
                ip_vals = explicit_ips
            elif host_name_clean and _is_ip(host_name_clean):
                ip_vals = [_bare_ip(host_name_clean)]
            else:
                ip_vals = ["unknown"]
            hostname: str | None = None
            if dns_clean and not _is_ip(dns_clean) and dns_clean.lower() != "unknown":
                hostname = dns_clean
            elif host_name_clean and not _is_ip(host_name_clean) and host_name_clean.lower() != "unknown":
                hostname = host_name_clean
            hosts = [Host(ip=ip_val, hostname=hostname) for ip_val in ip_vals]

            evidence_list: list[Evidence] = []
            port_raw = _csv_pick(col_map, row, ("port",))
            protocol = _csv_pick(col_map, row, ("protocol",)).lower() or "tcp"
            port_str: str | None = None
            if port_raw and port_raw != "0":
                port_digits = port_raw.split("/", 1)[0].strip()
                if port_digits.isascii() and port_digits.isdigit() and len(port_digits) <= 5 and 1 <= int(port_digits) <= 65535:
                    if "/" in port_raw:
                        protocol = port_raw.split("/", 1)[1].strip().lower() or protocol
                    port_str = f"{int(port_digits)}/{protocol}"
                    evidence_list.append(Evidence(type="port-info", data=f"Port: {port_str}"))
            if plugin_output:
                evidence_list.append(Evidence(type="plugin-output", data=plugin_output))

            plugin_id = _csv_pick(col_map, row, ("plugin id", "definition id", "plugin"))
            raw_cwe = _csv_pick(col_map, row, ("cwe", "definition cwe"))
            cwes = [cwe_id(part) for part in raw_cwe.replace(";", ",").split(",")]
            identifiers = clean_ids(
                f"nessus-plugin:{plugin_id}" if plugin_id else None,
                cve_ids(_csv_pick(col_map, row, ("cve", "definition cve"))),
                cwes,
                cwe_ids_from_text(raw_cwe, _csv_pick(col_map, row, ("xref", "cross references"))),
            )
            references = extract_urls(_csv_pick(col_map, row, ("see also", "definition see also")))
            observations = (
                [Observation(host=host_key(h), location=site_path, source_tool="nessus") for h in hosts]
                if site_path else []
            )
            findings.append(Finding(
                title=name,
                severity=severity,
                description=description,
                remediation=solution or None,
                cvss_score=cvss_val,
                cvss_vector=cvss_vector,
                hosts=hosts,
                observations=observations,
                evidence=evidence_list,
                source_tool="nessus",
                identifiers=identifiers,
                references=references,
                port=port_str,
            ))

        self.notes = (f"{Path(file_path).name}: {passed} passed compliance check(s) are not in the report.",) if passed else ()
        if parse_errors:
            message = "; ".join(dict.fromkeys(parse_errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings
