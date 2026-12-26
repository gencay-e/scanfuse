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
    extract_urls,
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


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class NessusParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []
        passed = 0
        try:
            context = iter(defused_et.iterparse(file_path, events=("start", "end")))

            try:
                event, root = next(context)
            except StopIteration:
                raise ValueError("Empty XML file")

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
                                value = (tag.text or "").strip()
                                if value and value != "unknown" and value not in host_ips:
                                    host_ips.append(value)
                            elif name == "host-fqdn":
                                host_fqdn = site_name(tag.text)[0] or None
                                if host_fqdn and _is_ip(host_fqdn):
                                    host_fqdn = None  # a site without a name: the report name has the IP
                            elif name == "operating-system":
                                host_os = tag.text

                    # ReportHost names are commonly DNS names even when host-ip is present
                    # without a separate host-fqdn tag. Keep a non-IP name as fallback FQDN.
                    report_name, site_path = site_name(report_host.get("name"))
                    if not host_fqdn and report_name and report_name.lower() != "unknown":
                        try:
                            ipaddress.ip_address(report_name)
                        except ValueError:
                            host_fqdn = report_name

                    if not host_ips:
                        if report_name:
                            try:
                                ipaddress.ip_address(report_name)
                                host_ips.append(report_name)
                            except ValueError:
                                host_ips.append("unknown")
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

                        port = item.get("port", "0")
                        protocol = item.get("protocol", "").lower()
                        if port != "0":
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
                            port=f"{port}/{protocol}" if port != "0" else None,
                        )
                        findings.append(finding)

                    report_host.clear()
                    root.clear()

        except ET.ParseError as e:
            message = f"Invalid XML in {file_path}: {e}"
            if findings:
                raise PartialImportError(message, findings) from e
            raise ValueError(message) from e
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

        self.notes = (f"{Path(file_path).name}: {passed} passed compliance check(s) are not in the report.",) if passed else ()
        return findings
