import ipaddress
import math
import xml.etree.ElementTree as ET

import defusedxml.ElementTree as defused_et

from scanfuse.models import Evidence, Finding, Host
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    extract_urls,
)

_COMPLIANCE = "{http://www.nessus.org/cm}compliance-"

# Score and vector elements per CVSS version, newest first.
_CVSS_FIELDS = (("cvss4_base_score", "cvss4_vector"), ("cvss3_base_score", "cvss3_vector"),
                ("cvss_base_score", "cvss_vector"))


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


class NessusParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []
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
                                host_fqdn = tag.text
                            elif name == "operating-system":
                                host_os = tag.text

                    # ReportHost names are commonly DNS names even when host-ip is present
                    # without a separate host-fqdn tag. Keep a non-IP name as fallback FQDN.
                    report_name = (report_host.get("name") or "").strip()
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
                        protocol = item.get("protocol", "")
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
                        )

                        finding = Finding(
                            title=name,
                            severity=severity,
                            description=description,
                            remediation=solution if solution else None,
                            cvss_score=cvss_val,
                            cvss_vector=cvss_vector,
                            hosts=hosts,
                            evidence=evidence_list,
                            source_tool="nessus",
                            identifiers=identifiers,
                            references=extract_urls(item.findtext("see_also", default="")),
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

        return findings
