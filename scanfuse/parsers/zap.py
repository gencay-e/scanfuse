import html
import ipaddress
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

import defusedxml.ElementTree as defused_et

from scanfuse.models import Evidence, Finding, Host, Observation, host_key
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    clean_ids,
    cve_ids,
    cwe_id,
    extract_urls,
    html_to_text,
)


def _other_info(text: str) -> str:
    """ZAP quotes parts of the page here, such as comments and scripts: remove only its own <p> and <br>."""
    text = html.unescape(re.sub(r"(?i)</?p>|<br ?/?>", "\n", text)).replace("\xa0", " ")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _is_ip(value: str) -> bool:
    text = value.strip()
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except (ValueError, AttributeError):
        return False


def _instance_location(elem: ET.Element) -> str | None:
    """URL path of one alert instance, with the parameter if there is one."""
    uri = elem.findtext("uri", default="").strip()
    if not uri:
        return None
    try:
        parts = urlsplit(uri)
        location = parts.path or "/"
        if parts.query:
            location += f"?{parts.query}"
    except ValueError:
        location = uri
    param = elem.findtext("param", default="")
    return f"{location} [{param} parameter]" if param else location


def _instance_method(elem: ET.Element) -> str | None:
    """HTTP method of one alert instance, upper case, or None."""
    return elem.findtext("method", default="").strip().upper() or None


def _instance_text(elem: ET.Element) -> str:
    """Request, parameter, attack, evidence and extra info of one alert instance."""
    uri = elem.findtext("uri", default="").strip()
    method = elem.findtext("method", default="").strip()
    lines = []
    if uri or method:
        lines.append(f"Request: {method} {uri}".replace("Request:  ", "Request: ").strip())
    for label, tag in (("Parameter", "param"), ("Attack", "attack"), ("Evidence", "evidence")):
        value = elem.findtext(tag, default="")
        if value:
            lines.append(f"{label}: {value}")
    if elem.tag == "instance":
        other = _other_info(elem.findtext("otherinfo", default=""))
        if other:
            lines.append(f"Other info: {other}")
    return "\n".join(lines)


class ZapParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []
        stopped_reasons: list[str] = []
        try:
            context = iter(defused_et.iterparse(file_path, events=("start", "end")))

            try:
                event, root = next(context)
            except StopIteration:
                raise ValueError("Empty XML file")

            if "}" in root.tag:
                root.tag = root.tag.rsplit("}", 1)[-1]
            if root.tag != "OWASPZAPReport":
                raise ValueError("Not a valid ZAP XML file (missing <OWASPZAPReport> root tag)")

            risk_map = {
                "0": "Info",
                "1": "Low",
                "2": "Medium",
                "3": "High"
            }

            for event, site_elem in context:
                if event == "start" and "}" in site_elem.tag:
                    site_elem.tag = site_elem.tag.rsplit("}", 1)[-1]
                if event == "end" and site_elem.tag == "stoppingInsight":
                    reason = " ".join((site_elem.findtext("description") or site_elem.findtext("reason") or "").split())
                    stopped_reasons.append(reason or "no reason given")
                if event == "end" and site_elem.tag == "site":
                    host_val = (site_elem.get("host") or "unknown").strip()
                    port_raw = (site_elem.get("port") or "").strip()
                    port = (
                        f"{int(port_raw)}/tcp"
                        if port_raw.isascii() and port_raw.isdigit() and len(port_raw) <= 5 and 1 <= int(port_raw) <= 65535
                        else None
                    )
                    if _is_ip(host_val):
                        bare_ip = host_val[1:-1] if host_val.startswith("[") and host_val.endswith("]") else host_val
                        host_model = Host(ip=bare_ip)
                    elif host_val and host_val.lower() != "unknown":
                        host_model = Host(ip="unknown", hostname=host_val)
                    else:
                        host_model = Host(ip="unknown")

                    alerts_elem = site_elem.find("alerts")
                    if alerts_elem is None:
                        site_elem.clear()
                        root.clear()
                        continue

                    for alert_elem in alerts_elem.findall("alertitem"):
                        # Newer reports have <name>; ZAP 1.x reports only have <alert>.
                        name = html_to_text(
                            alert_elem.findtext("name") or alert_elem.findtext("alert") or ""
                        ) or "Unknown Vulnerability"
                        riskcode = alert_elem.findtext("riskcode", default="0").strip()
                        severity = risk_map.get(riskcode, "Info")

                        desc = html_to_text(alert_elem.findtext("desc", default=""))
                        conf = alert_elem.findtext("confidence", default="").strip()
                        rel = alert_elem.findtext("reliability", default="").strip()
                        false_positive = conf == "0" or (not conf and rel == "0")
                        if false_positive:
                            severity = "Info"
                        solution = html_to_text(alert_elem.findtext("solution", default=""))
                        reference_text = html.unescape(alert_elem.findtext("reference", default=""))

                        evidence_list = []
                        if false_positive:
                            # Not in the description: ZAP lists the same alert twice when only some
                            # of its requests are false positives, and both entries are merged.
                            evidence_list.append(Evidence(
                                type="other-info",
                                data="Marked as a false positive in ZAP for at least one request.",
                            ))
                        observations: list[Observation] = []
                        site = host_key(host_model)
                        instances_elem = alert_elem.find("instances")
                        if instances_elem is not None:
                            instances = instances_elem.findall("instance")
                            if not instances and alert_elem.findtext("uri", default="").strip():
                                instances = [alert_elem]
                        else:
                            # ZAP 1.x: uri, param and attack are children of the alert itself.
                            instances = [alert_elem]
                        for inst in instances:
                            observations.append(Observation(
                                host=site, method=_instance_method(inst),
                                location=_instance_location(inst), source_tool="zap",
                            ))
                            text = _instance_text(inst)
                            if text:
                                evidence_list.append(Evidence(type="http-request", data=text))
                        other_info = _other_info(alert_elem.findtext("otherinfo", default=""))
                        if other_info:
                            evidence_list.append(Evidence(type="other-info", data=other_info))

                        plugin_id = alert_elem.findtext("pluginid", default="").strip()
                        wasc = alert_elem.findtext("wascid", default="").strip()
                        identifiers = clean_ids(
                            f"zap-plugin:{plugin_id}" if plugin_id else None,
                            cwe_id(alert_elem.findtext("cweid", default="")),
                            f"WASC-{int(wasc)}" if wasc.isascii() and wasc.isdigit() and len(wasc) <= 5 and int(wasc) > 0 else None,
                            cve_ids(reference_text),
                        )

                        finding = Finding(
                            title=name,
                            severity=severity,
                            description=desc,
                            remediation=solution if solution else None,
                            port=port,
                            observations=observations,
                            hosts=[host_model],
                            evidence=evidence_list,
                            identifiers=identifiers,
                            references=extract_urls(reference_text),
                            source_tool="zap"
                        )
                        findings.append(finding)

                    site_elem.clear()
                    root.clear()

            stopped = (
                f"ZAP stopped the scan early: {'; '.join(dict.fromkeys(stopped_reasons))}"
                if stopped_reasons else None
            )
            if stopped and findings:
                raise PartialImportError(stopped, findings)
            if stopped:
                raise ValueError(stopped)

        except ET.ParseError as e:
            message = f"Invalid XML in {file_path}: {e}"
            if stopped_reasons:
                message += f"; ZAP stopped the scan early: {'; '.join(dict.fromkeys(stopped_reasons))}"
            if findings:
                raise PartialImportError(message, findings) from e
            raise ValueError(message) from e
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

        return findings
