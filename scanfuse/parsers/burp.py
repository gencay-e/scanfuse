import base64
import binascii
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
    cwe_ids_from_text,
    extract_urls,
    html_to_text,
)


def _request_method(attribute: str | None, request: str) -> str | None:
    """HTTP method of a request: the `method` attribute, else the first word of the request line."""
    if attribute and attribute.strip():
        return attribute.strip().upper()
    match = re.match(r"\s*([A-Za-z]+) \S+ HTTP/", request)
    return match.group(1).upper() if match else None


_EXTRA_EVIDENCE = ("issueDetailItems", "collaboratorEvent", "infiltratorEvent", "staticAnalysis", "dynamicAnalysis")


def _element_text(element: ET.Element) -> str:
    """`name: text` of every descendant with text, one per line. Base64 content is decoded."""
    lines = []
    for child in element.iter():
        value = (child.text or "").strip()
        if not value:
            continue
        if child.get("base64") == "true":
            try:
                value = base64.b64decode("".join(value.split()), validate=True).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                pass
        elif child.tag == "issueDetailItem":  # the only HTML field; a proof of concept must stay as it is
            value = html_to_text(value)
        lines.append(f"{child.tag}: {value}")
    return "\n".join(lines)


class BurpParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []
        try:
            context = iter(defused_et.iterparse(file_path, events=("start", "end")))

            try:
                event, root = next(context)
            except StopIteration:
                raise ValueError("Empty XML file")

            if root.tag != "issues":
                raise ValueError("Not a valid Burp XML file (missing <issues> root tag)")

            for event, issue_elem in context:
                if event == "end" and issue_elem.tag == "issue":
                    name = html_to_text(issue_elem.findtext("name", default="")) or "Unknown Vulnerability"
                    severity_raw = issue_elem.findtext("severity", default="Information")

                    # Map Burp severity to Finding severity model
                    severity_map = {
                        "Critical": "Critical",
                        "High": "High",
                        "Medium": "Medium",
                        "Low": "Low",
                        "Information": "Info",
                        "False positive": "Info"
                    }
                    severity = severity_map.get(severity_raw, "Info")

                    host_elem = issue_elem.find("host")
                    ip = (host_elem.get("ip") or "unknown") if host_elem is not None else "unknown"
                    host_value = host_elem.text.strip() if host_elem is not None and host_elem.text else None
                    hostname = host_value
                    if host_value:
                        try:
                            parsed_host = urlsplit(host_value)
                            if parsed_host.scheme in {"http", "https"} and parsed_host.hostname:
                                hostname = parsed_host.hostname
                        except ValueError:
                            pass
                    port = None
                    if hostname:
                        try:
                            u = urlsplit(host_value or hostname)
                            if u.port:
                                port = f"{u.port}/tcp"
                            elif u.scheme == "https":
                                port = "443/tcp"
                            elif u.scheme == "http":
                                port = "80/tcp"
                        except (ValueError, TypeError):
                            port = None
                    host_model = Host(ip=ip, hostname=hostname)

                    # Burp writes HTML into these fields. scanfuse keeps the text.
                    bg = html_to_text(issue_elem.findtext("issueBackground", default=""))
                    detail = html_to_text(issue_elem.findtext("issueDetail", default=""))
                    desc = "\n\n".join(part for part in (detail, bg) if part)

                    remediation = "\n\n".join(
                        part for part in (
                            html_to_text(issue_elem.findtext("remediationBackground", default="")),
                            html_to_text(issue_elem.findtext("remediationDetail", default="")),
                        ) if part
                    )

                    evidence_list = []

                    path = issue_elem.findtext("path", default="").strip()
                    if path:
                        evidence_list.append(Evidence(type="path", data=path))
                    location = issue_elem.findtext("location", default="").strip()
                    confidence = issue_elem.findtext("confidence", default="").strip()
                    meta = []
                    if severity_raw == "False positive":
                        meta.append(f"Marked as a false positive in Burp: {location or path or 'no path given'}")
                    if meta or confidence or (location and location != path):
                        if confidence:
                            meta.append(f"Confidence: {confidence}")
                        if location and location != path:
                            meta.append(f"Location: {location}")
                        evidence_list.append(Evidence(type="burp-details", data="\n".join(meta)))

                    req_resps = issue_elem.findall("requestresponse")
                    methods: set[str | None] = set()
                    for rr in req_resps:
                        req_elem = rr.find("request")
                        res_elem = rr.find("response")

                        text = ""
                        if req_elem is not None and req_elem.text:
                            req_data = req_elem.text
                            if req_elem.get("base64") == "true":
                                try:
                                    req_data = base64.b64decode(
                                        "".join(req_data.split()), validate=True,
                                    ).decode("utf-8", errors="replace")
                                except (binascii.Error, ValueError):
                                    pass
                            text += f"Request:\n{req_data}\n\n"
                            methods.add(_request_method(req_elem.get("method"), req_data))

                        if res_elem is not None and res_elem.text:
                            res_data = res_elem.text
                            if res_elem.get("base64") == "true":
                                try:
                                    res_data = base64.b64decode(
                                        "".join(res_data.split()), validate=True,
                                    ).decode("utf-8", errors="replace")
                                except (binascii.Error, ValueError):
                                    pass
                            text += f"Response:\n{res_data}"

                        if text.strip():
                            evidence_list.append(Evidence(type="http-request", data=text.strip()))

                    # The proof of out-of-band, DOM and grouped issues is not in <requestresponse>.
                    for tag in _EXTRA_EVIDENCE:
                        for extra in issue_elem.findall(tag):
                            text = _element_text(extra)
                            if text:
                                evidence_list.append(Evidence(type="burp-details", data=f"{tag}:\n{text}"))

                    type_id = issue_elem.findtext("type", default="").strip()
                    references_html = issue_elem.findtext("references", default="")
                    classifications = issue_elem.findtext("vulnerabilityClassifications", default="")
                    identifiers = clean_ids(
                        f"burp-type:{type_id}" if type_id else None,
                        cwe_ids_from_text(classifications, references_html),
                        cve_ids(classifications + " " + references_html),
                    )

                    finding = Finding(
                        title=name,
                        severity=severity,
                        description=desc,
                        remediation=remediation if remediation else None,
                        port=port,
                        observations=[Observation(
                            host=host_key(host_model),
                            # Only if every request of the issue used the same method.
                            method=next(iter(methods)) if len(methods) == 1 else None,
                            location=(location or path) or None,
                            source_tool="burp",
                        )],
                        hosts=[host_model],
                        evidence=evidence_list,
                        identifiers=identifiers,
                        references=extract_urls(references_html, classifications),
                        source_tool="burp"
                    )
                    findings.append(finding)

                    issue_elem.clear()
                    root.clear()

        except ET.ParseError as e:
            message = f"Invalid XML in {file_path}: {e}"
            if findings:
                raise PartialImportError(message, findings) from e
            raise ValueError(message) from e
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

        return findings
