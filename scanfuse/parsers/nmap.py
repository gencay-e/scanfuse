import xml.etree.ElementTree as ET

import defusedxml.ElementTree as defused_et

from scanfuse.models import Evidence, Finding, Host
from scanfuse.parsers.base import BaseParser, PartialImportError, clean_ids


def _best_os_guess(host_elem: ET.Element) -> str | None:
    """The operating system guess with the highest accuracy, e.g. 'Linux 5.0 - 5.7 (97%)'."""
    os_elem = host_elem.find("os")
    if os_elem is None:
        return None
    best_name, best_accuracy = None, -1
    for match in os_elem.findall("osmatch"):
        name = match.get("name")
        accuracy_raw = match.get("accuracy")
        try:
            accuracy = int(accuracy_raw) if accuracy_raw is not None else -1
        except ValueError:
            accuracy = -1
        if name and (best_name is None or accuracy > best_accuracy):
            best_name, best_accuracy = name, accuracy
    if best_name is None:
        return None
    if best_accuracy >= 0:
        return f"{best_name} ({best_accuracy}%)"
    return best_name


def _script_result(script: ET.Element) -> tuple[str, str]:
    """Return the script id and its output, falling back to the text or structured child elements."""
    output = (script.get("output") or "").strip() or (script.text or "").strip()
    if not output:
        output = "; ".join(
            (f"{e.get('key')}: " if e.get("key") else "") + (e.text or "")
            for e in script.iter()
            if e is not script and (e.text or "").strip()
        ).strip()
    return script.get("id", ""), output


class NmapParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        findings = []
        abort_error: str | None = None
        timed_out: list[str] = []
        try:
            context = iter(defused_et.iterparse(file_path, events=("start", "end")))

            try:
                event, root = next(context)
            except StopIteration:
                raise ValueError("Empty XML file")

            if "}" in root.tag:
                root.tag = root.tag.rsplit("}", 1)[-1]
            if root.tag != "nmaprun":
                raise ValueError("Not a valid Nmap XML file (missing <nmaprun> root tag)")

            for event, host_elem in context:
                if event == "start" and "}" in host_elem.tag:
                    host_elem.tag = host_elem.tag.rsplit("}", 1)[-1]
                if event == "end" and host_elem.tag == "finished":
                    exit_state = (host_elem.get("exit") or "").strip().lower()
                    if exit_state and exit_state != "success":
                        abort_error = host_elem.get("errormsg") or f"Nmap scan finished with exit={exit_state}"
                    host_elem.clear()
                    root.clear()
                elif event == "end" and host_elem.tag == "host":
                    status = host_elem.find("status")
                    if host_elem.get("timedout") == "true":
                        addresses = host_elem.findall("address")
                        chosen = next(
                            (addr.get("addr") for addr in addresses if addr.get("addrtype") in ("ipv4", "ipv6") and addr.get("addr")),
                            next((addr.get("addr") for addr in addresses if addr.get("addr")), None),
                        )
                        timed_out.append(chosen or "unknown")
                    if status is not None and status.get("state") != "up":
                        host_elem.clear()
                        root.clear()
                        continue

                    ip = ""
                    for address in host_elem.findall("address"):
                        if address.get("addrtype") in ("ipv4", "ipv6") and (addr := (address.get("addr") or "").strip()):
                            ip = addr
                            break

                    if not ip:
                        host_elem.clear()
                        root.clear()
                        continue

                    hostname = None
                    hostnames = host_elem.find("hostnames")
                    if hostnames is not None:
                        # Prioritize user-provided hostnames over PTR/reverse-DNS
                        user_name = None
                        first_name = None
                        for hn in hostnames.findall("hostname"):
                            n = hn.get("name")
                            if n:
                                if hn.get("type") == "user" and not user_name:
                                    user_name = n
                                if not first_name:
                                    first_name = n
                        hostname = user_name or first_name

                    host_model = Host(ip=ip, hostname=hostname, os=_best_os_guess(host_elem))

                    ports_elem = host_elem.find("ports")
                    if ports_elem is not None:
                        for port_elem in ports_elem.findall("port"):
                            state_elem = port_elem.find("state")
                            state = state_elem.get("state") if state_elem is not None else ""
                            if state not in ("open", "open|filtered"):
                                continue

                            protocol = port_elem.get("protocol", "tcp")
                            portid = port_elem.get("portid", "")

                            service_elem = port_elem.find("service")
                            service_name = ""
                            product = ""
                            version = ""
                            if service_elem is not None:
                                service_name = (service_elem.get("name") or "").strip()
                                product = (service_elem.get("product") or "").strip()
                                version = (service_elem.get("version") or "").strip()

                            cpes = (
                                [c.text.strip() for c in service_elem.findall("cpe") if c.text and c.text.strip()]
                                if service_elem is not None else []
                            )

                            prod_ver = f"{product} {version}".strip()
                            if service_name and prod_ver:
                                service_desc = f"{service_name} ({prod_ver})"
                            elif service_name:
                                service_desc = service_name
                            elif prod_ver:
                                service_desc = prod_ver
                            else:
                                service_desc = "unknown"

                            title_prefix = "Open Port" if state == "open" else "Open/Filtered Port"
                            title = f"{title_prefix}: {portid}/{protocol} ({service_desc})"

                            evidence_text = f"Port: {portid}/{protocol}\nState: {state}\nService: {service_name or 'unknown'}"
                            if product:
                                evidence_text += f"\nProduct: {product}"
                            if version:
                                evidence_text += f"\nVersion: {version}"
                            if service_elem is not None:
                                if extra := (service_elem.get("extrainfo") or "").strip():
                                    evidence_text += f"\nExtra info: {extra}"
                                if tunnel := (service_elem.get("tunnel") or "").strip():
                                    evidence_text += f"\nTunnel: {tunnel}"

                            for script in port_elem.findall("script"):
                                script_id, script_output = _script_result(script)
                                evidence_text += f"\nScript {script_id}: {script_output}".rstrip()

                            evidence = Evidence(
                                type="port-scan",
                                data=evidence_text.strip()
                            )

                            finding = Finding(
                                title=title,
                                severity="Info",
                                description=f"A {state} {protocol} port was discovered on port {portid} running {service_desc}.",
                                hosts=[host_model],
                                evidence=[evidence],
                                source_tool="nmap",
                                identifiers=clean_ids(cpes),
                                port=f"{portid}/{protocol}" if portid else None,
                            )
                            findings.append(finding)

                    # Host scripts (smb-vuln-*, smb-os-discovery, ...) belong to no port.
                    for script in host_elem.findall("hostscript/script"):
                        script_id, script_output = _script_result(script)
                        if not script_output:
                            continue
                        findings.append(Finding(
                            title=f"Host Script: {script_id or 'unknown'}",
                            severity="Info",
                            description=f"The Nmap host script {script_id or 'unknown'} returned a result.",
                            hosts=[host_model],
                            evidence=[Evidence(type="host-script", data=script_output.strip())],
                            source_tool="nmap",
                        ))

                    host_elem.clear()
                    root.clear()
                elif event == "end" and host_elem.tag in ("prescript", "postscript"):
                    # Scripts that run before or after all hosts, such as broadcast-dhcp-discover.
                    phase = "Pre-Scan" if host_elem.tag == "prescript" else "Post-Scan"
                    for script in host_elem.findall("script"):
                        script_id, script_output = _script_result(script)
                        if script_output:
                            findings.append(Finding(
                                title=f"{phase} Script: {script_id or 'unknown'}",
                                severity="Info",
                                description=f"The Nmap script {script_id or 'unknown'} returned a result for the whole scan.",
                                hosts=[Host(ip="unknown")],
                                evidence=[Evidence(type="scan-script", data=script_output.strip())],
                                source_tool="nmap",
                            ))
                    host_elem.clear()
                    root.clear()

        except ET.ParseError as e:
            message = f"Invalid XML in {file_path}: {e}"
            if timed_out:
                names = ", ".join(timed_out[:5]) + (" ..." if len(timed_out) > 5 else "")
                message += f"; Nmap gave up on {len(timed_out)} host(s) after --host-timeout: {names}"
            if findings:
                raise PartialImportError(message, findings) from e
            raise ValueError(message) from e
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

        if timed_out:
            names = ", ".join(timed_out[:5]) + (" ..." if len(timed_out) > 5 else "")
            timeout_msg = f"Nmap gave up on {len(timed_out)} host(s) after --host-timeout: {names}"
            abort_error = f"{abort_error}; {timeout_msg}" if abort_error else timeout_msg
        if abort_error:
            if findings:
                raise PartialImportError(abort_error, findings)
            raise ValueError(abort_error)

        return findings
