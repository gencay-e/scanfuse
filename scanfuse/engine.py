import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from scanfuse.config import config_fingerprint
from scanfuse.html_report import REPORT_CSP, render_html
from scanfuse.models import SEVERITIES, SEVERITY_RANK, Finding, Host, host_label
from scanfuse.parsers.base import decode_scan_text, looks_like_utf16_le
from scanfuse.parsers.grype import GrypeParser
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.nmap import NmapParser
from scanfuse.parsers.nuclei import NucleiParser
from scanfuse.parsers.sarif import SarifParser
from scanfuse.parsers.semgrep import SemgrepParser
from scanfuse.parsers.testssl import TestsslParser
from scanfuse.parsers.zap import ZapParser
from scanfuse.publish import OutputExistsError
from scanfuse.reporters.csv_report import csv_safe, export_csv
from scanfuse.reporters.json_report import JSON_SCHEMA_VERSION, export_json
from scanfuse.reporters.markdown import (
    INCOMPLETE_WARNING,
    code_fence,
    export_markdown,
    incomplete_banner,
    incomplete_detail,
    md_escape,
    md_reference,
    md_text,
)
from scanfuse.reporters.sarif import export_sarif
from scanfuse.utils import _merge_group, from_source, has_surrogates, with_host_observations

# The exports live in scanfuse.reporters; these names stay importable from here.
__all__ = [
    "INCOMPLETE_WARNING", "JSON_SCHEMA_VERSION", "REPORT_CSP", "SEVERITIES", "SEVERITY_RANK",
    "OutputExistsError", "ScanfuseEngine", "code_fence", "csv_safe", "incomplete_banner",
    "incomplete_detail", "md_escape", "md_reference", "md_text",
]


def _forbidden_xml_message(file_path: str, error: Exception) -> str:
    return (f"{file_path}: the XML uses entity or DTD declarations, which scanfuse does not "
            f"process for safety ({type(error).__name__})")


def _too_deep_message(file_path: str) -> str:
    return f"{file_path}: JSON nesting is too deep"


class ScanfuseEngine:
    def __init__(self, output_dir: str, template_dir: str | None = None):
        self.resolved: list[Finding] = []
        # Input formats (parser names) of the files that were read, also when they had no findings.
        self.scanner_families: set[str] = set()
        # Names of the tools that wrote the SARIF files.
        self.sarif_tools: set[str] = set()
        # Number of findings that rules of the configuration removed.
        self.excluded = 0
        # Hints about files that were read completely but do not show the whole picture.
        self.notes: tuple[str, ...] = ()
        # Set by the CLI: the scope of this run and the result of a baseline scope check.
        self.scope: dict[str, Any] | None = None
        self.baseline_comparison: dict[str, Any] | None = None
        self.output_dir = Path(output_dir).resolve()
        self.custom_template_dir = Path(template_dir).resolve() if template_dir else None

    # ------------------------------------------------------------------ input

    def process_file(self, file_path: str, format_hint: str) -> list[Finding]:
        """
        Determine parser, parse file, and return findings.
        """
        self.notes = ()
        path = Path(file_path)
        if not path.exists():
            raise ValueError(f"File not found: {file_path}")
        if path.is_dir():
            raise ValueError(f"Expected a file but got a directory: {file_path}")

        if format_hint == "auto":
            format_hint = self._detect_format(file_path)

        from scanfuse.parsers.base import BaseParser
        parser: BaseParser
        if format_hint == "nmap":
            parser = NmapParser()
        elif format_hint == "nuclei":
            parser = NucleiParser()
        elif format_hint == "zap":
            parser = ZapParser()
        elif format_hint == "burp":
            from scanfuse.parsers.burp import BurpParser
            parser = BurpParser()
        elif format_hint == "nessus":
            from scanfuse.parsers.nessus import NessusParser
            parser = NessusParser()
        elif format_hint == "trivy":
            from scanfuse.parsers.trivy import TrivyParser
            parser = TrivyParser()
        elif format_hint == "sarif":
            parser = SarifParser()
        elif format_hint == "semgrep":
            parser = SemgrepParser()
        elif format_hint == "grype":
            parser = GrypeParser()
        elif format_hint == "nikto":
            parser = NiktoParser()
        elif format_hint == "testssl":
            parser = TestsslParser()
        else:
            raise ValueError(f"Unknown format: {format_hint}")

        from defusedxml.common import DefusedXmlException
        from pydantic import ValidationError

        from scanfuse.parsers.base import PartialImportError

        def _filter_surrogates(raw_findings: list[Finding]) -> tuple[list[Finding], int]:
            clean: list[Finding] = []
            dropped = 0
            for f in raw_findings:
                if has_surrogates(f.model_dump()) or has_surrogates(f._package):
                    dropped += 1
                else:
                    clean.append(with_host_observations(f))
            return clean, dropped

        try:
            parsed_findings = parser.parse(file_path)
            self.notes = parser.notes
            self.scanner_families.add(format_hint)
            self.sarif_tools.update(parser.tools)
            clean, dropped = _filter_surrogates(parsed_findings)
            if dropped:
                msg = f"{dropped} finding(s) in {file_path} contain invalid Unicode surrogates"
                if clean:
                    raise PartialImportError(msg, clean)
                raise ValueError(msg)
            return clean
        except PartialImportError as e:
            self.notes = parser.notes
            self.scanner_families.add(format_hint)
            self.sarif_tools.update(parser.tools)
            clean, dropped = _filter_surrogates(e.findings)
            if dropped:
                raise PartialImportError(f"{e}; dropped {dropped} finding(s) with invalid Unicode surrogates", clean) from e
            raise PartialImportError(str(e), clean) from e
        except DefusedXmlException as e:
            raise ValueError(_forbidden_xml_message(file_path, e))
        except RecursionError:
            raise ValueError(_too_deep_message(file_path))
        except ValidationError as e:
            raise ValueError(f"Schema validation failed for findings in {file_path}:\n{e}")
        except OSError as e:
            raise ValueError(f"File I/O error reading {file_path}: {e}")

    # Burp puts a long DTD in front of the first tag (the <issues> tag starts after about 3.4 KB),
    # so the start of the file is read generously.
    _DETECT_BYTES = 64 * 1024
    _XML_ROOTS = (
        ("OWASPZAPReport", "zap"),
        ("nmaprun", "nmap"),
        ("issues", "burp"),
        ("NessusClientData_v2", "nessus"),
        ("niktoscan", "nikto"),
        ("niktoscans", "nikto"),
    )

    @staticmethod
    def _detect_format(file_path: str) -> str:
        try:
            with open(file_path, "rb") as bf:
                raw_bytes = bf.read(ScanfuseEngine._DETECT_BYTES)
        except OSError as e:
            raise ValueError(f"Could not read {file_path}: {e}")

        if not raw_bytes.strip():
            raise ValueError(f"{file_path} is empty. If the scan found nothing, name its format with --format.")

        # A file longer than the probe can be cut inside a UTF-8 character.
        try:
            header = decode_scan_text(raw_bytes, complete=len(raw_bytes) < ScanfuseEngine._DETECT_BYTES)
        except UnicodeDecodeError:
            header = raw_bytes.decode("latin-1")
        start = header.lstrip()
        if re.match(r'"?Nikto\s+-\s+v[0-9]', start, re.IGNORECASE):
            return "nikto"
        if start.startswith("<"):
            from defusedxml import ElementTree
            from defusedxml.common import DefusedXmlException
            root = None
            try:
                with open(file_path, "rb") as stream:
                    root = next(ElementTree.iterparse(stream, events=("start",)))[1].tag
            except DefusedXmlException as e:
                raise ValueError(_forbidden_xml_message(file_path, e))
            except (ElementTree.ParseError, StopIteration):
                pass
            for tag, name in ScanfuseEngine._XML_ROOTS:
                if root == tag:
                    return name
            raise ValueError(
                f"Could not detect the format of {file_path}: unknown XML root element. Use --format."
            )
        if start.startswith(("{", "[")):
            # Read the first JSONL record alone; pretty JSON needs the full document. Bad bytes
            # and control characters do not stop detection: the parser reports them.
            if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                encoding = "utf-16"
            elif looks_like_utf16_le(raw_bytes):
                encoding = "utf-16-le"
            else:
                encoding = "utf-8-sig"
            try:
                with open(file_path, encoding=encoding, errors="replace") as stream:
                    first_line = next((line for line in stream if line.strip()), "")
                    try:
                        data = json.loads(first_line, strict=False)
                    except json.JSONDecodeError:
                        stream.seek(0)
                        data = json.load(stream, strict=False)
            except RecursionError:
                raise ValueError(_too_deep_message(file_path))
            except (OSError, UnicodeError, json.JSONDecodeError):
                return "nuclei"
            if isinstance(data, dict):
                if data.get("version") == "2.1.0" and isinstance(data.get("runs"), list):
                    return "sarif"
                if isinstance(data.get("scanResult"), list):
                    return "testssl"
                matches = data.get("matches")
                if isinstance(matches, list) and (not matches or any(
                    isinstance(item, dict) and "vulnerability" in item for item in matches
                )):
                    return "grype"
                if "SchemaVersion" in data or "ClusterName" in data:
                    return "trivy"
                if isinstance(data.get("vulnerabilities"), list) and any(
                    key in data for key in ("host", "ip", "port", "banner")
                ):
                    return "nikto"
                results = data.get("results")
                if isinstance(results, list) and (not results or any(isinstance(item, dict) and "check_id" in item for item in results)):
                    return "semgrep"
                if "findingSeverity" in data and "id" in data:
                    return "testssl"
            elif isinstance(data, list):
                entries = [item for item in data if isinstance(item, dict)]
                if any("Target" in item and any(key in item for key in
                       ("Vulnerabilities", "Misconfigurations", "Secrets", "Class")) for item in entries):
                    return "trivy"
                if any("vulnerabilities" in item and any(key in item for key in ("host", "ip", "port"))
                       for item in entries):
                    return "nikto"
                if any("id" in item and "severity" in item and "finding" in item for item in entries):
                    return "testssl"
            return "nuclei"
        raise ValueError(f"Could not detect the format of {file_path}. Use --format.")

    # ---------------------------------------------------------------- filters

    @staticmethod
    def filter_by_host(findings: list[Finding], host_filter: str) -> list[Finding]:
        """Keep the findings that affect the host. Run this on the parsed findings, before they are
        merged, so that severity, CVSS and sources of a merged finding come only from the selected hosts."""
        # Exact match on IP or host name (ignoring case). '*' and '?' are wildcards.
        pattern = host_filter.lower()
        norm_pattern = pattern.strip("[]")

        def match_host(h: Host) -> bool:
            h_ip = h.ip.lower()
            norm_ip = h_ip.strip("[]")
            if norm_ip and norm_ip != "unknown" and (fnmatch.fnmatchcase(h_ip, pattern) or (norm_pattern and fnmatch.fnmatchcase(norm_ip, norm_pattern))):
                return True
            h_name = (h.hostname or "").lower()
            norm_name = h_name.strip("[]")
            return bool(h.hostname and (fnmatch.fnmatchcase(h_name, pattern) or (norm_pattern and fnmatch.fnmatchcase(norm_name, norm_pattern))))

        # Filter out findings that don't affect the host. Inside the others, keep only the
        # matching hosts and the observations and evidence that belong to them. Evidence
        # that names no host (a finding that was not merged and has several hosts) stays.
        new_filtered = []
        for f in findings:
            matching_hosts = [h for h in f.hosts if match_host(h)]
            if matching_hosts:
                names = {
                    name.strip().lower().strip("[]")
                    for h in matching_hosts for name in (h.ip, h.hostname, host_label(h)) if name and name.lower() != "unknown"
                }
                f_copy = f.model_copy()
                f_copy.hosts = matching_hosts
                f_copy.observations = [
                    o for o in f.observations if o.host is None or o.host.lower().strip("[]") in names
                ]
                f_copy.evidence = [
                    e.model_copy(update={"hosts": [x for x in e.hosts if x.strip().lower().strip("[]") in names]})
                    for e in f.evidence
                    if not e.hosts or any(x.strip().lower().strip("[]") in names for x in e.hosts)
                ]
                if f.sources and all(source.hosts is not None for source in f.sources):
                    originals = [from_source(source) for source in f.sources]
                    # A merged host can supply an alias absent from an individual source.
                    def match_source_host(host: Host) -> bool:
                        ip = host.ip.strip().lower().strip("[]")
                        name = (host.hostname or "").strip().lower()
                        return match_host(host) or (
                            not name and ip not in ("", "unknown") and ip in names
                        ) or (ip in ("", "unknown") and bool(name) and name in names)

                    selected = []
                    for original in originals:
                        hosts = [h for h in original.hosts if match_source_host(h)]
                        if hosts:
                            selected.append(original.model_copy(update={"hosts": hosts}))
                    if selected:
                        summary = _merge_group(selected)
                        previous = _merge_group(originals)
                        for field in ("title", "severity", "cvss_score", "cvss_vector", "description", "remediation",
                                      "identifiers", "references", "cvss_merge_conflict"):
                            # Keep explicit changes made after the original merge (e.g. overrides).
                            if getattr(f, field) == getattr(previous, field):
                                setattr(f_copy, field, getattr(summary, field))
                        kept_tags = set(summary.tags)
                        original_tags = set(previous.tags)
                        f_copy.tags = [tag for tag in f.tags if tag in kept_tags or tag not in original_tags]
                        f_copy.sources = summary.sources
                        f_copy.source_tool = summary.source_tool
                        if summary.merge is not None:
                            f_copy.merge = summary.merge
                            if f.merge is not None and f.severity != previous.severity:
                                f_copy.merge.severity = f.merge.severity
                            if f.merge is not None and (f.cvss_score, f.cvss_vector) != (
                                    previous.cvss_score, previous.cvss_vector):
                                f_copy.merge.cvss = f.merge.cvss
                new_filtered.append(f_copy)
        return new_filtered

    def report_scope(self, host_filter: str | None = None, min_severity: str | None = None,
                     config: dict[str, Any] | None = None, merge_packages: bool = False) -> dict[str, Any]:
        """The scope of this run as stored in report.json and compared with a baseline."""
        return {
            "scanner_families": sorted(self.scanner_families),
            **({"sarif_tools": sorted(self.sarif_tools)} if self.sarif_tools else {}),
            "host_filter": host_filter.lower() if host_filter else None,
            "min_severity": min_severity,
            "config_fingerprint": config_fingerprint(config or {}, merge_packages),
        }

    def filter_findings(self, findings: list[Finding], min_severity: str | None = None, ignore_rules: list[str] | None = None) -> list[Finding]:
        filtered = findings

        if ignore_rules:
            if isinstance(ignore_rules, str):
                ignore_rules = [ignore_rules]
            ignore_lower = [str(r).strip().lower() for r in ignore_rules if str(r).strip()]
            if ignore_lower:
                def is_ignored(title: str) -> bool:
                    t_lower = title.lower()
                    return any(rule in t_lower for rule in ignore_lower)
                filtered = [f for f in filtered if not is_ignored(f.title)]

        if min_severity:
            wanted = {s.lower(): s for s in SEVERITIES}.get(min_severity.lower())
            if wanted is None:
                raise ValueError(
                    f"Unknown severity '{min_severity}'. Use one of: {', '.join(SEVERITIES)}"
                )
            min_level = SEVERITY_RANK[wanted]
            filtered = [f for f in filtered if SEVERITY_RANK.get(f.severity, 1) >= min_level]

        return filtered

    # ----------------------------------------------------------------- output

    def filters_text(self) -> str:
        """What was left out of the report on purpose, for people who only see the report."""
        scope = self.scope or {}
        parts = []
        if scope.get("host_filter"):
            parts.append(f"only host {scope['host_filter']}")
        if scope.get("min_severity") and scope["min_severity"] != SEVERITIES[-1]:
            parts.append(f"only severity {scope['min_severity']} and higher")
        if self.excluded:
            parts.append(f"{self.excluded} finding(s) left out by the configuration")
        return f"This report is filtered: {'; '.join(parts)}." if parts else ""

    # A static method, so that tests can replace the HTML rendering.
    _render_html = staticmethod(render_html)

    def export_findings(self, findings: list[Finding], errors: list[dict[str, str]] | None = None,
                        replace: bool = False) -> list[str]:
        """
        Export findings to markdown files using Jinja2 templates, plus index.md and report.html.
        `errors` lists inputs that could not be read; the report is then marked as incomplete.
        """
        return export_markdown(self.output_dir, findings, errors, replace,
                               template_dir=self.custom_template_dir, resolved=self.resolved,
                               baseline_comparison=self.baseline_comparison, filters=self.filters_text(),
                               render_html=self._render_html)

    def export_json(self, findings: list[Finding], errors: list[dict[str, str]] | None = None,
                    replace: bool = False) -> list[str]:
        """Export findings to report.json; see scanfuse.reporters.json_report.export_json."""
        scope = self.scope if self.scope is not None else self.report_scope()
        return export_json(self.output_dir, findings, errors, replace, scope=scope,
                           baseline_comparison=self.baseline_comparison, resolved=self.resolved)

    def export_csv(self, findings: list[Finding], errors: list[dict[str, str]] | None = None,
                   replace: bool = False, excel: bool = False) -> list[str]:
        """Export findings to a flat CSV file; see scanfuse.reporters.csv_report.export_csv."""
        return export_csv(self.output_dir, findings, errors, replace, excel=excel,
                          baseline_comparison=self.baseline_comparison)

    def export_sarif(self, findings: list[Finding], errors: list[dict[str, str]] | None = None,
                     replace: bool = False) -> list[str]:
        """Export findings as a SARIF 2.1.0 log."""
        return export_sarif(self.output_dir, findings, errors, replace)

    def export_pdf(self, findings: list[Finding], errors: list[dict[str, str]] | None = None,
                   replace: bool = False) -> list[str]:
        from scanfuse.reporters.pdf import export_pdf
        note = self.baseline_comparison["note"] if self.baseline_comparison else None
        return export_pdf(self.output_dir, findings, errors=errors, replace=replace, resolved=self.resolved,
                          baseline_note=note, filters=self.filters_text())
