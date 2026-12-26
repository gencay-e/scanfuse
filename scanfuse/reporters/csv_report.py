"""CSV export: report.csv and its status sidecar report.csv.status.json."""

import csv
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from scanfuse.models import Finding
from scanfuse.publish import publish
from scanfuse.reporters.json_report import JSON_SCHEMA_VERSION

# A spreadsheet that splits the file at another separator, or that does not see the quotes of a
# cell, starts a new cell after one of these characters.
_INNER_FORMULA = re.compile(
    r"([;,\t][\s\x22\x00-\x1f\u200b-\u200d\u2060\ufeff]*|[\r\n](?:[^\S\r\n]|[\x22\u200b-\u200d\u2060\ufeff])*(?!-[\s-]))(?=[=+\-@\uff1d\uff0b\uff0d\uff20])"
)


def csv_safe(cell: object, separator: str | None = None) -> str:
    """Neutralize spreadsheet formulas. Looks at the text after Unicode normalization, so that
    full-width '＝', leading control characters, or a leading no-break space do not get through."""
    val = "" if cell is None else str(cell)
    if not val:
        return val
    # The separator of the file itself is safe inside a quoted cell.
    val = _INNER_FORMULA.sub(lambda m: m[0] if m[0][0] == separator and "\t" not in m[0] else f"{m[0]}'", val)
    probe = unicodedata.normalize("NFKC", val)
    idx = 0
    while idx < len(probe) and (probe[idx].isspace() or unicodedata.category(probe[idx]).startswith("C") or probe[idx] in "\ufeff\u200b\u200c\u200d\u2060\u00a0"):
        idx += 1
    probe_stripped = probe[idx:]
    if probe_stripped.startswith(("=", "+", "-", "@")) or val.startswith(("\t", "\r", "\n", " ", "\ufeff")):
        return f"'{val}"
    return val


def export_csv(output_dir: Path, findings: list[Finding], errors: list[dict[str, str]] | None,
               replace: bool, *, excel: bool, baseline_comparison: dict[str, Any] | None) -> list[str]:
    """Export findings to a flat CSV file.

    Every row carries an 'Import Status' ('complete' or 'incomplete') so that a partial run
    is visible in the file itself. With `excel`, the file starts with a UTF-8 byte order
    mark and uses ';' as separator, which German-language Excel expects.
    """
    errors = errors or []
    status = "complete" if not errors else f"incomplete ({len(errors)} input error(s))"

    def produce(staging: Path) -> list[str]:
        encoding = "utf-8-sig" if excel else "utf-8"
        with open(staging / "report.csv", "w", newline="", encoding=encoding) as f:
            separator = ";" if excel else ","
            writer = csv.writer(f, delimiter=separator)
            # The first eight columns keep the order of scanfuse 0.1. New columns come last.
            writer.writerow(["Title", "Severity", "CVSS", "Hosts", "Source Tool", "Description",
                             "Remediation", "Evidence", "CVSS Vector", "Port", "Identifiers",
                             "References", "Other Reports", "Import Status", "Affected", "Retest Status"])
            for finding in findings:
                hosts_str = ", ".join(
                    f"{h.ip} ({h.hostname})" if h.hostname else h.ip for h in finding.hosts
                )
                cvss_str = str(finding.cvss_score) if finding.cvss_score is not None else ""
                evidence_str = "\n---\n".join(
                    f"{e.type} ({finding.evidence_origin(e)}):\n"
                    + (f"{e.data}\n{e.code}" if e.code else e.data)
                    for e in finding.evidence
                )
                others = "\n---\n".join(
                    f"{s.source_tool} | {s.severity}"
                    f"{f' | CVSS {s.cvss_score}' if s.cvss_score is not None else ''}"
                    f"{f' {s.cvss_vector}' if s.cvss_vector else ''}\n"
                    f"{s.description}"
                    f"{f' Remediation: {s.remediation}' if s.remediation else ''}"
                    for s in finding.sources
                )
                writer.writerow([csv_safe(v, separator) for v in [
                    finding.title, finding.severity, cvss_str, hosts_str, finding.source_tool,
                    finding.description, finding.remediation, evidence_str,
                    finding.cvss_vector, finding.port, ", ".join(finding.identifiers),
                    "\n".join(finding.references), others, status,
                    "\n".join(finding.affected()), finding.status or "",
                ]])
        status_payload = {
            "schema_version": JSON_SCHEMA_VERSION,
            "complete": not errors,
            "finding_count": len(findings),
            "baseline_comparison": baseline_comparison,
            "errors": errors,
        }
        (staging / "report.csv.status.json").write_text(
            json.dumps(status_payload, indent=2), encoding="utf-8"
        )
        return ["report.csv", "report.csv.status.json"]

    return publish(output_dir, "csv", produce, replace)
