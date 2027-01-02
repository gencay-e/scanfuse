import json
from pathlib import Path
from typing import Any

from scanfuse.models import Evidence, Finding, Host, Observation, PhysicalLocation, Triage
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    as_dict,
    clean_ids,
    cve_ids,
    cwe_ids_from_text,
    extract_urls,
    path_to_uri,
    positive_int,
)


class SemgrepParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        try:
            data = json.loads(Path(file_path).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid Semgrep JSON: {exc}") from exc
        payload: dict[str, Any] = data if isinstance(data, dict) else {}
        results = payload.get("results")
        if not isinstance(results, list):
            raise ValueError("Not a valid Semgrep JSON report")
        findings: list[Finding] = []
        parse_errors: list[str] = []
        severity_map = {"CRITICAL": "Critical", "HIGH": "High", "ERROR": "High",
                        "MEDIUM": "Medium", "WARNING": "Medium", "LOW": "Low", "INFO": "Info"}
        for result in results:
            if not isinstance(result, dict):
                parse_errors.append("Semgrep result entry must be an object")
                continue
            extra = as_dict(result.get("extra"))
            metadata = as_dict(extra.get("metadata"))
            rule_id = str(result.get("check_id") or "semgrep-rule")
            start = as_dict(result.get("start"))
            end = as_dict(result.get("end"))
            raw_path = result.get("path")
            path = str(raw_path or "unknown")
            uri = path_to_uri(raw_path) if isinstance(raw_path, str) else None
            physical = PhysicalLocation(
                uri=uri,
                start_line=positive_int(start.get("line")),
                start_column=positive_int(start.get("col")),
                end_line=positive_int(end.get("line")),
                end_column=positive_int(end.get("col")),
            ) if uri else None
            line = positive_int(start.get("line"))
            message = str(extra.get("message") or rule_id)
            severity = severity_map.get(str(extra.get("severity") or "WARNING").upper(), "Medium")
            location = f"{path}:{line}" if line is not None else path
            raw_lines = extra.get("lines")
            code = raw_lines if isinstance(raw_lines, str) and raw_lines.strip() and raw_lines.strip().lower() != "requires login" else None
            findings.append(Finding(
                title=message,
                severity=severity,
                description=message,
                hosts=[Host(ip="local", hostname=path)],
                evidence=[Evidence(type="code-location", data=location, code=code)],
                source_tool="semgrep",
                observations=[Observation(location=location, source_tool="semgrep", physical_location=physical)],
                identifiers=clean_ids(rule_id, cve_ids(metadata.get("cve")),
                                     cwe_ids_from_text(metadata.get("cwe"))),
                references=extract_urls(metadata.get("references")),
                triage=Triage(status="suppressed", reason="Ignored in the source code (nosemgrep).")
                if extra.get("is_ignored") is True else None,
            ))
        raw_errors = payload.get("errors")
        notes: list[str] = []
        if "errors" in payload and raw_errors is not None and not isinstance(raw_errors, list):
            if findings:
                raise PartialImportError("Semgrep 'errors' must be a list", findings)
            raise ValueError("Semgrep 'errors' must be a list")
        # A file parsed only in part is normal for a completed scan. A timeout or syntax error means
        # that code was not checked, also at level "warn": without a notice, --baseline would call
        # the findings in it resolved.
        if isinstance(raw_errors, list):
            partial = [error for error in raw_errors if _is_partial_parsing(error)]
            raw_errors = [error for error in raw_errors if not _is_partial_parsing(error)]
            if partial:
                files = sorted({_partial_path(error) for error in partial})
                more = f" and {len(files) - 3} more" if len(files) > 3 else ""
                notes.append(f"Semgrep read {len(files)} file(s) only in part: {', '.join(files[:3])}{more}. "
                             "Findings in the skipped lines are missing; with --baseline they count as resolved.")
        self.notes = tuple(notes)
        if isinstance(raw_errors, list) and raw_errors:
            first = raw_errors[0]
            if isinstance(first, dict):
                detail = str(first.get("message") or first.get("short_msg") or first.get("type") or "scan error").strip()
            else:
                detail = str(first).strip() or "scan error"
            parse_errors.append(f"Semgrep reported {len(raw_errors)} error(s): {detail}")
        if parse_errors:
            raise PartialImportError("; ".join(dict.fromkeys(parse_errors)), findings)
        return findings


def _is_partial_parsing(error: object) -> bool:
    """Semgrep writes the type as "PartialParsing" or ["PartialParsing", [locations]]."""
    if not isinstance(error, dict) or str(error.get("level")).lower() == "error":
        return False
    kind = error.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    return str(kind).replace(" ", "").lower() == "partialparsing"


def _partial_path(error: object) -> str:
    data = as_dict(error)
    if data.get("path"):
        return str(data["path"])
    kind = data.get("type")
    if isinstance(kind, list) and len(kind) > 1 and isinstance(kind[1], list) and kind[1]:
        first_loc = as_dict(kind[1][0])
        if first_loc.get("path"):
            return str(first_loc["path"])
    return "unknown file"
