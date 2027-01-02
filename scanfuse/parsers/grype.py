import json
import math
import re
from pathlib import Path
from typing import Any

from scanfuse.models import Evidence, Finding, Host
from scanfuse.parsers.base import (
    BaseParser,
    PartialImportError,
    as_dict,
    clean_ids,
    cve_ids,
    cwe_ids_from_text,
    extract_urls,
    package_name,
)

_CVSS_PREFIX = re.compile(r"CVSS:([34])\.\d+/", re.IGNORECASE)
_CVSS_VERSION = re.compile(r"\s*([234])(?:\.\d+)?\s*")


def _cvss_major(version: object, vector: str | None, legacy_major: int | None) -> int:
    """CVSS major version (4, 3 or 2) of one Grype CVSS entry, or 0 when it cannot be told.

    Order: the entry's `version` field, the legacy `cvssV3`/`cvssV2` key, the vector prefix.
    """
    if isinstance(version, (str, int, float)) and not isinstance(version, bool):
        match = _CVSS_VERSION.fullmatch(str(version))
        if match:
            return int(match.group(1))
    if legacy_major is not None:
        return legacy_major
    if vector:
        prefix = _CVSS_PREFIX.match(vector)
        if prefix:
            return int(prefix.group(1))
        if re.search(r"(?:^|/)Au:", vector):
            return 2
    return 0


def _select_grype_cvss_entry(vulnerability: dict[str, Any]) -> tuple[int, float | None, str | None]:
    """Pick one CVSS entry keeping its major version: highest version (4 > 3 > 2 > unknown), then
    highest valid score, then report order. Score and vector always come from the same entry."""
    candidates: list[tuple[int, float | None, str | None]] = []
    for key, legacy_major in (("cvss", None), ("cvssData", None), ("cvssV3", 3), ("cvssV2", 2)):
        raw_cvss = vulnerability.get(key)
        if isinstance(raw_cvss, str) and raw_cvss.strip():
            candidates.append((_cvss_major(None, raw_cvss.strip(), legacy_major), None, raw_cvss.strip()))
            continue
        for entry in raw_cvss if isinstance(raw_cvss, list) else [raw_cvss]:
            if not isinstance(entry, dict):
                continue
            metrics = as_dict(entry.get("metrics"))
            score = metrics.get("baseScore") if "baseScore" in metrics else entry.get("baseScore")
            vector = entry.get("vector") or entry.get("vectorString")
            vector_str = vector.strip() if isinstance(vector, str) and vector.strip() else None
            numeric_score: float | None = None
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                try:
                    numeric_score = float(score)
                except (ValueError, TypeError, OverflowError):
                    numeric_score = None
                if numeric_score is not None and not (math.isfinite(numeric_score) and 0.0 <= numeric_score <= 10.0):
                    numeric_score = None
            candidates.append((_cvss_major(entry.get("version"), vector_str, legacy_major), numeric_score, vector_str))

    best: tuple[int, float, str | None] | None = None
    for major, score_value, vector_value in candidates:
        if score_value is not None and (best is None or (major, score_value) > (best[0], best[1])):
            best = (major, score_value, vector_value)
    if best is not None:
        return best
    # No valid score: keep the vector of the highest version, first in report order.
    vector_best: tuple[int, str] | None = None
    for major, _, vector_value in candidates:
        if vector_value is not None and (vector_best is None or major > vector_best[0]):
            vector_best = (major, vector_value)
    return (vector_best[0], None, vector_best[1]) if vector_best else (0, None, None)


def _select_grype_cvss(vulnerability: dict[str, Any]) -> tuple[float | None, str | None]:
    """Pick one CVSS score and vector from a Grype vulnerability entry."""
    _, score, vector = _select_grype_cvss_entry(vulnerability)
    return score, vector


class GrypeParser(BaseParser):
    def parse(self, file_path: str) -> list[Finding]:
        try:
            data = json.loads(Path(file_path).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid Grype/Syft JSON: {exc}") from exc
        payload: dict[str, Any] = data if isinstance(data, dict) else {}
        matches = payload.get("matches")
        if not isinstance(matches, list):
            raise ValueError("Not a valid Grype JSON report")
        findings: list[Finding] = []
        parse_errors: list[str] = []
        severity_map = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
                        "LOW": "Low", "NEGLIGIBLE": "Info", "UNKNOWN": "Info"}
        context = as_dict(payload.get("context"))
        source_info = as_dict(payload.get("source") or context.get("source"))
        target = source_info.get("target")
        if isinstance(target, dict):
            target = target.get("userInput") or target.get("imageID") or target.get("path")
        target_name = str(target or source_info.get("name") or source_info.get("imageName") or "image").strip() or "image"
        # As for Trivy: a scan of the current directory is local, anything else has a name.
        asset = Host(ip="local", hostname="filesystem") if target_name in {".", "./", ".\\"} \
            else Host(ip="unknown", hostname=target_name)

        for match in matches:
            if not isinstance(match, dict):
                parse_errors.append("Grype match entry must be an object")
                continue
            vulnerability = match.get("vulnerability")
            if not isinstance(vulnerability, dict):
                parse_errors.append("Grype match vulnerability must be an object")
                continue
            artifact = as_dict(match.get("artifact"))
            vuln_id = str(vulnerability.get("id") or "grype-vulnerability")
            package = str(artifact.get("name") or "unknown package")
            version = artifact.get("version")
            pkg_version = str(version) if version is not None else None
            severity = severity_map.get(str(vulnerability.get("severity") or "UNKNOWN").strip().upper(), "Info")
            related = match.get("relatedVulnerabilities")
            related_dicts = [item for item in related if isinstance(item, dict)] if isinstance(related, list) else []
            related_ids = [item.get("id") for item in related_dicts]
            description = str(
                vulnerability.get("description")
                or next((item.get("description") for item in related_dicts if item.get("description")), None)
                or f"{vuln_id} affects {package}"
            )
            cve_list = cve_ids(vuln_id)
            cvss_score, cvss_vector = _select_grype_cvss(vulnerability)
            if cvss_score is None and related_dicts:
                rel_best_score: tuple[int, float, str | None] | None = None
                rel_best_vec: tuple[int, str] | None = None
                for rel in related_dicts:
                    r_major, r_score, r_vec = _select_grype_cvss_entry(rel)
                    if r_score is not None and (rel_best_score is None or (r_major, r_score) > (rel_best_score[0], rel_best_score[1])):
                        rel_best_score = (r_major, r_score, r_vec)
                    elif r_vec is not None and (rel_best_vec is None or r_major > rel_best_vec[0]):
                        rel_best_vec = (r_major, r_vec)
                if rel_best_score is not None:
                    cvss_score, cvss_vector = rel_best_score[1], rel_best_score[2]
                elif cvss_vector is None and rel_best_vec is not None:
                    cvss_vector = rel_best_vec[1]
            fix_versions = as_dict(vulnerability.get("fix")).get("versions")
            cleaned_versions = [
                text
                for v in fix_versions
                if v is not None and not isinstance(v, bool) and (text := str(v).strip())
            ] if isinstance(fix_versions, list) else []
            fixed_in = " or ".join(cleaned_versions)
            installed = f" from {pkg_version}" if pkg_version else ""
            remediation = f"Update {package}{installed} to {fixed_in}." if fixed_in else None
            cwe_inputs: list[object] = []
            for source_obj in (vulnerability, *related_dicts):
                raw_cwes = source_obj.get("cwes")
                if isinstance(raw_cwes, list):
                    for item in raw_cwes:
                        cwe_inputs.append(item.get("cwe") if isinstance(item, dict) else item)
            cwes = cwe_ids_from_text(*cwe_inputs)
            locations = artifact.get("locations")
            paths = [str(place["path"]) for place in locations if isinstance(place, dict) and place.get("path")] \
                if isinstance(locations, list) else []
            finding = Finding(
                title=f"{vuln_id} in {package}",
                severity=severity,
                description=description,
                remediation=remediation,
                hosts=[asset.model_copy()],
                evidence=[Evidence(type="package", data="\n".join([
                    f"{package} {pkg_version or ''}".strip(), *(f"Path: {path}" for path in paths)]))],
                source_tool="grype",
                identifiers=clean_ids(vuln_id, cve_list, related_ids, cwes),
                references=extract_urls(
                    vulnerability.get("urls"), vulnerability.get("links"),
                    *(item.get("urls") for item in related_dicts),
                    *(item.get("links") for item in related_dicts),
                ),
                cvss_vector=cvss_vector,
                cvss_score=cvss_score,
            )
            if artifact.get("name"):
                finding._package = package_name(package, artifact.get("purl"))
            findings.append(finding)
        if parse_errors:
            message = "; ".join(dict.fromkeys(parse_errors))
            if findings:
                raise PartialImportError(message, findings)
            raise ValueError(message)
        return findings
