"""Reference corpus: real scanner files in tests/fixtures and their golden files in tests/golden.

Each golden file holds literal values read from the raw scanner file, not from scanfuse output.
`project` reduces a finding (as in report.json) to the fields the golden files compare.
"""
import json
from pathlib import Path
from typing import Any

import pytest

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
GOLDEN = TESTS / "golden"

# Cases where scanfuse disagrees with the raw file and the documented rules. The golden files
# keep the correct values; these marks name the bug.
BUGS: dict[str, str] = {}
# Bugs that also change the number of findings the parser returns.
COUNT_BUGS: set[str] = set()


def load(name: str) -> dict[str, Any]:
    return json.loads((GOLDEN / f"{name}.expected.json").read_text(encoding="utf-8"))


NAMES = sorted(p.name.removesuffix(".expected.json") for p in GOLDEN.glob("*.expected.json"))


def cases(bugs: set[str] | dict[str, str]) -> list[Any]:
    """One pytest parameter per golden file, marked xfail(strict=True) for the listed bugs."""
    return [pytest.param(name, id=name, marks=pytest.mark.xfail(strict=True, reason=BUGS[name]))
            if name in bugs else pytest.param(name, id=name) for name in NAMES]


def project(finding: dict[str, Any]) -> dict[str, Any]:
    """The stable fields of a finding as written to report.json: title, severity, hosts, port,
    identifiers, CVSS score and vector, web locations ('GET /path'), and file locations
    ('path:line:column')."""
    out: dict[str, Any] = {"title": finding["title"], "severity": finding["severity"]}
    hosts = [{key: host[key] for key in ("ip", "hostname") if host.get(key) is not None}
             for host in finding.get("hosts") or []]
    if hosts:
        out["hosts"] = sorted(hosts, key=lambda host: (host["ip"], host.get("hostname") or ""))
    if finding.get("port"):
        out["port"] = finding["port"]
    if finding.get("identifiers"):
        out["identifiers"] = sorted(finding["identifiers"])
    if finding.get("cvss_score") is not None:
        out["cvss_score"] = finding["cvss_score"]
    if finding.get("cvss_vector"):
        out["cvss_vector"] = finding["cvss_vector"]
    locations, files = set(), set()
    for observation in finding.get("observations") or []:
        physical = observation.get("physical_location")
        if physical:
            parts = (physical["uri"], physical.get("start_line"), physical.get("start_column"))
            files.add(":".join(str(part) for part in parts if part is not None))
        elif observation.get("method") or observation.get("location"):
            locations.add(" ".join(part for part in (observation.get("method"), observation.get("location")) if part))
    if locations:
        out["locations"] = sorted(locations)
    if files:
        out["files"] = sorted(files)
    return out


def canonical(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings in a fixed order, so the comparison does not depend on report order."""
    return sorted(findings, key=lambda finding: json.dumps(finding, sort_keys=True))
