"""JSON export: report.json."""

import json
from pathlib import Path
from typing import Any

from scanfuse import __version__
from scanfuse.models import Finding
from scanfuse.publish import publish

# Kept at 2 within 1.x: fields added since (tool_version, scope, baseline_comparison, ...) are additive.
JSON_SCHEMA_VERSION = 2


def export_json(output_dir: Path, findings: list[Finding], errors: list[dict[str, str]] | None,
                replace: bool, *, scope: dict[str, Any], baseline_comparison: dict[str, Any] | None,
                resolved: list[Finding], notes: list[str] | None = None,
                triaged: list[Finding] | None = None) -> list[str]:
    """Export findings to report.json.

    Format (schema_version 2): an object with `schema_version`, `tool_version`, `complete`
    (false if an input could not be read), `scope` (scanner families, `--host`,
    `--min-severity` and configuration fingerprint), `baseline_comparison` (null without
    `--baseline`), `errors`, `findings` and `resolved`. `tool_version`, `scope` and
    `baseline_comparison` were added in 1.3.0 without a version change, because they are
    additive; schema_version 1 was a bare list of findings.
    Each finding has `observations`: host, method, location and source tool per place where
    a tool saw it, plus `logical_locations` for SARIF logical locations and `physical_location`
    (file URI, URI base and region) when there are any.
    """
    errors = errors or []

    def produce(staging: Path) -> list[str]:
        data: dict[str, Any] = {
            "schema_version": JSON_SCHEMA_VERSION,
            "tool_version": __version__,
            "complete": not errors,
            "scope": scope,
            "baseline_comparison": baseline_comparison,
            "errors": errors,
            **({"notes": list(notes)} if notes else {}),
            "findings": [f.model_dump() for f in findings],
            "resolved": [f.model_dump() for f in resolved],
            **({"triaged": [f.model_dump() for f in triaged]} if triaged else {}),
        }
        (staging / "report.json").write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")
        return ["report.json"]

    return publish(output_dir, "json", produce, replace)
