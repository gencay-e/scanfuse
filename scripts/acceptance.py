"""Acceptance run of a scanfuse executable against literal expectations.

Usage:
    python scripts/acceptance.py [SCANFUSE] [--log FILE] [--only ID[,ID...]]

SCANFUSE is the program under test: a path to an executable (for example the standalone build
in dist/) or a command line such as "python -m scanfuse.cli". Without it, the `scanfuse` on PATH
is used, and if there is none, `python -m scanfuse.cli` with the interpreter that runs this
script. (`python -m scanfuse` does not work: the package has no __main__ module.)

The script writes small raw scanner files into a temporary directory, runs the program on them
and checks the results. It prints a transcript: every command, its exit code, its output, and
each check with the expected and the actual value. --log FILE writes the same transcript to a
file. The exit code is 0 only if every scenario passes.

Scenarios:
    S01 to S13   the cases named in the CHANGELOG 1.3.0 "Fixed" entries
    B01          the incomplete-run banner in Markdown and HTML
    C01          the CSV status file of an incomplete run
    G:<name>     every sample of the reference corpus listed in tests/golden/*.expected.json,
                 compared with its golden file

Every expected value is a literal: read from the raw input that the scenario writes, from the
rules in the CHANGELOG and README, or from the golden files in tests/golden (which were written
from the raw scanner files). No expected value is taken from scanfuse output. The program's own
output is never compared with another run of the same program, except where the rule under test
says that two runs must agree (S11, S12) and the expected value is checked as well.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
GOLDEN = ROOT / "tests" / "golden"
TIMEOUT = 180


class CheckFailed(Exception):
    pass


class Transcript:
    def __init__(self, log_path: Path | None) -> None:
        self.log = log_path.open("w", encoding="utf-8") if log_path else None

    def write(self, text: str = "") -> None:
        print(text, flush=True)
        if self.log:
            self.log.write(text + "\n")
            self.log.flush()

    def close(self) -> None:
        if self.log:
            self.log.close()


def _indent(text: str, prefix: str = "    ") -> str:
    return "\n".join(prefix + line for line in text.rstrip("\n").splitlines()) or prefix + "(no output)"


def _short(value: Any, limit: int = 600) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} characters)"


class Context:
    """One scenario: a temporary working directory, the program under test and the checks."""

    def __init__(self, command: list[str], work: Path, out: Transcript) -> None:
        self.command = command
        self.dir = work
        self.out = out
        self.failures: list[str] = []
        self.checks = 0

    # Files -----------------------------------------------------------------------------
    def write(self, name: str, data: Any) -> Path:
        path = self.dir / name
        text = data if isinstance(data, str) else json.dumps(data)
        path.write_text(text, encoding="utf-8")
        self.out.write(f"  input {name}: {_short(text, 400)}")
        return path

    def json(self, relative: str) -> Any:
        return json.loads((self.dir / relative).read_text(encoding="utf-8"))

    def text(self, relative: str) -> str:
        return (self.dir / relative).read_text(encoding="utf-8")

    def csv_rows(self, relative: str) -> list[dict[str, str]]:
        with (self.dir / relative).open(newline="", encoding="utf-8") as stream:
            return list(csv.DictReader(stream))

    # Running ---------------------------------------------------------------------------
    def run(self, *args: str | Path, expect_code: int = 0) -> str:
        """Run the program in the scenario directory. Returns stdout and stderr with runs of
        whitespace collapsed (the console wraps long lines)."""
        argv = [*self.command, *map(str, args)]
        shown = shlex.join(argv).replace(str(self.dir), "$WORK")
        self.out.write(f"  $ {shown}")
        env = os.environ.copy()
        env.update({"COLUMNS": "400", "NO_COLOR": "1", "TERM": "dumb",
                    "TEMP": str(self.dir), "TMP": str(self.dir), "TMPDIR": str(self.dir)})
        # The command is the program under test, chosen by the person running this script.
        result = subprocess.run(argv, cwd=self.dir, env=env, capture_output=True,  # noqa: S603
                                stdin=subprocess.DEVNULL, timeout=TIMEOUT)
        output = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        self.out.write(f"  exit code {result.returncode}")
        self.out.write(_indent(output.replace(str(self.dir), "$WORK")))
        self.check(f"exit code of {Path(str(args[0])).name if args else 'run'}", result.returncode, expect_code)
        return " ".join(output.split())

    # Checks ----------------------------------------------------------------------------
    def check(self, label: str, actual: Any, expected: Any) -> None:
        self.checks += 1
        if actual == expected:
            self.out.write(f"  ok    {label}: {_short(expected)}")
        else:
            self.out.write(f"  FAIL  {label}\n        expected: {_short(expected)}\n        actual:   {_short(actual)}")
            self.failures.append(label)

    def check_in(self, label: str, needle: str, haystack: str) -> None:
        self.checks += 1
        if needle in haystack:
            self.out.write(f"  ok    {label}: contains {_short(needle)}")
        else:
            self.out.write(f"  FAIL  {label}\n        expected to contain: {_short(needle)}\n"
                           f"        actual: {_short(haystack, 1200)}")
            self.failures.append(label)

    def check_startswith(self, label: str, prefix: str, text: str) -> None:
        self.checks += 1
        if text.startswith(prefix):
            self.out.write(f"  ok    {label}: starts with {_short(prefix)}")
        else:
            self.out.write(f"  FAIL  {label}\n        expected to start with: {_short(prefix)}\n"
                           f"        actual start: {_short(text[:len(prefix) + 80])}")
            self.failures.append(label)


Scenario = tuple[str, str, Callable[[Context], None]]
SCENARIOS: list[Scenario] = []


def scenario(ident: str, title: str) -> Callable[[Callable[[Context], None]], Callable[[Context], None]]:
    def register(func: Callable[[Context], None]) -> Callable[[Context], None]:
        SCENARIOS.append((ident, title, func))
        return func
    return register


def _sarif(results: list[dict[str, Any]], **run: Any) -> dict[str, Any]:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo"}}, **run, "results": results}]}


def _by_title(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {finding["title"]: finding for finding in findings}


# S01 to S13 -------------------------------------------------------------------------------

@scenario("S01", "Trivy legacy list: two independent targets keep separate hosts")
def s01(ctx: Context) -> None:
    source = ctx.write("legacy.json", [
        {"Target": "app-a:1", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2025-0001", "Title": "Finding A", "Severity": "HIGH"}]},
        {"Target": "app-b:2", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2025-0002", "Title": "Finding B", "Severity": "LOW"}]},
    ])
    ctx.run(source, "-f", "trivy", "--format-out", "json", "-o", "all")
    found = _by_title(ctx.json("all/report.json")["findings"])
    ctx.check("titles", sorted(found), ["Finding A", "Finding B"])
    ctx.check("host names of Finding A", [h["hostname"] for h in found["Finding A"]["hosts"]], ["app-a:1"])
    ctx.check("host names of Finding B", [h["hostname"] for h in found["Finding B"]["hosts"]], ["app-b:2"])
    ctx.check("severities", [found["Finding A"]["severity"], found["Finding B"]["severity"]], ["High", "Low"])
    ctx.run(source, "-f", "trivy", "--host", "app-b:2", "--format-out", "json", "-o", "only-b")
    ctx.check("--host app-b:2 selects", [f["title"] for f in ctx.json("only-b/report.json")["findings"]],
              ["Finding B"])


@scenario("S02", "SARIF baselineState absent: resolved, not active")
def s02(ctx: Context) -> None:
    source = ctx.write("states.sarif", _sarif([
        {"ruleId": "R-ABSENT", "level": "error", "message": {"text": "Old"}, "baselineState": "absent"},
        {"ruleId": "R-NEW", "level": "warning", "message": {"text": "New"}, "baselineState": "new"},
        {"ruleId": "R-UNCH", "level": "note", "message": {"text": "Same"}, "baselineState": "unchanged"},
    ]))
    ctx.run(source, "-f", "sarif", "--format-out", "json", "-o", "out")
    report = ctx.json("out/report.json")
    ctx.check("active findings and status", sorted((f["title"], f["status"]) for f in report["findings"]),
              [("R-NEW", "new"), ("R-UNCH", "unchanged")])
    ctx.check("resolved findings and status", [(f["title"], f["status"]) for f in report["resolved"]],
              [("R-ABSENT", "resolved")])


@scenario("S03", "--replace with zero findings empties the report")
def s03(ctx: Context) -> None:
    first = ctx.write("first.sarif", _sarif([{"ruleId": "R1", "level": "error", "message": {"text": "Active"}}]))
    empty = ctx.write("empty.sarif", _sarif([]))
    ctx.run(first, "-f", "sarif", "--format-out", "json", "-o", "json")
    ctx.check("findings before --replace", [f["title"] for f in ctx.json("json/report.json")["findings"]], ["R1"])
    ctx.run(empty, "-f", "sarif", "--format-out", "json", "-o", "json", "--replace")
    ctx.check("findings after --replace", ctx.json("json/report.json")["findings"], [])
    ctx.run(first, "-f", "sarif", "--format-out", "csv", "-o", "csv")
    ctx.run(empty, "-f", "sarif", "--format-out", "csv", "-o", "csv", "--replace")
    ctx.check("CSV rows after --replace", ctx.csv_rows("csv/report.csv"), [])
    ctx.run(first, "-f", "sarif", "-o", "md")
    ctx.check("Markdown pages before --replace", sorted(p.name for p in (ctx.dir / "md").glob("*.md")),
              ["index.md", "r1.md"])
    ctx.run(empty, "-f", "sarif", "-o", "md", "--replace")
    ctx.check("Markdown pages after --replace", sorted(p.name for p in (ctx.dir / "md").glob("*.md")),
              ["index.md"])
    ctx.check_in("index.md total", "Total Findings: 0", ctx.text("md/index.md"))


@scenario("S04", "CSV status file tells a failed empty run from a clean empty run")
def s04(ctx: Context) -> None:
    empty = ctx.write("empty.sarif", _sarif([]))
    bad = ctx.write("bad.yaml", "unknown_setting_xyz: true\n")
    ctx.run(empty, "-f", "sarif", "-c", bad, "--format-out", "csv", "-o", "bad", expect_code=1)
    status = ctx.json("bad/report.csv.status.json")
    ctx.check("failed run: complete", status.get("complete"), False)
    ctx.check("failed run: finding_count", status.get("finding_count"), 0)
    ctx.check("failed run: has errors", bool(status.get("errors")), True)
    ctx.check("failed run: CSV rows", ctx.csv_rows("bad/report.csv"), [])
    # Without --replace a clean run with zero findings exports nothing (cli.py: "Nothing was
    # exported"); with --replace it writes the empty report and its status file.
    output = ctx.run(empty, "-f", "sarif", "--format-out", "csv", "-o", "plain")
    ctx.check_in("clean run without --replace: console", "Nothing was exported.", output)
    ctx.check("clean run without --replace: files written", (ctx.dir / "plain").exists(), False)
    ctx.run(empty, "-f", "sarif", "--format-out", "csv", "-o", "ok", "--replace")
    status = ctx.json("ok/report.csv.status.json")
    ctx.check("clean run: schema_version, complete, finding_count, errors",
              [status.get("schema_version"), status.get("complete"), status.get("finding_count"), status.get("errors")],
              [2, True, 0, []])


def _testssl(ctx: Context, name: str, *entries: tuple[str, str, str]) -> Path:
    return ctx.write(name, [{"id": ident, "ip": ip, "port": "443", "severity": severity, "finding": ident}
                            for ident, ip, severity in entries])


@scenario("S05", "Baseline scope mismatch: warning and no misleading status")
def s05(ctx: Context) -> None:
    initial = _testssl(ctx, "initial.json", ("TLS-A", "192.0.2.1", "HIGH"), ("TLS-B", "192.0.2.2", "LOW"))
    ctx.run(initial, "--host", "192.0.2.1", "--format-out", "json", "-o", "initial")
    scope = ctx.json("initial/report.json")["scope"]
    ctx.check("baseline scope: scanner families and host filter",
              [scope.get("scanner_families"), scope.get("host_filter"), scope.get("min_severity")],
              [["testssl"], "192.0.2.1", None])
    retest = _testssl(ctx, "retest.json", ("TLS-A", "192.0.2.1", "HIGH"), ("TLS-B", "192.0.2.2", "LOW"),
                      ("TLS-C", "192.0.2.1", "HIGH"))
    note = ("Scope mismatch: --host (baseline: 192.0.2.1, this run: none). "
            "Findings outside the scope shared by both runs get no new or resolved status.")
    output = ctx.run(retest, "--baseline", "initial/report.json", "--format-out", "json", "-o", "retest")
    ctx.check_in("console warning", f"Warning: {note}", output)
    report = ctx.json("retest/report.json")
    ctx.check("status per finding", sorted((f["title"], f["status"]) for f in report["findings"]),
              [("TLS-A", "unchanged"), ("TLS-B", None), ("TLS-C", "new")])
    ctx.check("resolved", report["resolved"], [])
    comparison = report.get("baseline_comparison") or {}
    ctx.check("baseline_comparison scope, differences, note",
              [comparison.get("scope"), comparison.get("differences"), comparison.get("note")],
              ["different", ["host_filter"], note])
    ctx.run(retest, "--baseline", "initial/report.json", "--format-out", "csv", "-o", "csv")
    status = ctx.json("csv/report.csv.status.json")
    ctx.check("CSV status file baseline_comparison.scope", (status.get("baseline_comparison") or {}).get("scope"),
              "different")
    ctx.run(retest, "--baseline", "initial/report.json", "-o", "md")
    index = ctx.text("md/index.md")
    ctx.check_in("index.md retest section", "## Retest comparison", index)
    ctx.check_in("index.md mismatch note", "Scope mismatch:", index)


@scenario("S06", "SARIF export writes physicalLocation for file findings")
def s06(ctx: Context) -> None:
    semgrep = ctx.write("semgrep.json", {"results": [{
        "check_id": "python.lang.security.audit.eval-detected", "path": "src/demo.py",
        "start": {"line": 12, "col": 5, "offset": 200}, "end": {"line": 12, "col": 20, "offset": 215},
        "extra": {"message": "Detected the use of eval().", "severity": "WARNING", "metadata": {}},
    }], "errors": []})
    ctx.run(semgrep, "-f", "semgrep", "--format-out", "sarif", "-o", "semgrep")
    log = ctx.json("semgrep/report.sarif")
    results = log["runs"][0]["results"]
    ctx.check("result count", len(results), 1)
    ctx.check("physicalLocation of the Semgrep hit",
              [loc.get("physicalLocation") for loc in results[0].get("locations", []) if "physicalLocation" in loc],
              [{"artifactLocation": {"uri": "src/demo.py"},
                "region": {"startLine": 12, "startColumn": 5, "endLine": 12, "endColumn": 20}}])
    codeql = ctx.write("codeql.sarif", _sarif([{
        "ruleId": "py/sql-injection", "level": "error", "message": {"text": "Query built from user input"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "src/cart.py", "uriBaseId": "SRCROOT"},
            "region": {"startLine": 42, "startColumn": 9, "endLine": 44, "endColumn": 3}}}],
    }], originalUriBaseIds={"SRCROOT": {"uri": "file:///work/shop/"}}))
    ctx.run(codeql, "-f", "sarif", "--format-out", "sarif", "-o", "codeql")
    run = ctx.json("codeql/report.sarif")["runs"][0]
    ctx.check("originalUriBaseIds carried over", run.get("originalUriBaseIds"),
              {"SRCROOT": {"uri": "file:///work/shop/"}})
    ctx.check("physicalLocation with uriBaseId",
              [loc.get("physicalLocation") for loc in run["results"][0].get("locations", []) if "physicalLocation" in loc],
              [{"artifactLocation": {"uri": "src/cart.py", "uriBaseId": "SRCROOT"},
                "region": {"startLine": 42, "startColumn": 9, "endLine": 44, "endColumn": 3}}])


@scenario("S07", "SARIF logical locations are kept next to the file location")
def s07(ctx: Context) -> None:
    def result(function: str) -> dict[str, Any]:
        return {"ruleId": "py/sql-injection", "level": "error", "message": {"text": "Query built from user input"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/cart.py"},
                                                    "region": {"startLine": 42}},
                               "logicalLocations": [{"fullyQualifiedName": function, "kind": "function"}]}]}
    source = ctx.write("codeql.sarif", _sarif([result("shop.cart.Cart.checkout"), result("shop.cart.Cart.total")]))
    expected_locations = ["src/cart.py:42 [shop.cart.Cart.checkout]", "src/cart.py:42 [shop.cart.Cart.total]"]
    expected_logical = [[("shop.cart.Cart.checkout", "function")], [("shop.cart.Cart.total", "function")]]

    def locations(report: dict[str, Any]) -> tuple[list[str], list[list[tuple[str, str]]]]:
        observations = sorted((o for f in report["findings"] for o in f["observations"]), key=lambda o: o["location"])
        return ([o["location"] for o in observations],
                [[(item.get("fully_qualified_name"), item.get("kind")) for item in o.get("logical_locations") or []]
                 for o in observations])

    ctx.run(source, "-f", "sarif", "--format-out", "json", "-o", "json")
    report = ctx.json("json/report.json")
    ctx.check("two findings (different functions on one line)", len(report["findings"]), 2)
    found_locations, found_logical = locations(report)
    ctx.check("locations", found_locations, expected_locations)
    ctx.check("logical locations", found_logical, expected_logical)
    ctx.run(source, "-f", "sarif", "--format-out", "sarif", "-o", "sarif")
    ctx.run("sarif/report.sarif", "-f", "sarif", "--format-out", "json", "-o", "reimport")
    found_locations, found_logical = locations(ctx.json("reimport/report.json"))
    ctx.check("locations after re-import of the SARIF export", found_locations, expected_locations)
    ctx.check("logical locations after re-import", found_logical, expected_logical)


@scenario("S08", "SARIF tool.extensions rule is resolved by toolComponent")
def s08(ctx: Context) -> None:
    def result(argument: str) -> dict[str, Any]:
        return {"ruleId": "PLUGIN01", "rule": {"id": "PLUGIN01", "toolComponent": {"index": 0}},
                "message": {"id": "sample", "arguments": [argument]},
                "locations": [{"logicalLocations": [{"fullyQualifiedName": f"example.{argument}", "kind": "function"}]}]}
    source = ctx.write("extension.sarif", {"version": "2.1.0", "runs": [{
        "tool": {
            "driver": {"name": "scanner", "rules": [{
                "id": "PLUGIN01", "defaultConfiguration": {"level": "note"},
                "messageStrings": {"sample": {"text": "Driver rule {0}"}}}]},
            "extensions": [{"name": "my-plugin", "rules": [{
                "id": "PLUGIN01", "defaultConfiguration": {"level": "error"},
                "messageStrings": {"sample": {"text": "Extension issue in {0}"}}}]}],
        },
        "results": [result("alpha"), result("beta")],
    }]})
    ctx.run(source, "-f", "sarif", "--format-out", "json", "-o", "out")
    findings = sorted(ctx.json("out/report.json")["findings"], key=lambda f: f["observations"][0]["location"])
    ctx.check("severity from the extension rule (error = High)", [f["severity"] for f in findings], ["High", "High"])
    descriptions = [f["description"] for f in findings]
    ctx.check("message from the extension rule, not the driver rule",
              ["Extension issue in alpha" in descriptions[0], "Extension issue in beta" in descriptions[-1],
               any("Driver rule" in text for text in descriptions)],
              [True, True, False])
    ctx.check("logical locations", [f["observations"][0]["location"] for f in findings],
              ["example.alpha", "example.beta"])


SEMGREP_RULE = "python.lang.security.audit.eval-detected"
SEMGREP_MESSAGE = "Detected the use of eval()."


def _semgrep_hit(start_col: int, end_col: int) -> dict[str, Any]:
    return {"check_id": SEMGREP_RULE, "path": "src/demo.py",
            "start": {"line": 5, "col": start_col, "offset": 40 + start_col},
            "end": {"line": 5, "col": end_col, "offset": 40 + end_col},
            "extra": {"message": SEMGREP_MESSAGE, "severity": "WARNING", "metadata": {}}}


@scenario("S09", "Semgrep: same rule, same line, different columns stay separate")
def s09(ctx: Context) -> None:
    source = ctx.write("semgrep.json", {"results": [_semgrep_hit(2, 9), _semgrep_hit(12, 19)], "errors": []})
    ctx.run(source, "-f", "semgrep", "--format-out", "json", "-o", "json")
    findings = ctx.json("json/report.json")["findings"]
    ranges = sorted((o["location"], o["physical_location"]["start_line"], o["physical_location"]["start_column"],
                     o["physical_location"]["end_line"], o["physical_location"]["end_column"])
                    for f in findings for o in f["observations"] if o.get("physical_location"))
    ctx.check("finding count", len(findings), 2)
    ctx.check("ranges", ranges, [("src/demo.py:5", 5, 2, 5, 9), ("src/demo.py:5", 5, 12, 5, 19)])
    ctx.check("titles and severity", sorted({(f["title"], f["severity"]) for f in findings}),
              [(SEMGREP_MESSAGE, "Medium")])
    ctx.run(source, "-f", "semgrep", "-o", "md")
    details = "".join(p.read_text(encoding="utf-8") for p in sorted((ctx.dir / "md").glob("*.md"))
                      if p.name != "index.md")
    ctx.check_in("detail page, first range", "- src/demo.py:5 (line 5, column 2 to line 5, column 9)\n", details)
    ctx.check_in("detail page, second range", "- src/demo.py:5 (line 5, column 12 to line 5, column 19)\n", details)
    ctx.run(source, "-f", "semgrep", "--format-out", "csv", "-o", "csv")
    affected = sorted(row["Affected"] for row in ctx.csv_rows("csv/report.csv"))
    ctx.check("CSV rows", len(affected), 2)
    ctx.check_in("CSV Affected, first range", "src/demo.py:5 (line 5, column 2 to line 5, column 9)", "\n".join(affected))
    ctx.check_in("CSV Affected, second range", "src/demo.py:5 (line 5, column 12 to line 5, column 19)",
                 "\n".join(affected))
    twice = ctx.write("again.json", {"results": [_semgrep_hit(2, 9)], "errors": []})
    once = ctx.write("once.json", {"results": [_semgrep_hit(2, 9)], "errors": []})
    ctx.run(once, twice, "-f", "semgrep", "--format-out", "json", "-o", "twice")
    ctx.check("same range imported twice is one finding", len(ctx.json("twice/report.json")["findings"]), 1)


NUCLEI_HITS = [
    {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
     "type": "http", "host": "alpha.example.test", "ip": "192.0.2.11",
     "matched-at": "https://alpha.example.test/debug", "response": "RESPONSE-ALPHA"},
    {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
     "type": "http", "host": "bravo.example.test", "ip": "192.0.2.12",
     "matched-at": "https://bravo.example.test/debug", "response": "RESPONSE-BRAVO"},
]
ALPHA = "Source: nuclei; Hosts: 192.0.2.11 (alpha.example.test)"
BRAVO = "Source: nuclei; Hosts: 192.0.2.12 (bravo.example.test)"


@scenario("S10", "Evidence names its source and hosts in CSV and Markdown")
def s10(ctx: Context) -> None:
    source = ctx.write("nuclei.jsonl", "".join(json.dumps(hit) + "\n" for hit in NUCLEI_HITS))
    ctx.run(source, "-f", "nuclei", "--format-out", "csv", "-o", "csv")
    rows = ctx.csv_rows("csv/report.csv")
    ctx.check("CSV rows (one merged finding)", [row["Title"] for row in rows], ["Exposed debug page"])
    ctx.check("CSV Evidence", rows[0]["Evidence"] if rows else None,
              f"http-request ({ALPHA}):\nResponse:\nRESPONSE-ALPHA\n---\nhttp-request ({BRAVO}):\nResponse:\nRESPONSE-BRAVO")
    ctx.run(source, "-f", "nuclei", "-o", "md")
    detail = ctx.text("md/exposed-debug-page.md")
    ctx.check_in("Markdown evidence for alpha", f"{ALPHA}\n\n```\nResponse:\nRESPONSE-ALPHA\n```", detail)
    ctx.check_in("Markdown evidence for bravo", f"{BRAVO}\n\n```\nResponse:\nRESPONSE-BRAVO\n```", detail)


@scenario("S11", "Nessus: --host by name and by IP select the same finding")
def s11(ctx: Context) -> None:
    source = ctx.write("input.nessus",
                       '<NessusClientData_v2><Report name="demo"><ReportHost name="worker.example">'
                       '<HostProperties><tag name="host-ip">192.0.2.11</tag></HostProperties>'
                       '<ReportItem pluginName="Demo Plugin" pluginID="111" port="0" severity="2"/>'
                       '</ReportHost></Report></NessusClientData_v2>')
    for label, host in (("name", "worker.example"), ("ip", "192.0.2.11")):
        ctx.run(source, "-f", "nessus", "--host", host, "--format-out", "json", "-o", f"by-{label}")
        findings = ctx.json(f"by-{label}/report.json")["findings"]
        ctx.check(f"--host {host}: titles", [f["title"] for f in findings], ["Demo Plugin"])
        ctx.check(f"--host {host}: hosts", [[(h["ip"], h["hostname"]) for h in f["hosts"]] for f in findings],
                  [[("192.0.2.11", "worker.example")]])
        ctx.check(f"--host {host}: severity (Nessus 2 = Medium)", [f["severity"] for f in findings], ["Medium"])


@scenario("S12", "Trivy CVSS selection does not depend on key order")
def s12(ctx: Context) -> None:
    cases = [
        ("highest V3Score without NVD", [("redhat", 4.2, "CVSS:3.1/AV:L"), ("ghsa", 7.1, "CVSS:3.1/AV:N")],
         (7.1, "CVSS:3.1/AV:N")),
        ("NVD preferred over a higher score", [("ghsa", 9.1, "CVSS:3.1/AV:N/AC:L"), ("nvd", 5.3, "CVSS:3.1/AV:A")],
         (5.3, "CVSS:3.1/AV:A")),
    ]
    for index, (label, pairs, expected) in enumerate(cases):
        for order, ordered in (("given", pairs), ("reversed", list(reversed(pairs)))):
            vuln = {"VulnerabilityID": "CVE-2025-0001", "PkgName": "demo", "Severity": "HIGH",
                    "CVSS": {provider: {"V3Score": score, "V3Vector": vector} for provider, score, vector in ordered}}
            name = f"trivy-{index}-{order}"
            source = ctx.write(f"{name}.json", {"SchemaVersion": 2, "ArtifactName": "demo",
                                                "Results": [{"Target": "demo", "Vulnerabilities": [vuln]}]})
            ctx.run(source, "-f", "trivy", "--format-out", "json", "-o", name)
            findings = ctx.json(f"{name}/report.json")["findings"]
            ctx.check(f"{label}, {order} order: score and vector",
                      [(f["cvss_score"], f["cvss_vector"]) for f in findings], [expected])


@scenario("S13", "Grype legacy cvssV2/cvssV3 objects and links")
def s13(ctx: Context) -> None:
    def grype(name: str, vulnerability: dict[str, Any]) -> Path:
        return ctx.write(name, {"matches": [{
            "vulnerability": {"id": "CVE-2019-13115", "severity": "Medium",
                              "links": ["https://security-tracker.debian.org/tracker/CVE-2019-13115"], **vulnerability},
            "artifact": {"name": "libssh2-1", "version": "1.8.0-2.1", "type": "deb"},
        }]})
    v2 = {"baseScore": 5.8, "vector": "AV:N/AC:M/Au:N/C:P/I:N/A:P"}
    cases = [
        ("cvssV2 only", grype("v2.json", {"cvssV2": v2}), (5.8, "AV:N/AC:M/Au:N/C:P/I:N/A:P")),
        ("cvssV3 wins over a cvssV2", grype("v2v3.json", {"cvssV2": v2, "cvssV3": {
            "baseScore": 5.3, "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}}),
         (5.3, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")),
        ("cvssV3 without vector keeps no foreign v2 vector", grype("v3novec.json", {"cvssV2": v2, "cvssV3": {
            "baseScore": 5.3}}), (5.3, None)),
    ]
    for label, source, expected in cases:
        out = source.stem
        ctx.run(source, "-f", "grype", "--format-out", "json", "-o", out)
        findings = ctx.json(f"{out}/report.json")["findings"]
        ctx.check(f"{label}: title", [f["title"] for f in findings], ["CVE-2019-13115 in libssh2-1"])
        ctx.check(f"{label}: score and vector", [(f["cvss_score"], f["cvss_vector"]) for f in findings], [expected])
        ctx.check(f"{label}: references from links", [f["references"] for f in findings],
                  [["https://security-tracker.debian.org/tracker/CVE-2019-13115"]])


# Incomplete runs ------------------------------------------------------------------------

BANNER_HIT = {"template-id": "exposed-debug", "info": {"name": "Exposed debug page", "severity": "medium"},
              "type": "http", "host": "alpha.example.test", "ip": "192.0.2.11",
              "matched-at": "https://alpha.example.test/debug"}
BANNER = "**WARNING: INCOMPLETE REPORT.** 1 input problem(s). Findings from inputs that could not be read are missing."


@scenario("B01", "Incomplete run: warning banner on every Markdown page and in report.html")
def b01(ctx: Context) -> None:
    good = ctx.write("nuclei.jsonl", json.dumps(BANNER_HIT) + "\n")
    ctx.run(good, "missing.jsonl", "-f", "nuclei", "-o", "md", expect_code=1)
    ctx.check_startswith("index.md", f"> {BANNER} See Import status below.\n\n# Pentest Report Summary",
                         ctx.text("md/index.md"))
    ctx.check_startswith("exposed-debug-page.md",
                         f"> {BANNER} See Import status in [index.md](index.md).\n\n# Exposed debug page",
                         ctx.text("md/exposed-debug-page.md"))
    page = ctx.text("md/report.html")
    ctx.check_startswith("report.html body",
                         '<div class="incomplete-banner" role="alert"><strong>WARNING: INCOMPLETE REPORT.</strong> '
                         "1 input problem(s). Findings from inputs that could not be read are missing. "
                         "See Import status below.</div>\n",
                         page.split("<body>\n", 1)[-1])
    ctx.run(good, "-f", "nuclei", "-o", "complete")
    ctx.check("complete run: index.md has no banner",
              ctx.text("complete/index.md").startswith("# Pentest Report Summary"), True)
    ctx.check("complete run: report.html has no banner",
              "WARNING: INCOMPLETE REPORT." in ctx.text("complete/report.html"), False)


@scenario("C01", "Incomplete run: CSV status file next to report.csv")
def c01(ctx: Context) -> None:
    good = ctx.write("nuclei.jsonl", json.dumps(BANNER_HIT) + "\n")
    ctx.run(good, "missing.jsonl", "-f", "nuclei", "--format-out", "csv", "-o", "csv", expect_code=1)
    ctx.check("report.csv titles", [row["Title"] for row in ctx.csv_rows("csv/report.csv")], ["Exposed debug page"])
    status = ctx.json("csv/report.csv.status.json")
    ctx.check("status: schema_version, complete, finding_count",
              [status.get("schema_version"), status.get("complete"), status.get("finding_count")], [2, False, 1])
    errors = status.get("errors") or []
    ctx.check("status: one error", len(errors), 1)
    ctx.check_in("status: the error names the missing file", "missing.jsonl", json.dumps(errors))


# Golden corpus --------------------------------------------------------------------------

def project(finding: dict[str, Any]) -> dict[str, Any]:
    """The fields of a report.json finding that the golden files hold (a copy of the projection
    in tests/corpus.py, so this script does not import the test suite)."""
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
    return sorted(findings, key=lambda finding: json.dumps(finding, sort_keys=True))


def _golden_scenario(path: Path) -> Callable[[Context], None]:
    def run(ctx: Context) -> None:
        golden = json.loads(path.read_text(encoding="utf-8"))
        sample = FIXTURES / golden["sample"]
        ctx.out.write(f"  golden {path.relative_to(ROOT)}: sample {golden['sample']}, format {golden['format']}, "
                      f"{golden['merged_count']} merged finding(s)")
        ctx.run(sample, "--format", golden["format"], "--format-out", "json", "-o", "out")
        report = ctx.json("out/report.json")
        ctx.check("complete", report.get("complete"), True)
        ctx.check("merged finding count", len(report["findings"]), golden["merged_count"])
        expected = canonical(golden["findings"])
        actual = canonical([project(finding) for finding in report["findings"]])
        if actual == expected:
            ctx.check("projected findings equal the golden file", True, True)
        else:
            missing = [f for f in expected if f not in actual]
            extra = [f for f in actual if f not in expected]
            ctx.check("golden findings missing from the report", missing, [])
            ctx.check("report findings not in the golden file", extra, [])
    return run


def register_golden() -> None:
    for path in sorted(GOLDEN.glob("*.expected.json")):
        name = path.name.removesuffix(".expected.json")
        SCENARIOS.append((f"G:{name}", f"golden corpus: {name}", _golden_scenario(path)))


# Main -----------------------------------------------------------------------------------

def default_command() -> list[str]:
    found = shutil.which("scanfuse")
    return [found] if found else [sys.executable, "-m", "scanfuse.cli"]


def resolve_command(given: str | None) -> list[str]:
    if not given:
        return default_command()
    path = Path(given)
    for candidate in (path, path.with_name(path.name + ".exe")):
        if candidate.is_file():
            return [str(candidate.resolve())]
    found = shutil.which(given)
    if found:
        return [found]
    # A command line such as "python -m scanfuse.cli". Windows paths keep their backslashes.
    return shlex.split(given, posix=os.name != "nt")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    parser.add_argument("scanfuse", nargs="?", default=None,
                        help="scanfuse executable or command (default: scanfuse on PATH, else python -m scanfuse.cli)")
    parser.add_argument("--log", type=Path, default=None, help="also write the transcript to this file")
    parser.add_argument("--only", default=None, help="comma-separated scenario ids, for example S01,S05,G:grype")
    args = parser.parse_args(argv)

    if not GOLDEN.is_dir():
        parser.error(f"{GOLDEN} is missing; run the script from a scanfuse checkout")
    register_golden()
    selected = SCENARIOS
    if args.only:
        wanted = {item.strip() for item in args.only.split(",") if item.strip()}
        unknown = wanted - {ident for ident, _title, _func in SCENARIOS}
        if unknown:
            parser.error(f"unknown scenario id(s): {', '.join(sorted(unknown))}")
        selected = [entry for entry in SCENARIOS if entry[0] in wanted]

    command = resolve_command(args.scanfuse)
    # A Windows console may not encode every character that scanfuse prints.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    out = Transcript(args.log)
    out.write(f"scanfuse acceptance run, program under test: {shlex.join(command)}")
    try:
        version = subprocess.run([*command, "--version"], capture_output=True, timeout=TIMEOUT,  # noqa: S603
                                 stdin=subprocess.DEVNULL)
        out.write(f"version: {(version.stdout + version.stderr).decode('utf-8', 'replace').strip()} "
                  f"(exit code {version.returncode})")
    except (OSError, subprocess.SubprocessError) as error:
        out.write(f"cannot run the program: {error}")
        out.close()
        return 2

    passed: list[str] = []
    failed: list[str] = []
    for ident, title, func in selected:
        out.write()
        out.write(f"=== {ident}: {title}")
        with tempfile.TemporaryDirectory(prefix="scanfuse-acceptance-") as tmp:
            ctx = Context(command, Path(tmp), out)
            try:
                func(ctx)
            except Exception as error:  # a crash in one scenario must not stop the others
                buffer = io.StringIO()
                traceback.print_exception(error, file=buffer, limit=3)
                out.write("  ERROR " + buffer.getvalue().rstrip().replace("\n", "\n        "))
                ctx.failures.append(f"error: {error!r}")
        if ctx.failures:
            failed.append(ident)
            out.write(f"--- {ident} FAILED ({len(ctx.failures)} of {ctx.checks} checks failed)")
        else:
            passed.append(ident)
            out.write(f"--- {ident} passed ({ctx.checks} checks)")

    out.write()
    if failed:
        out.write(f"failed scenarios: {', '.join(failed)}")
    out.write(f"acceptance summary: {len(selected)} scenarios, {len(passed)} passed, {len(failed)} failed")
    out.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
