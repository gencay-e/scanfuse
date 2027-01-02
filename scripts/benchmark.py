"""End-to-end benchmark and regression gate for the scanfuse command line.

Usage:
    python scripts/benchmark.py [--sizes 1000,10000] [--large] [--formats json,csv]
                                [--scanfuse PATH] [--repeat N]
                                [--max-seconds S] [--max-mb MB]

What it does:
    For each size it writes a synthetic Nuclei JSONL file with that many findings into a
    temporary directory. Half of the findings have a title of their own; the other half repeat
    those titles on other hosts with other evidence, so the merge step has real work to do
    (N results become N/2 merged findings with N hosts and N evidence entries in total).
    It then runs the scanfuse command line once per output format, end to end: parsing,
    merging and export. JSON and CSV are measured by default; markdown (index.md, finding pages
    and report.html), sarif and pdf can be added with --formats. Each output is checked for the
    expected number of findings, so a fast but broken run does not pass.

How it measures:
    scanfuse runs as a subprocess (not in-process), by default `python -m scanfuse.cli` with the
    interpreter that runs this script, or the executable given with --scanfuse (for example a
    PyInstaller build). Generating the input is not timed.
    * Wall time: time.perf_counter() around the subprocess, including interpreter start-up.
    * Peak memory: the maximum resident set size of that one child process, read with
      os.wait4() (the same rusage that resource.getrusage(RUSAGE_CHILDREN) sums up, but for
      one child only, so earlier runs do not mask later ones). Linux reports kilobytes and
      macOS bytes; both are converted to MiB. os.wait4 does not exist on Windows: memory is
      then shown as n/a and --max-mb is not checked.
    With --repeat N each run is repeated and the fastest time and the highest memory are kept.

Regression gate:
    --max-seconds and --max-mb are limits for every single run of a size up to 10,000. The
    defaults are about three times the values measured on the reference machine (see
    docs/development.md, section Performance) and leave room for slower CI runners. Runs with 100,000
    findings (--large) are only checked against limits given explicitly on the command line.
    Pass 0 to switch a limit off. The exit code is 1 if a limit is exceeded or an output check
    fails, otherwise 0.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_SIZES = (1_000, 10_000)
LARGE_SIZE = 100_000
FORMATS = ("json", "csv", "markdown", "sarif", "pdf")
# About three times the slowest run (2.75 s) and the highest peak (253 MiB) measured for
# 10,000 findings (JSON and CSV) on the reference machine. See docs/development.md, section Performance.
DEFAULT_MAX_SECONDS = 9.0
DEFAULT_MAX_MB = 760.0
SEVERITIES = ("info", "low", "medium", "high", "critical")


def generate(path: Path, count: int) -> int:
    """Write `count` Nuclei JSONL results to `path`. Returns the number of distinct titles."""
    unique = max(1, count // 2)
    with path.open("w", encoding="utf-8") as out:
        for i in range(count):
            t = i % unique
            out.write(json.dumps({
                "template-id": f"bench-template-{t}",
                "type": "http",
                "host": f"host-{i}.example.test",
                "ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
                "matched-at": f"http://host-{i}.example.test/path-{t}",
                "info": {
                    "name": f"Benchmark finding {t}",
                    "severity": SEVERITIES[t % len(SEVERITIES)],
                    "description": f"Description of template {t}",
                },
                "request": f"GET /path-{t}?run={i} HTTP/1.1",
                "response": f"HTTP/1.1 200 OK\nunique-{i}",
            }) + "\n")
    return unique


def scanfuse_command(explicit: str | None) -> list[str]:
    if not explicit:
        return [sys.executable, "-m", "scanfuse.cli"]
    path = Path(explicit)
    for candidate in (path, path.with_name(path.name + ".exe")):
        if candidate.is_file():
            return [str(candidate.resolve())]
    found = shutil.which(explicit)
    if found:
        return [found]
    # A command line such as "python -m scanfuse.cli". Windows paths keep their backslashes.
    return shlex.split(explicit, posix=os.name != "nt")


def run_once(command: list[str], source: Path, out: Path, fmt: str) -> tuple[float, float | None, int, str]:
    """Run scanfuse once. Returns (seconds, peak MiB or None, exit code, output)."""
    args = [*command, str(source), "-f", "nuclei", "--format-out", fmt, "-o", str(out)]
    with tempfile.TemporaryFile() as log:
        start = time.perf_counter()
        # The command is scanfuse itself, chosen by the person running the benchmark.
        proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)  # noqa: S603
        peak: float | None = None
        if hasattr(os, "wait4"):
            _pid, status, usage = os.wait4(proc.pid, 0)
            seconds = time.perf_counter() - start
            code = os.waitstatus_to_exitcode(status)
            proc.returncode = code
            divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
            peak = usage.ru_maxrss / divisor
        else:
            code = proc.wait()
            seconds = time.perf_counter() - start
        log.seek(0)
        text = log.read().decode("utf-8", errors="replace")
    return seconds, peak, code, text


def check_output(fmt: str, out: Path, count: int, unique: int) -> list[str]:
    """Problems with the output of one run (empty list when it looks right)."""
    problems: list[str] = []
    try:
        if fmt == "json":
            data = json.loads((out / "report.json").read_text(encoding="utf-8"))
            findings = data["findings"]
            if data.get("complete") is not True:
                problems.append("report.json is not marked complete")
            if len(findings) != unique:
                problems.append(f"{len(findings)} findings, expected {unique}")
            hosts = sum(len(f["hosts"]) for f in findings)
            if hosts != count:
                problems.append(f"{hosts} hosts, expected {count}")
        elif fmt == "csv":
            with (out / "report.csv").open(newline="", encoding="utf-8") as stream:
                rows = list(csv.reader(stream))[1:]
            if len(rows) != unique:
                problems.append(f"{len(rows)} CSV rows, expected {unique}")
            status = json.loads((out / "report.csv.status.json").read_text(encoding="utf-8"))
            if status.get("complete") is not True or status.get("finding_count") != unique:
                problems.append(f"report.csv.status.json says {status.get('finding_count')} findings, "
                                f"complete={status.get('complete')}")
        elif fmt == "markdown":
            pages = [p for p in out.glob("*.md") if p.name != "index.md"]
            if len(pages) != unique:
                problems.append(f"{len(pages)} finding pages, expected {unique}")
            if not (out / "report.html").is_file():
                problems.append("report.html is missing")
        elif fmt == "sarif":
            results = json.loads((out / "report.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
            if len(results) != unique:
                problems.append(f"{len(results)} SARIF results, expected {unique}")
        elif fmt == "pdf":
            if not (out / "report.pdf").read_bytes().startswith(b"%PDF-"):
                problems.append("report.pdf is not a PDF file")
    except (OSError, ValueError, KeyError, IndexError) as error:
        problems.append(f"cannot read the {fmt} output: {error}")
    return problems


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sizes", default=",".join(str(s) for s in DEFAULT_SIZES),
                        help="comma-separated numbers of findings (default: 1000,10000)")
    parser.add_argument("--large", action="store_true", help=f"also run {LARGE_SIZE:,} findings")
    parser.add_argument("--formats", default="json,csv",
                        help=f"comma-separated output formats out of {','.join(FORMATS)} (default: json,csv)")
    parser.add_argument("--scanfuse", default=None,
                        help="scanfuse executable or command (default: this Python with -m scanfuse.cli)")
    parser.add_argument("--repeat", type=int, default=1, help="runs per measurement (default: 1)")
    parser.add_argument("--max-seconds", type=float, default=None,
                        help=f"limit per run in seconds (default: {DEFAULT_MAX_SECONDS:g}; 0 = off)")
    parser.add_argument("--max-mb", type=float, default=None,
                        help=f"limit per run for peak memory in MiB (default: {DEFAULT_MAX_MB:g}; 0 = off)")
    args = parser.parse_args(argv)
    try:
        args.size_list = [int(s) for s in args.sizes.split(",") if s.strip()]
    except ValueError:
        parser.error("--sizes must be comma-separated integers")
    if args.large and LARGE_SIZE not in args.size_list:
        args.size_list.append(LARGE_SIZE)
    if any(size < 2 for size in args.size_list):
        parser.error("every size must be at least 2")
    args.format_list = [f.strip() for f in args.formats.split(",") if f.strip()]
    unknown = sorted(set(args.format_list) - set(FORMATS))
    if unknown or not args.format_list:
        parser.error(f"unknown output format(s): {', '.join(unknown) or '(none)'}")
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    return args


def limits_for(size: int, args: argparse.Namespace) -> tuple[float | None, float | None]:
    """The (seconds, MiB) limits that apply to a run of `size` findings. None means no limit."""
    def pick(given: float | None, default: float) -> float | None:
        if given is not None:
            return given or None
        return default if size <= max(DEFAULT_SIZES) else None
    return pick(args.max_seconds, DEFAULT_MAX_SECONDS), pick(args.max_mb, DEFAULT_MAX_MB)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    command = scanfuse_command(args.scanfuse)
    print(f"scanfuse command: {shlex.join(command)}")
    print(f"platform: {sys.platform}, Python {sys.version.split()[0]}, {os.cpu_count()} logical CPUs")
    print("peak memory: max RSS of the scanfuse process (os.wait4)" if hasattr(os, "wait4")
          else "peak memory: not available on this platform")
    print()
    print(f"{'findings':>9} {'merged':>7} {'format':<9} {'seconds':>8} {'peak MiB':>9}  result")
    failed = False
    with tempfile.TemporaryDirectory(prefix="scanfuse-bench-") as tmp:
        work = Path(tmp)
        for size in args.size_list:
            source = work / f"nuclei-{size}.jsonl"
            unique = generate(source, size)
            max_seconds, max_mb = limits_for(size, args)
            for fmt in args.format_list:
                best: float | None = None
                peak: float | None = None
                problems: list[str] = []
                for attempt in range(args.repeat):
                    out = work / f"out-{size}-{fmt}-{attempt}"
                    seconds, run_peak, code, text = run_once(command, source, out, fmt)
                    if code != 0:
                        problems.append(f"exit code {code}: {text.strip()[-400:]}")
                        break
                    problems += check_output(fmt, out, size, unique)
                    best = seconds if best is None else min(best, seconds)
                    if run_peak is not None:
                        peak = run_peak if peak is None else max(peak, run_peak)
                if best is not None and max_seconds is not None and best > max_seconds:
                    problems.append(f"{best:.2f} s is over the limit of {max_seconds:g} s")
                if peak is not None and max_mb is not None and peak > max_mb:
                    problems.append(f"{peak:.0f} MiB is over the limit of {max_mb:g} MiB")
                time_text = f"{best:8.2f}" if best is not None else f"{'-':>8}"
                peak_text = f"{peak:9.0f}" if peak is not None else f"{'n/a':>9}"
                print(f"{size:>9} {unique:>7} {fmt:<9} {time_text} {peak_text}  "
                      f"{'OK' if not problems else 'FAILED'}", flush=True)
                for problem in problems:
                    print(f"    - {problem}")
                failed = failed or bool(problems)
    def describe(limit: float | None, unit: str) -> str:
        return f"{limit:g} {unit}" if limit is not None else f"no {unit} limit"
    limits = [f"{s:,}: {describe(limits_for(s, args)[0], 's')}, {describe(limits_for(s, args)[1], 'MiB')}"
              for s in args.size_list]
    print()
    print("limits per run (" + "; ".join(limits) + ")")
    print("FAILED" if failed else "PASSED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
