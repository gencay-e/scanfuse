# Development and building

```bash
uv sync --locked --extra dev
uv run playwright install chromium
uv run ruff check .
uv run mypy scanfuse
uv run pytest tests/
```

Build a standalone binary with PyInstaller:

```bash
uv run python build.py
```

The binary is written to `dist/`. Verify packaged execution with:

```bash
SCANFUSE_EXE=dist/scanfuse uv run pytest tests/test_packaged_cli.py
```

On Windows PowerShell:

```powershell
$env:SCANFUSE_EXE = (Resolve-Path .\dist\scanfuse.exe).Path
uv run pytest tests/test_packaged_cli.py
```

Check throughput on synthetic workloads with `uv run python tools/large_check.py 100000`. Standalone Linux binaries link dynamically against the build host's glibc; build on the oldest target base OS you support.

Run the acceptance scenarios (the 1.3.0 fixes S01 to S13, the incomplete-run banner and CSV status file, and the whole reference corpus against `tests/golden`) against any build. The script prints a transcript of every command, exit code and check and exits with code 1 if one fails:

```bash
uv run python scripts/acceptance.py                       # scanfuse on PATH
uv run python scripts/acceptance.py dist/scanfuse --log acceptance.log
```

## Performance

`scripts/benchmark.py` writes synthetic Nuclei files with 1,000 and 10,000 findings (half of them merge into the other half), runs the scanfuse command line on them end to end with JSON and CSV output, checks the finding counts, and prints the wall time and the peak memory (maximum resident set size) of each scanfuse process:

```bash
uv run python scripts/benchmark.py                        # 1,000 and 10,000 findings, JSON and CSV
uv run python scripts/benchmark.py --large                # also 100,000 findings
uv run python scripts/benchmark.py --formats json,csv,markdown,sarif,pdf
uv run python scripts/benchmark.py --scanfuse dist/scanfuse   # a standalone build
```

It exits with code 1 when a run of up to 10,000 findings takes longer than `--max-seconds` (default 9) or uses more than `--max-mb` MiB (default 760); both defaults are about three times the values below. Runs with 100,000 findings are only checked against limits you pass. Peak memory is not available on Windows.

Measured on 2026-12-02 on a Linux VM with 2 vCPUs (Intel Xeon, 2.30 GHz) and 8 GB RAM, Python 3.13, while another CPU-heavy job was running, so the times are noisy:

| Findings (merged) | JSON | CSV | Markdown and HTML | SARIF |
|---|---|---|---|---|
| 1,000 (500) | 0.4 s, 62 MiB | 0.4 s, 58 MiB | | |
| 10,000 (5,000) | 2.8 s, 253 MiB | 2.7 s, 214 MiB | 12.6 s, 277 MiB | 3.2 s, 274 MiB |
| 100,000 (50,000) | 39.9 s, 2,243 MiB | 40.0 s, 1,765 MiB | 151.7 s, 2,351 MiB | 46.8 s, 2,444 MiB |
