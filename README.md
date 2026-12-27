<div align="center">

<img alt="scanfuse logo: three strands join into one arrow" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/scanfuse-logo.svg" width="140">

# scanfuse

[![PyPI](https://img.shields.io/pypi/v/scanfuse.svg)](https://pypi.org/project/scanfuse/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/gencay-e/scanfuse/blob/main/LICENSE)
[![CI](https://github.com/gencay-e/scanfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/gencay-e/scanfuse/actions/workflows/ci.yml)

</div>

> [!NOTE]
> This page describes version 1.6.0, planned for early January 2027. PyPI still has 1.5.0, without Word export, CSV import, your own findings, accepted risks, the cover, German reports, and severity colors in `report.html`. For 1.5.0, see its [README](https://github.com/gencay-e/scanfuse/blob/v1.5.0/README.md).

**Many scans, one pentest report.** scanfuse reads the files of your scanners, merges duplicate findings, adds the ones you found by hand, and writes a report you can send. It runs on your machine and makes no network requests.

```bash
pipx install scanfuse
scanfuse nmap.xml nuclei.json zap.xml -o report   # then open report/report.html
```

<img alt="Files from Nmap, Nuclei, ZAP, Burp, Nessus, Trivy, SARIF, Semgrep, Grype, Nikto, testssl.sh and CSV, plus your own findings in YAML, go into scanfuse. It writes report.pdf, report.docx, report.html, index.md, report.json, report.csv and report.sarif." src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/scanfuse-flow.svg" width="900">

## What you get

<img alt="Three pages of a PDF report: a cover with client, period, scope and summary, a management summary with the number of findings per severity, and two findings with evidence" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/report-pdf.png" width="900">

<p align="center"><em>PDF report (<code>--format-out pdf</code>): cover, summary, findings</em></p>

* **One entry per problem:** Findings with the same title, identifiers, port, and location merge. Every host and the evidence of every tool stay in the report. [How merging works](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#deduplication-and-filter-order)
* **Your own findings:** Write what no scanner found into a YAML file and pass it like a scan. [Format](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#your-own-findings)
* **Accepted risks and false positives:** They move into a section of their own, with your reason. [Rules](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#accepted-risks-and-false-positives)
* **Retests:** `--baseline` marks each finding as `new`, `unchanged`, or `resolved`. [Details](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#retest-baseline-comparison---baseline)
* **Cover in English or German:** Title, client, scope, summary, and logo come from the configuration. `--lang de` translates the headings and labels of the report. [Cover](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#cover)

`report.html` is a single file with search, a severity filter, and a light and dark theme:

<img alt="Findings overview in the HTML report: a list of findings with severity, title, location, source tool and number of hosts" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/report-summary.png" width="900">

The images show public sample scans with a made-up client and one made-up finding. A complete report to click through is in [examples/](https://github.com/gencay-e/scanfuse/tree/main/examples).

## Install

Requires Python 3.12 or newer:

```bash
pipx install scanfuse                                   # from PyPI
pipx install git+https://github.com/gencay-e/scanfuse   # latest main branch
```

You can also install with `pip install scanfuse`, or from a local checkout with `pipx install .`.

Standalone executables for Linux (`x86_64`), Windows (`x86_64`), and macOS (`arm64`) are attached to each release on the [Releases page](https://github.com/gencay-e/scanfuse/releases) along with `SHA256SUMS`. To compile your own executable, see [Development and building](https://github.com/gencay-e/scanfuse/blob/main/docs/development.md).

## Try it

No scan at hand? Two small test files show a ZAP and a Burp finding merged into one:

```bash
base=https://raw.githubusercontent.com/gencay-e/scanfuse/main/tests/fixtures
curl -fLO "$base/dummy_zap.xml" -fLO "$base/dummy_burp_view.xml"
scanfuse dummy_zap.xml dummy_burp_view.xml -o demo
```

Open `demo/report.html`. "SQL Injection" lists both tools as its source.

## Usage

```bash
scanfuse nmap.xml zap.xml findings.yaml -o report          # scans and your own findings
scanfuse nmap.xml zap.xml --format-out pdf -o report       # or docx, json, csv, sarif
scanfuse scan.xml --min-severity High --host 192.0.2.1 -o report
scanfuse scan.xml --baseline previous/report.json -o retest
cat scan.json | scanfuse -o report
```

scanfuse detects the format of each file. If a file is ambiguous, name the format with `-f`, for example `-f trivy`. `scanfuse --help` lists all options.

A small configuration (`.scanfuse.yaml` in the current folder, or any file with `-c`):

```yaml
report:
  title: Pentest Webshop
  client: Example GmbH
  period: 2026-01-05 to 2026-01-16

triage:
  - host: 192.0.2.5
    title: "SMB signing disabled"
    status: accepted
    reason: "Old device, will be replaced in March"
```

## Good to know

* Two tools that name the same problem differently stay two findings. For Trivy and Grype, `--merge-packages` joins them.
* If a file cannot be read, scanfuse says so, marks the report as incomplete, and exits with code 1.
* An existing report is only overwritten with `--replace`.
* Keep the scanner files. [Some fields](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md#what-is-not-imported) are not imported.

## Documentation

* [Reference](https://github.com/gencay-e/scanfuse/blob/main/docs/reference.md): options, input formats, outputs, configuration, and retest rules
* [Development](https://github.com/gencay-e/scanfuse/blob/main/docs/development.md): tests, standalone builds, and benchmarks
* [Changelog](https://github.com/gencay-e/scanfuse/blob/main/CHANGELOG.md)
* [Security policy](https://github.com/gencay-e/scanfuse/blob/main/SECURITY.md) and [security model](https://github.com/gencay-e/scanfuse/blob/main/docs/security-model.md)

## Limits and security posture

* **Untrusted inputs:** XML parsers use `defusedxml` (blocking external entities and entity expansion without resolving external DTDs). Scalar report fields are Markdown-escaped, HTML fragments pass through `nh3`, and evidence sits in dynamic backtick fences. Scanner `http`/`https` links inside descriptions and references remain clickable.
* **PDF scale:** Rendering large PDFs is CPU-bound in `fpdf2`; use Markdown, JSON, or CSV for scans with thousands of findings.
* **CI scope:** The test suite runs on Python 3.12, 3.13, and 3.14 on Linux, Windows, and macOS (including Chromium browser checks for `report.html`). Release builds compile and test standalone executables on Ubuntu 22.04 (`x86_64`), Windows (`x86_64`), and macOS (`arm64`). Excel Power Query tests run when Windows Excel is present.

## Contributing and License

See [CONTRIBUTING.md](https://github.com/gencay-e/scanfuse/blob/main/CONTRIBUTING.md) before opening a PR. MIT License ([LICENSE](https://github.com/gencay-e/scanfuse/blob/main/LICENSE)); standalone archives bundle third-party notices (including LGPL-3.0 `fpdf2`) in `THIRD_PARTY_LICENSES.txt`.
