<div align="center">

<img alt="scanfuse logo: three strands join into one arrow" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/scanfuse-logo.svg" width="140">

# scanfuse

[![PyPI](https://img.shields.io/pypi/v/scanfuse.svg)](https://pypi.org/project/scanfuse/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/gencay-e/scanfuse/blob/main/LICENSE)
[![CI](https://github.com/gencay-e/scanfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/gencay-e/scanfuse/actions/workflows/ci.yml)

</div>

**Turn a folder of scanner output into one report.** `scanfuse` reads Nmap, Nuclei, OWASP ZAP, Burp Suite, Nessus, Trivy, SARIF, Semgrep, Grype, Nikto, and testssl.sh files, merges matching findings, and writes Markdown, standalone HTML, JSON, CSV, SARIF, or PDF. It runs locally and makes no network requests.

```bash
pipx install scanfuse
scanfuse nmap.xml nuclei.json zap.xml -o report   # then open report/report.html
```

Findings merge only when title, identifiers, port, and location match (see [Deduplication](#deduplication-and-filter-order)). Two tools that name the same issue differently stay two findings; for Trivy and Grype, `--merge-packages` joins them.

<img alt="Scan files from Nmap, Nuclei, ZAP, Burp, Nessus, Trivy, SARIF, Semgrep, Grype, Nikto, and testssl.sh go into scanfuse, which outputs index.md, report.html, report.json, report.csv, report.sarif, or report.pdf" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/scanfuse-flow.svg" width="900">

Release history is in [CHANGELOG.md](https://github.com/gencay-e/scanfuse/blob/main/CHANGELOG.md). Security guarantees and threat boundaries are in [SECURITY.md](https://github.com/gencay-e/scanfuse/blob/main/SECURITY.md) and [docs/security-model.md](https://github.com/gencay-e/scanfuse/blob/main/docs/security-model.md).

## Example

<img alt="Summary view of the standalone HTML report" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/report-summary.png" width="900">

<img alt="Finding detail view in the standalone HTML report" src="https://raw.githubusercontent.com/gencay-e/scanfuse/main/docs/images/report-finding.png" width="900">

`report.html` follows the system light or dark setting and has a search bar, a severity filter, and a theme selector that remembers its choice. The screenshots above come from the sample report in [examples/](https://github.com/gencay-e/scanfuse/tree/main/examples), generated from five tools (Nmap, ZAP, Trivy, Burp, and Nessus).

## Install

Requires Python 3.12 or newer:

```bash
pipx install scanfuse                                   # from PyPI
pipx install git+https://github.com/gencay-e/scanfuse   # latest main branch
```

You can also install with `pip install scanfuse`, or from a local checkout with `pipx install .`.

Standalone executables for Linux (`x86_64`), Windows (`x86_64`), and macOS (`arm64`) are attached to each release on the [Releases page](https://github.com/gencay-e/scanfuse/releases) along with `SHA256SUMS`. To compile your own executable, see [Development and building](#development-and-building).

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
scanfuse scan.xml -o report
scanfuse nmap.xml nuclei.json zap.xml -o report
scanfuse scan.json -f trivy --format-out json -o report
scanfuse scan.xml --min-severity High --host 192.0.2.1 -o report
scanfuse scan.xml --config rules.yaml --baseline previous/report.json -o retest
cat scan.json | scanfuse -o report
```

Pass one or more scan files, or `-` to read standard input. Format detection (`-f auto`, the default) recognizes all 11 formats; specify `-f` when an input is ambiguous or minimal (such as an empty JSON array).

### Options

| Option | Meaning |
|---|---|
| `-f`, `--format` | Input format (`auto` by default): `nmap`, `nuclei`, `zap`, `burp`, `nessus`, `trivy`, `sarif`, `semgrep`, `grype`, `nikto`, `testssl`. |
| `-c`, `--config` | YAML configuration file (defaults to `.scanfuse.yaml` in the current directory). |
| `--baseline` | Compare against a complete schema version 2 `report.json` to mark findings `new`, `unchanged`, or `resolved`. |
| `-o`, `--output` | Output directory (default: `report`). |
| `--format-out` | `markdown` (default), `json`, `csv`, `sarif`, or `pdf`. `markdown` writes `index.md`, one `.md` file per finding, and `report.html`. |
| `-s`, `--min-severity` | Minimum severity to export (`Critical`, `High`, `Medium`, `Low`, or `Info`; case-insensitive). |
| `--host` | Keep only findings affecting this IP or host name (case-insensitive, supports `*` and `?` wildcards). Applied before merging. |
| `-t`, `--template-dir` | Custom template folder with `finding.md.j2` and/or `index.md.j2`. Missing templates fall back to built-in defaults. |
| `--replace` | Overwrite an existing report in the output directory and prune untouched stale files tracked in the manifest. |
| `--csv-excel` | Write `report.csv` with a UTF-8 BOM and `;` separator for Excel in semicolon locales. |
| `--merge-packages` | Merge Trivy and Grype findings for the same vulnerability in the same package (see [Trivy and Grype](#trivy-and-grype)). Off by default. |
| `--version` | Show the installed version and exit. |

### Input formats

| `-f` | Supported formats and parser behavior |
|---|---|
| `nmap` | Nmap XML, including service CPE IDs and highest-accuracy OS guesses. |
| `nuclei` | Nuclei JSON and JSONL. Retains per-URL paths and queries in `observations`, and matcher names and extracted values as `matcher` evidence. |
| `zap` | OWASP ZAP XML (1.x and 2.x), including `param`, `attack`, `otherinfo`, CWE, and WASC IDs. |
| `burp` | Burp Suite XML issues export, preserving HTTP request/response evidence and classifications. |
| `nessus` | Tenable `.nessus` XML (IPv4 and IPv6 addresses, CVSS scores, and plugin IDs). |
| `trivy` | Trivy JSON object and legacy list reports, and `trivy k8s` reports (vulnerabilities, misconfigurations, secrets and licenses; in Kubernetes reports the asset is `namespace/kind/name`). Misconfigurations and secrets with a `StartLine` keep their `Target` file and lines in an observation's `physical_location`. CVSS as described in [CVSS selection](#cvss-selection-for-grype-and-trivy). Assets as described in [Trivy assets](#trivy-assets). |
| `sarif` | SARIF 2.1.0 (CodeQL, Semgrep `--sarif`, and others). Uses rule title/name as title and `path:line` as location. File locations (artifact URI, `uriBaseId` with its base URI, and region) are kept in the observation's `physical_location`; URL artifacts (`http`, `https`) are hosts, not files. Logical locations (`fullyQualifiedName`, `name`, `kind`) are kept in the observation's `logical_locations`, also when the result has a file location; their names are then added to the location in brackets, for example `src/shop/cart.py:42 [shop.cart.Cart.checkout]`, so results in different functions on the same line stay separate. Without a file location, the logical names are the location. |
| `semgrep` | Semgrep `--json`, retaining CWE/CVE metadata and `path:line` locations. The file, start line and column, and end line and column are kept in the observation's `physical_location`, shown in the detail report (for example `src/demo.py:5 (line 5, column 2 to line 5, column 9)`), and written to the SARIF export. Two hits of one rule on the same line in different columns are separate findings. |
| `grype` | Grype `-o json`. CVSS as described in [CVSS selection](#cvss-selection-for-grype-and-trivy). |
| `nikto` | Nikto JSON (host lists or nested wrapper objects), XML, and CSV, keeping HTTP methods and URLs with query strings. |
| `testssl` | testssl.sh `--jsonfile` and `--jsonfile-pretty`. Skips non-finding statuses (`OK`, `INFO`, `DEBUG`, `NONE`, `WARN`, `WARNING`); stops with an import error on `FATAL`. |

### What is not imported

Some fields stay in the original file only: Nuclei interaction and fuzzing data, ZAP requests and responses of "XML plus" reports, Semgrep fixes and code lines, SARIF code flows, Semgrep warnings about files it parsed only in part, the references of Nessus compliance checks, compliance checks that passed (scanfuse prints their number), and the CVSS of Grype's related vulnerabilities. Suppressed SARIF results are imported like active ones. Keep the scanner files next to the report.

### CVSS selection for Grype and Trivy

Grype and Trivy often list several CVSS entries per vulnerability. scanfuse keeps exactly one, with the score and vector taken from the same entry:

1. Only valid scores count: a number from 0 to 10. Other values are ignored.
2. The newest CVSS version with a valid score wins: v4.0, then v3 (3.0 and 3.1 rank equal), then v2. A v2 score never replaces a v3 or v4 score, even when it is higher.
3. Within that version:
   * Trivy uses the `nvd` score if there is one, otherwise the highest score. Equal scores go to the provider name that sorts first.
   * Grype uses the highest score. Equal scores go to the entry listed first (order: `cvss`, `cvssData`, `cvssV3`, `cvssV2`).
4. Without any valid score, only a vector is kept: the one of the newest version.

Trivy reads `V40Score`/`V40Vector`, `V3Score`/`V3Vector` and `V2Score`/`V2Vector`. Grype reads the version from the entry's `version` field, then from the legacy `cvssV3`/`cvssV2` key, then from the vector (`CVSS:4.0/`, `CVSS:3.x/`, or a v2 vector with `Au:`). A Grype score whose version cannot be determined ranks below v2. The output has no separate version field; v3 and v4 vectors carry the version in their prefix.

The same rule decides the summary CVSS of findings that several tools report and scanfuse merges:

1. The newest CVSS version wins: v4.0, then v3 (3.0 and 3.1 rank equal), then v2, then scores whose version is unknown. A Nessus v2 score of 7.5 therefore loses to a Trivy v3 score of 6.1.
2. Within that version the highest score wins. Equal scores go to the finding that has a vector.
3. Score and vector always come from the same finding. Without any score, the vector of the newest version is kept.

The version comes from the vector: `CVSS:4.0/` is v4.0, `CVSS:3.0/` and `CVSS:3.1/` are v3, and a vector that starts with `AV:`, `AC:` and `Au:` (optionally with a `CVSS2#` prefix or in parentheses) is v2. A score without a vector, or with a vector in another form, has an unknown version. `merge.cvss` in `report.json` and the **Merge explanation** of the detail report name the chosen score, vector, version, tool, and input file.

### Trivy assets

scanfuse reports each Trivy finding on one asset, shown as its host name.

Current Trivy writes a JSON object. There, the asset comes from the report, never from a result's `Target`:

1. `ArtifactName`, for example `registry.example/shop/web:1.4`, `/home/ci/shop`, or a repository URL.
2. Without `ArtifactName`: the first `Metadata.RepoTags` entry, then the first `Metadata.RepoDigests` entry, then `Metadata.ImageID`.
3. `ArtifactName` `.` (a scan of the current directory) or no name at all: a local asset named after `ArtifactType` (for example `filesystem`), or `artifact` if the type is missing too.

The `Target` of each result (an OS label, a lock file, a Dockerfile path) stays in the finding's `target` evidence. If the report has `Metadata.ImageID` or `Metadata.RepoDigests`, every finding also gets an `artifact` evidence entry with the asset name, `ArtifactType`, image ID, and repo digests, so two builds under the same tag can be told apart in the report.

Older Trivy versions write a bare list of results without `ArtifactName`, `ArtifactType`, or `Metadata`. scanfuse cannot know the image ID, digest, or artifact type there, and it does not add `artifact` evidence. Each result's `Target` becomes the asset, including the OS suffix Trivy adds (for example `shop-web:1.4 (alpine 3.19.1)`). Language package results that follow an OS package result stay on that image's asset. scanfuse treats a result as a language package result if its `Class` is `lang-pkgs`, its `Type` is a known language package type (such as `npm` or `pip`), or its `Target` is a path with `/` and no `:`. Any other result starts a new asset. An empty or `.` target becomes the local asset `artifact`.

### Existing reports and safe overwriting

`scanfuse` builds reports in a staging directory before publishing and stops with exit code 2 if target files already exist without `--replace`.

With `--replace`, stale files from a previous run are removed only when `.scanfuse-manifest-<kind>.json` lists them as plain file names (never dotfiles or subpaths) with a matching SHA-256 digest. Files edited manually after generation or listed without digests (manifests from 1.0.2 or earlier) are preserved. Because the manifest itself is unauthenticated, anyone with write access to the output directory can alter files in it.

If replacement fails mid-step, `scanfuse` restores the prior files from staging and keeps the backup directory path in the error message if recovery fails. A process crash or power loss during replacement can still leave mixed state. PDF exports write directly without a manifest file.

### Incomplete runs and exit codes

An input, configuration, or baseline error makes `scanfuse` exit with code 1. If the run recovered findings, requested a baseline comparison, or encountered a configuration error, it writes a report marked incomplete. JSON sets `"complete": false` and lists `errors`, CSV uses `Import Status` and `report.csv.status.json`, and SARIF sets `executionSuccessful: false`. Markdown (`index.md` and every finding page), HTML, and PDF (every page) start with a `WARNING: INCOMPLETE REPORT.` banner that gives the number of input problems and points to the list of them (**Import status** in `index.md` and HTML, **Import errors** on the first PDF page).

| Code | Meaning |
|---|---|
| `0` | Completed cleanly. |
| `1` | Incomplete or failed: an input file, `.scanfuse.yaml`, or `--baseline` failed to load, no input was given, or writing failed. |
| `2` | Invalid arguments, `--output` points to an existing file, or output files already exist without `--replace`. |

## Deduplication and filter order

Findings from multiple inputs are merged when all six keys match:

* Title (ignoring surrounding whitespace and case)
* Shared non-tool identifiers (`CVE`, `GHSA`, `CWE`, `WASC`)
* Port
* Set of `(method, location)` pairs from `observations` (HTTP methods normalized to upper case; URL paths, parameters, and `path:line` values compared case-sensitively)
* For file locations, the line and column range (start line, start column, end line, end column) of each observation, so two hits of one rule on the same line in different columns stay separate, while the same range imported twice is merged
* Tool-local IDs when reported by the same tool (e.g., two distinct Nessus plugin IDs remain separate)

Merged findings preserve every host, observation, and raw evidence entry (tagged with `source` and `hosts`), keeping per-tool descriptions, severities, and remediations under **Reported by** (`sources` in JSON). The consolidated severity is the maximum reported severity; the summary CVSS score comes from the newest CVSS version and is the highest score within it, paired with its own vector (see [CVSS selection](#cvss-selection-for-grype-and-trivy)). If tools supply CVSS vectors whose base metrics disagree, `cvss_merge_conflict` is set to `true`.

Every export names the tool and the hosts of each evidence entry: JSON and SARIF in the `source` and `hosts` fields, the CSV `Evidence` column in the header of each entry (for example `http-request (Source: nuclei; Hosts: 192.0.2.11 (alpha.example.test)):`), and Markdown, HTML, and PDF in a `Source: ...; Hosts: ...` line next to the evidence. Evidence that several hosts share lists all of them. Evidence of a finding with a single host belongs to that host. Evidence that cannot be attributed to one host reads `Hosts: unknown`.

### Trivy and Grype

Trivy and Grype name the same vulnerability differently, so by default it stays two findings. With `--merge-packages` it becomes one:

```bash
trivy image -f json -o trivy.json alpine:3.10
grype alpine:3.10 -o json > grype.json
scanfuse trivy.json grype.json --merge-packages -o report
```

* Package findings of both tools get the title `<id> in <package>`, for example `CVE-2021-36159 in apk-tools`. They merge when id and package name are equal. The id is the CVE if the finding has exactly one, otherwise the id of the scanner.
* Severity, title and text of each tool stay under **Reported by**.
* As for every other finding, the host is not part of the comparison, and neither is the installed version: one finding lists every image and version, with the evidence of each.
* Use the option for the baseline and the retest, or for neither. Otherwise the scopes differ, see [Retest baseline comparison](#retest-baseline-comparison---baseline).
* It does not apply to SARIF exports of Trivy or Grype.

Processing order:

1. `--host` filter on raw parsed findings (dropping non-matching observations and attributed evidence so merged scores reflect only selected hosts).
2. `overrides` and `exclusions` from configuration.
3. Deduplication.
4. `--baseline` retest comparison (when enabled).
5. `ignore_titles` from configuration.
6. `--min-severity`.

## Outputs

### JSON (`report.json`)

`report.json` is a top-level object with `schema_version` 2. [`schemas/report.schema.json`](https://github.com/gencay-e/scanfuse/blob/main/schemas/report.schema.json) describes it as a JSON Schema (draft 2020-12), including the fields added in 1.3.0; `tests/test_report_schema.py` validates real exports against it.

```json
{
  "schema_version": 2,
  "tool_version": "1.5.0",
  "complete": true,
  "scope": {
    "scanner_families": ["zap"],
    "host_filter": null,
    "min_severity": null,
    "config_fingerprint": "sha256:a1395f90557cda8bad07e136a8ec6f0fd9e54291cd43751666eb48163162d04d"
  },
  "baseline_comparison": null,
  "errors": [],
  "findings": [
    {
      "status": null,
      "title": "SQL Injection",
      "severity": "High",
      "cvss_score": 8.6,
      "cvss_vector": null,
      "description": "...",
      "remediation": null,
      "hosts": [{"ip": "10.0.0.1", "hostname": null, "os": null, "port": null}],
      "evidence": [],
      "source_tool": "zap",
      "slug": null,
      "identifiers": ["CVE-2024-0001"],
      "references": [],
      "port": "443/tcp",
      "observations": [
        {"host": "10.0.0.1", "method": "POST", "location": "/account", "source_tool": "zap"}
      ],
      "sources": [],
      "tags": [],
      "cvss_merge_conflict": false,
      "input_file": "zap.xml"
    }
  ],
  "resolved": []
}
```

Provenance fields of each finding:

* `input_file`: the name of the input file the finding was read from, without its folder (`stdin` for `-`). Merged findings have no `input_file`; see `merge`.
* `evidence[].input_files`: the input files of each evidence entry. Evidence that several inputs report the same way lists every file.
* `sources[].input_file`: the input file of each merged report.
* `merge`: only on merged findings. It holds:
  * `rule`: the merge identity in words (see [Deduplication and filter order](#deduplication-and-filter-order)).
  * `key`: the shared values of that identity: `title` (case folded, as compared), `identifiers` without a tool prefix, `port`, and `places` (method and location pairs, sorted).
  * `merged`: `source_tool` and `input_file` of each merged report, in input order.
  * `severity`: the summary severity (`value`) with the `source_tool` and `input_file` it comes from. A configuration override sets `source_tool` to `configuration override`.
  * `cvss`: the summary `score`, `vector`, and CVSS `version` (`4.0`, `3.1`, `3.0`, `2.0`, or `null` when unknown) with their `source_tool` and `input_file`, or `null` without CVSS data.

  If several merged reports have the same summary severity or CVSS, the origin is picked in a fixed order (tool name, then text, then input file name), so it does not depend on the order of the inputs. A value taken from a finding that was itself merged before (for example a re-imported scanfuse SARIF export) keeps the origin recorded there. The detail report (Markdown, HTML, and PDF) shows the same information in a **Merge explanation** section, with one line per evidence entry naming its tool and input files.

Fields that are empty or unknown (`input_file`, `input_files`, `merge`, `logical_locations`, `physical_location`) are left out.

`scope` records what the run covered:

* `scanner_families`: input formats (parser names such as `nmap` or `sarif`) of the files that were read, also when they had no findings.
* `sarif_tools`: names of the tools that wrote the SARIF files. Left out without SARIF.
* `host_filter` and `min_severity`: the `--host` value (lower case) and `--min-severity` level, or `null`.
* `config_fingerprint`: SHA-256 of the validated `ignore_titles`, `overrides`, and `exclusions` as canonical JSON (sorted keys, no spaces). The value above is the fingerprint of an empty configuration. Template, output, and CSV options do not change findings and are not included.

`baseline_comparison` is `null` without `--baseline`. With it, it holds `scope` (`same`, `different`, or `unknown`), `differences` (the `scope` fields that differ), `baseline_scope`, and a `note` that the console, Markdown, HTML, PDF, and `report.csv.status.json` show as well. Reports from scanfuse 1.2 and earlier have no `tool_version`, `scope`, or `baseline_comparison`. These fields, like the other fields added in 1.3.0, are additive, so `schema_version` stays 2: scripts that read version 2 keep working and can ignore fields they do not know.

### CSV (`report.csv`)

Columns: `Title`, `Severity`, `CVSS`, `Hosts`, `Source Tool`, `Description`, `Remediation`, `Evidence`, `CVSS Vector`, `Port`, `Identifiers`, `References`, `Other Reports`, `Import Status`, `Affected`, `Retest Status`.

Every cell passes through spreadsheet formula neutralization: cells whose first non-whitespace, non-control, non-format character (after NFKC normalization) is `=`, `+`, `-`, or `@` are prefixed with `'`, as are raw values beginning with `\t`, `\r`, `\n`, space, or `\ufeff`. Plain values starting only with `\u00a0`, `\u200b`, or `\v` are left unmodified.

When opening `--csv-excel` files in Microsoft Excel via **Data > From Text/CSV** with `;` delimiter, disable automatic data type detection so IP addresses (such as `192.0.2.1`) are not converted into numbers.

### SARIF (`report.sarif`)

Exports SARIF 2.1.0 with one rule per finding and full observations (including `logical_locations` and `physical_location`) in result `properties`, so a re-import gives back the same findings.

Result `locations` list file locations first: each observation with a file location becomes a `physicalLocation` with `artifactLocation.uri`, `uriBaseId` when the input had one, and a `region` with `startLine`, `startColumn`, `endLine`, and `endColumn` as far as the scanner reported them. The logical locations of that observation (function, class) sit in the same location entry. scanfuse records file locations from SARIF (non-HTTP artifact URIs), Semgrep (path, start and end line and column), and Trivy misconfigurations and secrets (`Target` with `StartLine` and `EndLine`). Base URIs from the input's `originalUriBaseIds` are written to the run's `originalUriBaseIds`; when two inputs use the same base id for different base URIs, the second one is renamed (for example `SRCROOT_2`). Affected hosts follow as `logicalLocations` (`kind: "resource"`). Network and URL findings (hosts, ports, URLs) have no file, so they only get these logical locations and are never turned into file paths. GitHub code scanning can show the file and line of findings with a `physicalLocation`; it needs file URIs relative to the repository root, or a `uriBaseId` it can resolve.

### PDF (`report.pdf`)

A paged PDF report with severity summary counts, import error notices, per-finding pages with hosts, tags, source summaries, and evidence capped at 12,000 characters per item. It uses installed system Unicode fonts (Arial/Segoe UI on Windows, DejaVu/FreeSans/Liberation on Linux, Arial on macOS), falling back to Latin-1 when no Unicode font is present. A character that the font does not have, for example Chinese with Arial, appears as `?`; the HTML report shows all characters.

## Configuration (`.scanfuse.yaml`)

`scanfuse` loads `.scanfuse.yaml` in the working directory or the file specified via `-c` / `--config`. Both paths enforce strict schema validation (rejecting duplicate keys, unknown fields, and invalid types).

```yaml
ignore_titles:
  - "Wappalyzer"
  - "Header Missing"

overrides:
  - cve: CVE-2024-1234
    severity: High
    tags: [confirmed]
  - host: "10.0.0.*"
    port: "443/tcp"
    severity: Low

exclusions:
  - tool_id: "nessus-plugin:10202"
  - source_tool: "nikto"
    title: "*header*"
    location: "/admin*"
```

* `cve` and `tool_id` match complete finding identifiers case-insensitively (for example `CVE-2024-1234`, `nessus-plugin:10202`, or `zap-plugin:10202`).
* `port` matches the numeric port when given without protocol (`80` matches `80/tcp`) or exact string otherwise.
* `host` matches IP or host name case-insensitively with `*` and `?` wildcards.
* `source_tool` and `title` match case-insensitively (substring, or wildcard if `*`, `?`, or `[` is present); `location` matches observation locations case-sensitively.
* Rules apply to each finding before merging. A rule for one host or tool leaves the same finding of other hosts and tools alone; a merged finding then has the highest remaining severity. A single finding that covers several places, such as a ZAP alert with many URLs, matches only if all of them match.
* Every rule requires at least one match key. `severity` and `tags` are allowed only in `overrides`.

## Retest baseline comparison (`--baseline`)

Generate a JSON report on the initial test and pass it to `--baseline` during the retest. Use the same scanners, `--host`, `--min-severity`, and configuration:

```bash
scanfuse initial.xml --format-out json -o initial
scanfuse retest.xml --baseline initial/report.json -o retest
```

* Active findings matching an entry in the baseline are marked `unchanged`; new ones are marked `new`.
* Baseline findings absent from a **complete** retest are marked `resolved` (and filtered through current `--host`, configuration, and `--min-severity` settings). Incomplete retest runs never mark findings resolved.
* A finding whose places or ids changed only in part stays `unchanged`: title and port are equal, at least one host and place are the same, and CVE and tool ids do not contradict each other. A ZAP alert with one more URL is an example.
* A host that was offline or not scanned looks like a fixed one. If a host of the baseline has no finding at all in the retest, scanfuse names it. It also names a host (for a web scanner, a port) on which a tool found something before and nothing now. If you leave out one of several files of the same tool in a code scan, it only notices when that tool finds nothing at all. A smaller port range (`nmap -p`) is not noticed.
* The line is part of the place. If code only moved, for example because a line was inserted above it, the finding is `resolved` at the old line and `new` at the other one. scanfuse then prints how many resolved findings have a new one with the same title or rule in the same file or on the same host: compare these before you report a fix. A renamed file, a new title for the same rule, a random value in the address, and a new image tag with a new CWE look the same. A newer scanner version can also give a problem another name and ID. scanfuse cannot tell, so it prints how many resolved findings come from a tool that also reports something new on the same host.
* The folder that was scanned (SARIF `originalUriBaseIds`), the image name before the path in Grype's SARIF, and a version or digest after `@` in a SARIF logical name do not count. A tool that writes absolute paths itself, such as ESLint, has to run in the same folder.
* CSV and SARIF reports do not contain `resolved` findings; scanfuse prints how many there are.
* Comparison uses the merge identity (without host names), so a finding remains `unchanged` if its IP/host label changes while title, IDs, port, and places match.
* Line and column ranges count only when both reports recorded them. Reports from earlier scanfuse versions have no columns for Semgrep and SARIF findings, so a finding whose only change is the added range stays `unchanged`. If such an old baseline merged two hits on one line into one finding, both hits of the retest are `unchanged`. Between two reports that both have ranges, a hit in another column of the same line is `new`, and the old one is `resolved`.
* SARIF logical names next to a file or URL location (`src/a.py:5 [pkg.mod.handler]`) count the same way: only when both findings have them. A baseline from a scanfuse version that wrote only `src/a.py:5` keeps such a finding `unchanged`, also when the retest has several functions on that line. Between two reports that both have logical names, a result in another function is `new`, and the old one is `resolved`.

SARIF results can carry their own `baselineState`. scanfuse maps `new` to `new`, `unchanged` and `updated` to `unchanged`, and `absent` to `resolved`; results with an `absent` state are never active findings. How these states combine with `--baseline`:

* **Without `--baseline`:** active results keep the status from their `baselineState`, and the `absent` results form the `resolved` list (after `--host`, configuration, deduplication, and `--min-severity`). This also holds for an incomplete run.
* **With `--baseline`:** the baseline comparison takes precedence. Every active result gets `unchanged`, `new`, or no status from the comparison, whatever its `baselineState` says. The `absent` results are dropped: they are neither active findings nor `resolved`. The `resolved` list holds only baseline findings that no active finding matches, so an `absent` result that is in the baseline is `resolved` because it is missing from the active findings, and an `absent` result that is not in the baseline appears nowhere. An incomplete retest, or a baseline that cannot be read, gives an empty `resolved` list.

scanfuse compares the `scope` stored in the baseline with the scope of the retest (scanner families, names of the tools that wrote SARIF files, `--host`, `--min-severity`, and configuration fingerprint; the scanfuse version is not compared):

* **Same scope:** statuses work as described above.
* **Different scope:** scanfuse prints a warning, sets `baseline_comparison.scope` to `different`, and shows the mismatch in the Markdown, HTML, PDF, and CSV status outputs. It then compares only inside the scope both runs share, so a finding never becomes `new` or `resolved` just because the filters, scanners, or configuration changed:
  * A matching finding stays `unchanged`.
  * An unmatched finding is `new` only if the baseline would have reported it: same configuration fingerprint, no scanner family the baseline lacked, and inside the baseline's `--host` and `--min-severity`. Otherwise it gets no status (`null` in JSON).
  * Baseline findings are `resolved` only with the same configuration fingerprint and if the retest read every scanner family of the baseline. The current `--host` and `--min-severity` apply as usual. Otherwise no finding is marked resolved.
* **Baseline without `scope`** (written by scanfuse 1.2 or earlier): it is still accepted. It does not record its scope, so scanfuse prints a "scope unknown" note, sets `baseline_comparison.scope` to `unknown`, and compares as before. Make sure both runs used the same scope.

## Development and building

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

### Performance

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

## Limits and security posture

* **Untrusted inputs:** XML parsers use `defusedxml` (blocking external entities and entity expansion without resolving external DTDs). Scalar report fields are Markdown-escaped, HTML fragments pass through `nh3`, and evidence sits in dynamic backtick fences. Scanner `http`/`https` links inside descriptions and references remain clickable.
* **PDF scale:** Rendering large PDFs is CPU-bound in `fpdf2`; use Markdown, JSON, or CSV for scans with thousands of findings.
* **CI scope:** The test suite runs on Python 3.12, 3.13, and 3.14 on Linux, Windows, and macOS. Release builds run tests on Ubuntu 22.04 (`x86_64`), Windows (`x86_64`), and macOS (`arm64`) plus Chromium browser checks for `report.html`. Excel Power Query tests run when Windows Excel is present.

## Contributing and License

See [CONTRIBUTING.md](https://github.com/gencay-e/scanfuse/blob/main/CONTRIBUTING.md) before opening a PR. MIT License ([LICENSE](https://github.com/gencay-e/scanfuse/blob/main/LICENSE)); standalone archives bundle third-party notices (including LGPL-3.0 `fpdf2`) in `THIRD_PARTY_LICENSES.txt`.
