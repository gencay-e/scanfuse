# Reference

Every option, input format, output, and rule of scanfuse. For a first look, start with the [README](../README.md).

> [!NOTE]
> This page describes version 1.6.0, planned for early January 2027. PyPI still has 1.5.0, without Word export, CSV import, your own findings, accepted risks, the cover, German reports, and severity colors in `report.html`. For 1.5.0, see its [README](https://github.com/gencay-e/scanfuse/blob/v1.5.0/README.md).

**Contents:** [Options](#options) · [Input formats](#input-formats) · [Your own findings](#your-own-findings) · [Exit codes](#incomplete-runs-and-exit-codes) · [Deduplication](#deduplication-and-filter-order) · [Outputs](#outputs) · [Configuration](#configuration-scanfuseyaml) · [Retest](#retest-baseline-comparison---baseline)

## Command line and inputs

Pass one or more scan files, or `-` to read standard input. Format detection (`-f auto`, the default) recognizes all 11 scanner formats (including Nessus/Tenable and testssl.sh CSV), generic CSV finding files, and `.yaml` files with [your own findings](#your-own-findings). An empty `.jsonl` file counts as zero Nuclei findings with a note. Specify `-f` when an input is ambiguous or minimal (such as an empty JSON array).

### Options

| Option | Meaning |
|---|---|
| `-f`, `--format` | Input format (`auto` by default): `nmap`, `nuclei`, `zap`, `burp`, `nessus`, `trivy`, `sarif`, `semgrep`, `grype`, `nikto`, `testssl`, `manual`, `csv`. |
| `-c`, `--config` | YAML configuration file (defaults to `.scanfuse.yaml` in the current directory). |
| `--baseline` | Compare against a complete schema version 2 `report.json` to mark findings `new`, `unchanged`, or `resolved`. |
| `-o`, `--output` | Output directory (default: `report`). |
| `--format-out` | `markdown` (default), `json`, `csv`, `sarif`, `pdf`, or `docx`. `markdown` writes `index.md`, one `.md` file per finding, and `report.html`. |
| `-s`, `--min-severity` | Minimum severity to export (`Critical`, `High`, `Medium`, `Low`, or `Info`; case-insensitive). |
| `--host` | Keep only findings affecting this IP or host name (case-insensitive, supports `*` and `?` wildcards). Applied before merging. |
| `-t`, `--template-dir` | Custom template folder with `finding.md.j2` and/or `index.md.j2`. Missing templates fall back to built-in defaults. |
| `--replace` | Overwrite an existing report in the output directory and prune untouched stale files tracked in the manifest. |
| `--csv-excel` | Write `report.csv` with a UTF-8 BOM and `;` separator for Excel in semicolon locales. |
| `--merge-packages` | Merge Trivy and Grype findings for the same vulnerability in the same package (see [Trivy and Grype](#trivy-and-grype)). Off by default. |
| `--lang` | Report language: `en` (default) or `de`. Overrides `report.language` in the configuration; scanner texts stay unchanged. |
| `--version` | Show the installed version and exit. |

### Input formats

| `-f` | Supported formats and parser behavior |
|---|---|
| `nmap` | Nmap XML, including service CPE IDs and highest-accuracy OS guesses. |
| `nuclei` | Nuclei JSON and JSONL. Retains per-URL paths and queries in `observations`, and matcher names and extracted values as `matcher` evidence. |
| `zap` | OWASP ZAP XML (1.x and 2.x), including `param`, `attack`, `otherinfo`, CWE, and WASC IDs. |
| `burp` | Burp Suite XML issues export, preserving HTTP request/response evidence and classifications. |
| `nessus` | Tenable `.nessus` XML (IPv4 and IPv6 addresses, CVSS scores, and plugin IDs) plus Nessus, Tenable.io/sc/VM, and Nessus WAS CSV exports. |
| `trivy` | Trivy JSON object and legacy list reports, and `trivy k8s` reports (vulnerabilities, misconfigurations, secrets and licenses; in Kubernetes reports the asset is `namespace/kind/name`). Misconfigurations and secrets with a `StartLine` keep their `Target` file and lines in an observation's `physical_location`. CVSS as described in [CVSS selection](#cvss-selection-for-grype-and-trivy). Assets as described in [Trivy assets](#trivy-assets). |
| `sarif` | SARIF 2.1.0 (CodeQL, Semgrep `--sarif`, and others). Uses rule title/name as title and `path:line` as location. File locations (artifact URI, `uriBaseId` with its base URI, and region) are kept in the observation's `physical_location`; URL artifacts (`http`, `https`) are hosts, not files. Logical locations (`fullyQualifiedName`, `name`, `kind`) are kept in the observation's `logical_locations`, also when the result has a file location; their names are then added to the location in brackets, for example `src/shop/cart.py:42 [shop.cart.Cart.checkout]`, so results in different functions on the same line stay separate. Without a file location, the logical names are the location. |
| `semgrep` | Semgrep `--json`, retaining CWE/CVE metadata and `path:line` locations. The file, start line and column, and end line and column are kept in the observation's `physical_location`, shown in the detail report (for example `src/demo.py:5 (line 5, column 2 to line 5, column 9)`), and written to the SARIF export. Two hits of one rule on the same line in different columns are separate findings. |
| `grype` | Grype `-o json`. CVSS as described in [CVSS selection](#cvss-selection-for-grype-and-trivy). |
| `nikto` | Nikto JSON (host lists or nested wrapper objects), XML, and CSV, keeping HTTP methods and URLs with query strings. |
| `testssl` | testssl.sh `--jsonfile`, `--jsonfile-pretty`, and CSV exports. Skips non-finding statuses (`OK`, `INFO`, `DEBUG`, `NONE`, `WARN`, `WARNING`); stops with an import error on `FATAL`. |
| `manual` | A YAML file with findings that you write yourself, see [Your own findings](#your-own-findings). |
| `csv` | Generic finding CSV files (`,`, `;`, or tab delimited) with header aliases for title (required), severity, description, hosts, port, location/URL, CVSS, identifiers, references, evidence, source tool, and tags. Headers and severities can be English or German (for example `Titel`, `Schweregrad`, `Hoch`). Unrecognized extra columns are ignored; invalid rows mark the report incomplete. |

### What is not imported

Some fields stay in the original file only: Nuclei interaction and fuzzing data, ZAP requests and responses of "XML plus" reports, Semgrep fixes, SARIF code flows, and the references of Nessus compliance checks. Passed Nessus compliance checks are skipped and counted in the notes of the report. Suppressed SARIF and Semgrep results are listed on their own, see [Accepted risks and false positives](#accepted-risks-and-false-positives). Keep the scanner files next to the report.

### Your own findings

Write what no scanner found into a YAML file and pass it like a scan file:

```bash
scanfuse nmap.xml zap.xml findings.yaml -o report
```

```yaml
findings:
  - title: Password reset token can be guessed
    severity: High
    description: |
      The token is the Unix time of the request.
    remediation: Use a random token with at least 128 bits.
    locations:
      - POST https://shop.example.test/reset
    cvss_score: 8.1
    cvss_vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
    identifiers: [CWE-330]
    references: [https://cwe.mitre.org/data/definitions/330.html]
    evidence:
      - type: http-request
        data: |
          POST /reset HTTP/1.1
          Host: shop.example.test
```

* `title`, `severity`, and `description` are required. The other fields are optional: `remediation`, `hosts`, `port`, `locations`, `cvss_score`, `cvss_vector`, `identifiers`, `references`, `tags`, and `evidence`.
* `hosts` lists IP addresses and host names, or both for one host: `{ip: 192.0.2.10, hostname: shop.example.test}`.
* `locations` are URLs, paths, or `file:line`, with an HTTP method in front if you like. The host and port of a URL are added to the finding. A finding has one port, so write one finding for each port. A path belongs to every host in `hosts`.
* The findings follow the same rules for merging, filters, and retests as those of a scanner, with `manual` as the source. In a retest, take a fixed finding out of the file, and pass the file even if its list is empty (`findings: []`).
* A finding with a mistake, such as an unknown field, is left out, and the report is marked as incomplete.
* Read from standard input with `-f manual`.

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

If replacement fails mid-step, `scanfuse` restores the files it already replaced from staging and keeps the backup directory path in the error message if recovery fails. A process crash or power loss during replacement can still leave mixed state. PDF and Word exports write to a temporary file in the output directory and replace the report atomically without a manifest file.

### Incomplete runs and exit codes

An input, configuration, or baseline error makes `scanfuse` exit with code 1. If the run recovered findings, requested a baseline comparison, or encountered a configuration error, it writes a report marked incomplete. JSON sets `"complete": false` and lists `errors`, CSV uses `Import Status` and `report.csv.status.json`, and SARIF sets `executionSuccessful: false`. Markdown (`index.md` and every finding page), HTML, PDF, and Word (every page) start with a `WARNING: INCOMPLETE REPORT.` banner that gives the number of input problems and points to the list of them (**Import status** in `index.md` and HTML, **Import errors** in the summary of PDF and Word).

| Code | Meaning |
|---|---|
| `0` | Completed cleanly. |
| `1` | Incomplete or failed: an input file, `.scanfuse.yaml`, or `--baseline` failed to load, no input was given, or writing failed. |
| `2` | Invalid arguments, `--output` points to an existing file, or output files already exist without `--replace`. |

## Deduplication and filter order

Findings from multiple inputs are merged when all six keys match:

* Title (ignoring surrounding whitespace and case)
* Shared non-tool identifiers (identifiers without a tool prefix, such as `CVE`, `GHSA`, `CWE`, and `WASC`)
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

* Package findings of both tools get the title `<id> in <package>`, for example `CVE-2021-36159 in apk-tools`. They merge when package name and id match, or when they share a global ID (`CVE` or `GHSA`) in the same package. The id is the CVE if the finding has exactly one, otherwise the id of the scanner.
* Severity, title and text of each tool stay under **Reported by**.
* As for every other finding, the host is not part of the comparison, and neither is the installed version: one finding lists every image and version, with the evidence of each.
* Use the option for the baseline and the retest, or for neither. Otherwise the scopes differ, see [Retest baseline comparison](#retest-baseline-comparison---baseline).
* It does not apply to SARIF exports of Trivy or Grype.

Processing order:

1. `--host` filter on raw parsed findings (dropping non-matching observations and attributed evidence so merged scores reflect only selected hosts).
2. `overrides` and `exclusions` from configuration.
3. `triage` from configuration.
4. Deduplication.
5. `--baseline` retest comparison (when enabled).
6. `ignore_titles` from configuration.
7. `--min-severity`.

## Outputs

### JSON (`report.json`)

`report.json` is a top-level object with `schema_version` 2. [`schemas/report.schema.json`](https://github.com/gencay-e/scanfuse/blob/main/schemas/report.schema.json) describes it as a JSON Schema (draft 2020-12), including the fields added in 1.3.0; `tests/test_report_schema.py` validates real exports against it.

```json
{
  "schema_version": 2,
  "tool_version": "1.6.0",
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

`triaged` lists the accepted, dismissed, and suppressed findings, each with a `triage` object (`status` and `reason`). `notes` lists hints about input files. Both are left out when empty.

Fields that are empty or unknown (`input_file`, `input_files`, `merge`, `logical_locations`, `physical_location`) are left out.

`scope` records what the run covered:

* `scanner_families`: input formats (parser names such as `nmap` or `sarif`) of the files that were read, also when they had no findings.
* `sarif_tools`: names of the tools that wrote the SARIF files. Left out without SARIF.
* `host_filter` and `min_severity`: the `--host` value (lower case) and `--min-severity` level, or `null`.
* `config_fingerprint`: SHA-256 of the validated `ignore_titles`, `overrides`, and `exclusions` (plus `merge_packages: true` when `--merge-packages` is enabled) as canonical JSON (sorted keys, no spaces). The value above is the fingerprint of an empty configuration. `triage` and `report` are not included, so you can accept a finding or change the cover between two tests. Template, output, and CSV options do not change findings and are not included either.

`baseline_comparison` is `null` without `--baseline`. With it, it holds `scope` (`same`, `different`, or `unknown`), `differences` (the `scope` fields that differ), `baseline_scope`, and a `note` that the console, Markdown, HTML, PDF, Word, and `report.csv.status.json` show as well. Reports from scanfuse 1.2 and earlier have no `tool_version`, `scope`, or `baseline_comparison`. These fields, like the other fields added in 1.3.0, are additive, so `schema_version` stays 2: scripts that read version 2 keep working and can ignore fields they do not know.

### CSV (`report.csv`)

Columns: `Title`, `Severity`, `CVSS`, `Hosts`, `Source Tool`, `Description`, `Remediation`, `Evidence`, `CVSS Vector`, `Port`, `Identifiers`, `References`, `Other Reports`, `Import Status`, `Affected`, `Retest Status`. Accepted, dismissed, and suppressed findings are not in the file; scanfuse prints how many there are.

Every cell passes through spreadsheet formula neutralization: cells whose first non-whitespace, non-control, non-format character (after NFKC normalization) is `=`, `+`, `-`, or `@` are prefixed with `'`, as are raw values beginning with `\t`, `\r`, `\n`, space, or `\ufeff`. Formulas inside a cell after `;`, `,`, `\t`, `\r`, or `\n` are prefixed with `'` as well (the file's own horizontal delimiter stays unquoted unless followed by a line break or tab). Plain values starting only with `\u00a0`, `\u200b`, or `\v` are left unmodified.

When opening `--csv-excel` files in Microsoft Excel via **Data > From Text/CSV** with `;` delimiter, disable automatic data type detection so IP addresses (such as `192.0.2.1`) are not converted into numbers.

### SARIF (`report.sarif`)

Exports SARIF 2.1.0 with one rule per finding and full observations (including `logical_locations` and `physical_location`) in result `properties`, so a re-import gives back the same findings. Accepted, dismissed, and suppressed findings are results with an accepted entry in `suppressions`.

Result `locations` list file locations first: each observation with a file location becomes a `physicalLocation` with `artifactLocation.uri`, `uriBaseId` when the input had one, and a `region` with `startLine`, `startColumn`, `endLine`, and `endColumn` as far as the scanner reported them. The logical locations of that observation (function, class) sit in the same location entry. scanfuse records file locations from SARIF (non-HTTP artifact URIs), Semgrep (path, start and end line and column), and Trivy misconfigurations and secrets (`Target` with `StartLine` and `EndLine`). Base URIs from the input's `originalUriBaseIds` are written to the run's `originalUriBaseIds`; when two inputs use the same base id for different base URIs, the second one is renamed (for example `SRCROOT_2`). Affected hosts follow as `logicalLocations` (`kind: "resource"`). Network and URL findings (hosts, ports, URLs) have no file, so they only get these logical locations and are never turned into file paths. GitHub code scanning can show the file and line of findings with a `physicalLocation`; it needs file URIs relative to the repository root, or a `uriBaseId` it can resolve.

### PDF (`report.pdf`)

A left-aligned PDF report with severity colors, a risk matrix, a clickable findings overview, sidebar bookmarks, import error and parser notes, a retest overview table when comparing with a baseline, resolved findings with severity and host/port/location context, and a compact continuous finding flow (instead of one page per finding). It shows CVSS score and vector, hosts, tags, source summaries, and evidence in shaded boxes capped per item (10,000 characters for data and 2,000 characters for code snippets). It uses installed system Unicode fonts and matching bold weights (Arial/Segoe UI on Windows, DejaVu/FreeSans/Liberation on Linux, Arial on macOS), falling back to Latin-1 when no Unicode font is present. A character that the font does not have, for example Chinese with Arial, appears as `?`; the HTML report shows all characters.

### Word (`report.docx`)

`--format-out docx` writes the content of the PDF report as a Word document that you can keep editing, with styled summary and retest tables, colored severity labels, shaded evidence blocks, and `Page X / Y` footer fields. Headings appear in the navigation pane, and the document names no author. Evidence is shortened like in the PDF.

### Display grouping and retest overview

Markdown, HTML, PDF, and Word group findings that match in title, severity, port, tool, retest status, identifiers, CVSS, description, and remediation so repeated alerts (for example missing headers on dozens of URLs) appear once with all locations listed. Accepted, dismissed, suppressed, and resolved findings are grouped in the same way; with more than three locations, these lists give the number, and `report.json` has every location. Machine formats (`report.json`, `report.csv`, `report.sarif`) and `--baseline` comparison stay ungrouped per location. When comparing against a baseline (or importing SARIF `baselineState`), human-readable reports show a **Retest Overview** table and include severity on resolved findings.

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
* `source_tool` and `title` match case-insensitively (substring, exact match, or wildcard if `*`, `?`, or `[` is present); `location` matches observation locations case-sensitively.
* Rules apply to each finding before merging. A rule for one host or tool leaves the same finding of other hosts and tools alone; a merged finding then has the highest remaining severity. A single finding that covers several places, such as a ZAP alert with many URLs, matches only if all of them match.
* Every rule requires at least one match key. `severity` and `tags` are allowed only in `overrides`, `status` and `reason` only in `triage`.
* Rules in `ignore_titles`, `overrides`, `exclusions`, and `triage` that match no findings print a console note (for example to catch typos). They are not added to the report itself.

### Accepted risks and false positives

An exclusion removes a finding without a trace. With `triage`, the finding stays in the report, in the section **Accepted and dismissed findings** with your reason, and is not counted as open:

```yaml
triage:
  - host: 192.0.2.5
    title: "SMB signing disabled"
    status: accepted
    reason: "Old device, will be replaced in March"
  - tool_id: "zap-plugin:40018"
    location: "/search*"
    status: false_positive
    reason: "Checked by hand, the parameter is not used in a query"
```

* `status` is `accepted` or `false_positive`, and `reason` is required. The match keys are the same as above, and the first matching rule counts.
* Results that are suppressed in a SARIF file or ignored in Semgrep (`# nosemgrep`) are listed there as well, with the status `suppressed` and the reason from the file. A SARIF suppression that is under review or rejected does not count.
* In a retest, such a finding is not `resolved` as long as the scanner still reports it. When it is gone, an accepted or suppressed finding is listed as `resolved`; a false positive is just dropped. If you remove the rule, the finding is `unchanged`, not `new`.
* A custom `index.md.j2` has to print the variable `triaged` itself.

### Cover

The optional `report` section adds a title, the details of the test, and a logo to the Markdown, HTML, PDF, and Word report:

```yaml
report:
  title: Pentest Webshop
  client: Example GmbH
  period: 2026-01-05 to 2026-01-16
  scope: [shop.example.test, 192.0.2.0/24]
  summary: |
    One high-risk problem needs a fix before the launch.
  logo: logo.png
  language: en
```

Every field is optional. `logo` is a PNG or JPEG file of up to 2 MB, relative to the folder of the configuration file; `index.md` does not show it. `language` sets the fixed report labels to `en` (default) or `de` without changing scanner texts; setting only `language` does not add a cover page. In Markdown and HTML, `summary` can contain Markdown. JSON, CSV, and SARIF do not contain these details.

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
* The line is part of the place. If code only moved, for example because a line was inserted above it, the finding is `resolved` at the old line and `new` at the other one. scanfuse then prints how many resolved findings have a new one with the same title or rule in the same file or on the same host: compare these before you report a fix. A renamed file, a new title for the same rule, a random value in the address, and a new image tag with a new CWE look the same. When a resolved finding has an unchanged one of the same kind in the same file or package on the same host (lines shifted after removing one hit, or an id was added with `--merge-packages`), scanfuse notes that as well. A newer scanner version can also give a problem another name and ID. scanfuse cannot tell, so it prints how many other resolved findings come from a tool that also reports something new on the same host.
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
