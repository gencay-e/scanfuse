# Changelog

## 1.4.0 (2026-12-23)

One new option and many import fixes. Reports from the affected scans were incomplete or wrong; create them again.

### Added

* `--merge-packages` merges Trivy and Grype findings for the same vulnerability in the same package. Off by default.

### Upgrade notes

* The merge identity of Nessus compliance checks and of SARIF findings with CWE or CVE ids in their tags changed, as did that of Nessus plugins with several CWE ids. The first `--baseline` comparison with an older report lists them as new and the old ones as resolved.
* Grype images no longer have the IP `local`: a `--host local` filter or a `host: local` rule no longer matches them, use the image name.
* A scan without findings now also writes a report. Without `--replace`, an existing report in the output directory stops the run with exit code 2, as for any other scan.

### Fixed

* **Trivy Kubernetes:** JSON reports of `trivy k8s` could not be imported. They are now detected and read (`--report all` and `--report summary`, also the layout of older Trivy versions), with `namespace/kind/name` as the asset. A resource that Trivy could not scan marks the report as incomplete.
* **Trivy licenses:** Results of `--scanners license` were dropped. Each one is now a finding `License <name> in <package>`. Trivy's `CryptoFindings` are not supported and mark the report as incomplete.
* **Nuclei:** The matcher name, extractor name and extracted values were dropped. Results with `matcher-status: false` (written by `-matcher-status` for templates that did not match) are no longer imported as findings. Results of one template at the same URL, such as `http-missing-security-headers`, still merge into one finding, but its evidence now names each match.
* **Nessus CVSS:** The newest CVSS version wins (v4, v3, v2), with the vector of the same version. Before, a v2 score hid the v3 score of the same plugin.
* **Nessus compliance:** Every check of a compliance scan merged into one finding named after the plugin. Each check is now its own finding with its result, actual value and policy value.
* **Nmap:** Results of pre-scan and post-scan scripts, such as `broadcast-dhcp-discover`, were dropped. Each one is now an Info finding.
* **Burp:** Collaborator and Infiltrator events, static and dynamic analysis and issue detail items were dropped. They are now evidence.
* **SARIF:** CWE and CVE ids in `tags` (CodeQL, Semgrep and others) and CVE ids inside a rule id are now identifiers.
* **Semgrep:** A file that Semgrep parsed only in part no longer marks the report as incomplete. Such reports were also refused as `--baseline`. Timeouts and syntax errors still do, because that code was not checked.
* **Grype and Trivy:** The path of the affected package is now part of the evidence, as is the message of a Trivy misconfiguration.
* **Nessus:** All CWE ids of a plugin are imported, not only the first.
* **Empty files:** An empty Nuclei file (nothing matched) is accepted with `-f nuclei`. Automatic detection now says that the file is empty.
* **HTML report:** The search also finds CVE and other ids. The search and the severity filter also apply to the findings overview and show how many findings match.
* **PDF report:** Findings are ordered by severity.
* **Grype:** With several images in one report, evidence of every image was attributed to the first one. The asset now has the IP `unknown` instead of `local`, as for Trivy. A scan of the current directory is named `filesystem`.
* **Nikto:** XML reports with the root element `<niktoscans>` were rejected.

## 1.3.1 (2026-12-22)

* **Nmap host scripts:** Results of host scripts such as `smb-vuln-ms17-010` were dropped without a message. Each one is now an Info finding `Host Script: <id>` with the script output as evidence. The severity stays Info even if the output says `VULNERABLE`, as for port scripts.
* **Grype remediation:** The remediation of a Grype finding is now a sentence with the package and versions (`Update demo from 1.0 to 2.0.`), as for Trivy, instead of only the first fixed version number.

## 1.3.0 (2026-12-03)

1.2.3 was not released; its fixes are part of 1.3.0.

### Upgrade notes

* `report.json` and `report.csv.status.json` keep `schema_version` 2. All fields added in this release (`tool_version`, `scope`, `baseline_comparison`, `merge`, `input_file`, `input_files`, `logical_locations`, `physical_location`) are additive, so scripts that read version 2 keep working. Reports from earlier versions are still read as baselines.
* The CSV `Evidence` column names the source and hosts of each entry (`response (Source: nuclei; Hosts: ...):` instead of `response:`). The header of each entry changes from `type [source]:` to `type (Source: ...; Hosts: ...):`.
* The merge identity now includes file line and column ranges (Semgrep, SARIF, Trivy files) and the logical names of SARIF results that also have a file location. Findings that used to merge can now stay separate. Baselines from earlier versions still compare as `unchanged` where only this detail was added.
* SARIF results with both a file and a logical location get the location `path:line [name]`. Configuration rules that match `location` with anchored patterns may need updating.

### Added

* **Merge explanation:** Merged findings carry `merge` in `report.json` with the merge rule, the shared identity values (`key`), the merged reports, and the tool and input file that the summary severity and CVSS come from. Findings record their `input_file`, evidence entries their `input_files`, and `sources` entries their `input_file`, always as the file name without its folder, so reports do not reveal local paths. Markdown, HTML, and PDF show the same in a **Merge explanation** section, including the tool and input files of each evidence entry.
* **JSON Schema for `report.json`:** `schemas/report.schema.json` (draft 2020-12) describes `report.json` with `schema_version` 2, including the fields added in 1.3.0. Fields that scanfuse always writes are required, and objects with a fixed structure allow no other fields. `tests/test_report_schema.py` validates real exports (merged findings, retest with the same and with a different scope, an empty run, an incomplete run) and checks that invalid documents are rejected.
* **Acceptance script:** `scripts/acceptance.py [SCANFUSE]` runs a scanfuse executable or command through the scenarios S01 to S13 below, the incomplete-run banner, the CSV status file and every sample of the reference corpus. It checks literal expected values from the raw inputs and the golden files and prints a transcript of every command, exit code and check (`--log FILE` saves it). It exits with code 0 only if every scenario passes.
* **Reference corpus:** 20 real scanner files, now including a Nikto 2.1.5 CSV (Apache-2.0), with golden files in `tests/golden` that hold the expected findings as literal values read from the raw files (title, severity, hosts, port, identifiers, CVSS, web and file locations, counts, and the generator version). `tests/test_reference_corpus.py` compares the parser and merge with them, and `tests/test_packaged_cli.py` now compares a packaged build (`SCANFUSE_EXE`) with the same golden files instead of with the output of the source parsers. No case is marked as an expected failure.
* **Metamorphic property tests:** Hypothesis writes small raw files for all 11 input formats and checks that the order of records and input files does not change the report, that all six exports (JSON, CSV, SARIF, Markdown, HTML, PDF) report the same finding count, and that `--host` with an IP or with its host name selects the same findings. Set `SCANFUSE_METAMORPHIC_EXAMPLES` to run more examples.
* **Parser resilience tests:** `tests/test_parser_resilience.py` feeds all parsers XXE payloads, external DTDs, entity expansion bombs, deeply nested XML, wrong JSON top-level types, NaN and Infinity, duplicate keys, about 6 MB of flat JSON, UTF-8 and UTF-16 byte order marks, mixed line endings, invalid UTF-8 and NUL bytes. It checks the exit code, the error message, and that no file content from an entity reaches a report. The module docstring lists what each format accepts.
* **Mutation testing:** A weekly CI job (`.github/workflows/mutants.yml`) runs mutmut on the parsers, the engine and the merge logic and lists surviving mutants in the job summary. The scope is set in `[tool.mutmut]` in `pyproject.toml`.
* **Benchmark:** `scripts/benchmark.py` runs the command line on synthetic Nuclei files with 1,000 and 10,000 findings (100,000 with `--large`), measures wall time and peak memory of each run for JSON and CSV (Markdown, SARIF and PDF on request), checks the finding counts, and exits with code 1 when `--max-seconds` or `--max-mb` is exceeded. The README lists measured values in a new Performance section.
* **Release gates and supply chain:** CI tests Python 3.14 as well, matching the new classifier. The PyPI upload publishes PEP 740 attestations, and each GitHub release gets a CycloneDX 1.5 SBOM of the runtime dependencies (`scanfuse-<version>.cdx.json`, exported from `uv.lock`, covered by `SHA256SUMS`). A release gate job checks that CHANGELOG.md has a dated, non-empty section for the package version and, once `schemas/report.schema.json` exists, that it is a valid JSON Schema that accepts real `report.json` exports. `scripts/acceptance.py` runs against every standalone build and the installed wheel, and the benchmark runs with its default limits on Linux. The source package now includes `scripts/`.

### Fixed

* **Trivy hosts and assets (`S01`):** Legacy list reports keep separate hosts for independent targets, while language-package targets stay attached to their preceding OS image host. Object reports take the asset from `ArtifactName`, then `Metadata.RepoTags`, `Metadata.RepoDigests`, and `Metadata.ImageID`, never from result `Target` paths, which stay as `target` evidence. Reports with an image ID or repo digests add an `artifact` evidence entry with type, image ID, and digests. Legacy list reports keep the per-target behavior; the README now explains what scanfuse cannot know there.
* **CVSS selection in Grype and Trivy (`S12`):** A valid CVSS v4.0 or v3 score always wins over v2, even when the v2 score is higher (v4.0 > v3 > v2). Trivy reads `V40Score`/`V40Vector` and uses `V2Score`/`V2Vector` as fallback; Grype reads v4.0 entries. Vendor rules apply within the winning version. Trivy selects deterministically: NVD first, otherwise the highest valid score, with ties going to the provider name that sorts first alphabetically. Score and vector always come from the same entry. A Grype score without a known version now ranks below v2.
* **CVSS precedence when merging:** Merged findings now apply the same rule across tools: v4.0 > v3 > v2 > unknown version, then the highest score within the winning version, with score and vector from the same finding. Before, the highest score won regardless of version, so a Nessus v2 7.5 replaced a Trivy v3 6.1. The version is read from the vector prefix (`CVSS:4.0/`, `CVSS:3.x/`, or a v2 vector with `Au:`, optionally prefixed `CVSS2#`). `merge.cvss` names the chosen version and source.
* **Grype (`S13`):** Legacy `cvssV2` / `cvssV3` objects and `links` references are parsed without mixing scores and vectors across separate CVSS entries.
* **Nessus (`S11`):** Non-IP `ReportHost` names are kept as fallback hostnames even when `host-ip` is present without `host-fqdn`.
* **Nikto 2.1.5 CSV:** Nikto 2.1.5 writes IP and port as one broken field (`"192.0.2.1SCALAR(0x56321acc4790)"8081"`), so its data rows have 6 columns. scanfuse now recovers IP and port from exactly this field instead of rejecting the rows; other malformed rows are still reported as input errors. The banner row of a Nikto CSV file (server banner without ID, method, or URI) is no longer reported as a finding, in any Nikto version.
* **Nikto (broken input):** A Nikto JSON file that is not valid JSON (for example with a raw control character) is now an input error. Before, it was read as CSV and gave no findings with exit code 0. UTF-16 little endian without a byte order mark (including ASCII-only files and files with occasional even-byte NULs) is detected consistently in both format detection and decoding; other non-UTF-8 bytes fall back to Latin-1 instead of producing a bogus "Nikto finding".
* **SARIF malformed URIs:** Invalid `artifactLocation.uri` values (such as malformed IPv6 brackets) are now reported as parse errors instead of raising an unhandled `ValueError`, while URI base resolution failures (such as a cyclic `uriBaseId`) keep valid file `physical_location` entries intact.
* **SARIF re-import of merged findings:** Re-importing a scanfuse-authored SARIF report preserves each evidence item's original `input_files` list and leaves top-level `input_file` unset on merged findings, matching the report schema.
* **CVSS origin validation:** `CvssOrigin.score` now enforces the same `0.0` to `10.0` finite range as `Finding.cvss_score`, rejecting out-of-range or `NaN`/`Infinity` values on SARIF re-import.
* **SARIF baseline state and rules (`S02`, `S08`):** `baselineState=absent` maps to `resolved` instead of to active findings. When `--baseline` is also supplied, the `--baseline` comparison determines `resolved` and the status of active results; the README describes the precedence. `tool.extensions` rules are resolved by `toolComponent` without silently falling back to `driver`.
* **SARIF logical locations (`S07`):** `logicalLocations` are resolved, including `run.logicalLocations` indices, and kept (`fullyQualifiedName`, `name`, `decoratedName`, `kind`) when a location also has a `physicalLocation`. Observations carry them as `logical_locations` (left out of JSON when empty), and the location reads `path:line [logical name]`, so two results on the same line in different functions no longer merge. Re-importing scanfuse's own SARIF export keeps them unchanged. `--baseline` compares the logical names only when both reports have them, so findings from a baseline written by an earlier version stay `unchanged`, while two reports with different logical names on the same line still differ.
* **Semgrep columns (`S09`):** Two hits of the same rule on the same line with different columns no longer merge into one finding with only `path:line`. Start and end line and column are kept in `physical_location`, are part of the merge identity, and are shown next to the location in the detail report, CSV `Affected`, HTML, and PDF (for example `src/demo.py:5 (line 5, column 2 to line 5, column 9)`). The same range imported twice is still merged. This applies to SARIF regions as well. `--baseline` compares ranges only when both reports have them, so findings from a report without columns (from earlier scanfuse versions) stay `unchanged` when the only change is the added range.
* **Input errors and format detection:** JSON input nested too deeply now fails with `JSON nesting is too deep` instead of a Python recursion message. With `--format auto`, XML with entity declarations names that reason instead of an unknown root element, JSON with invalid bytes or control characters is reported by the parser of its format instead of the Nuclei parser, and a file larger than 64 KiB is detected even when the first 64 KiB end inside a UTF-8 character.
* **SARIF export (`S06`):** File findings get real `locations[].physicalLocation` entries (`artifactLocation.uri`, `uriBaseId`, and a `region` with start and end line and column where known), so GitHub code scanning and other SARIF consumers can show the file and line. The SARIF, Semgrep, and Trivy (misconfigurations and secrets with `StartLine`) parsers keep the file location in a new observation field `physical_location` (left out of JSON when unknown); base URIs from `originalUriBaseIds` are carried over to the export. Logical locations stay next to the file location; hosts, ports, and URLs remain logical locations only. A test validates the export against the official OASIS SARIF 2.1.0 schema (downloaded at a pinned commit, skipped offline).
* **Evidence hosts (`S10`):** CSV, Markdown, HTML, and PDF now name the source tool and the hosts of each evidence entry (`Source: nuclei; Hosts: 192.0.2.11 (alpha.example.test)`), as JSON already did, so two hosts with different responses for one merged finding can be told apart. Shared evidence lists every host; evidence that cannot be attributed reads `Hosts: unknown`. See the upgrade notes for the CSV header change.
* **`--replace` and empty runs (`S03`, `S04`):** On runs with zero findings, `--replace` now overwrites existing reports and removes stale detail files. scanfuse writes `report.csv.status.json` next to `report.csv`, so a failed empty run can be told apart from a clean empty run.
* **Incomplete-run banner:** When an input could not be read, every Markdown page (`index.md` and each finding page), the HTML report, and every PDF page now start with a `WARNING: INCOMPLETE REPORT.` banner with the number of input problems. Before, only the CSV status file and the import status section further down showed it.
* **Baseline scope (`S05`):** `report.json` adds `tool_version`, `scope` (scanner families, `--host`, `--min-severity`, configuration fingerprint), and `baseline_comparison`. When the scope of baseline and retest differs, scanfuse warns, marks the mismatch in JSON, Markdown, HTML, PDF, and the CSV status file, and assigns `new` and `resolved` only inside the shared scope. Baselines without `scope` (from scanfuse 1.2 and earlier) are still accepted with a "scope unknown" note. `report.csv.status.json` also carries `baseline_comparison`. Both files keep `schema_version` 2.

### Security

* **HTML report Content-Security-Policy:** `report.html` now carries a strict policy (`default-src 'none'`) that allows only its own inline style and script, by SHA-256 hash, with no `'unsafe-inline'`, no external sources, and no forms or base URL. If report text ever got past the HTML sanitizer, the browser would still not run it or load anything.

## 1.2.2 (2026-11-18)

* Made deep-JSON `RecursionError` regression tests independent of OS-specific CPython recursion limits after Linux and macOS CI failures on `1.2.1` (no package or binary release was published for `1.2.1`).

## 1.2.1 (2026-11-18)

* Fixed retest matching when secondary scanner sources change and applied `--host` consistently to baseline comparisons. Deduplication now preserves per-source IDs, tags, and CVSS conflicts independently of input order.
* Marked aborted scans, truncated XML, malformed JSON or CSV, and invalid configuration files as incomplete. Valid findings recovered before an import error are still available.
* Added lossless re-import of scanfuse SARIF exports. The SARIF parser also resolves artifact references and message templates, preserves literal text, and skips passing or inapplicable results.
* Improved port and CVSS parsing for Nuclei, Grype, and Trivy. Preserved Burp URLs and request/response evidence, multiline Nikto CSV fields, testssl.sh targets, and evidence code across report formats. Trivy uses a descriptive label for local artifacts and skips passing misconfiguration checks.
* Fixed Markdown spacing and broken HTML anchor rewrites. Long HTML links wrap on narrow screens, and PDF evidence retains tab indentation.
* Added all supported formats to package keywords and included the lockfile, tests, and build scripts in the source distribution.

## 1.2.0 (2026-11-17)

* Expanded format auto-detection (`-f auto`) to all 11 input formats, adding SARIF, Semgrep, Grype, Nikto (JSON, XML, and CSV), and testssl.sh.
* Preserved HTTP methods, URI paths, and query strings in Nikto observations, and `path:line` locations in SARIF and Semgrep observations so distinct endpoints and source locations stay separate when merging.
* Added `--config` / `-c` to select a configuration YAML file using the same strict validation as `.scanfuse.yaml`, with rule matching across `source_tool`, `title`, and `location`.
* Added `--baseline` to compare retests against a complete schema version 2 JSON report, marking active findings `new` or `unchanged` and absent findings `resolved` (only when the retest run is complete, with current filters applied to resolved entries).
* Expanded PDF summaries with severity counts and import errors, added page numbers, and included host names, tags, source summaries, and evidence blocks (12,000 characters per entry) on finding pages.
* Improved multi-tool deduplication determinism across competing local tool IDs, retained evidence differing only by `code`, kept available CVSS vectors on tied scores, and added bracketed IPv6 filtering for `--host`.
* Hardened parsers and engine handling across malformed encodings, nested Nikto wrapper objects (with recursion limits), null/wrong-typed SARIF and Trivy fields, XML root detection, empty Semgrep/Trivy inputs, reference URL escaping, and manifest cleanup validation.
* Promoted package classifier to `Development Status :: 5 - Production/Stable`.

## 1.1.0 (2026-11-13)

Reports from 1.1.0 onward can contain more findings than 1.0.2 because deduplication compares affected `(method, location)` pairs case-sensitively.

* Added `observations` (`host`, `method`, `location`, `source_tool`) per finding and removed the legacy top-level `location`, `method`, and `locations` fields.
* Applied `--host` filtering before merging so severity, CVSS scores, and source summaries reflect only selected hosts.
* Added `Affected` locations across Markdown, HTML search, CSV, PDF, and SARIF (`logicalLocations` + `properties`).
* Normalized all Unicode and control line breaks in Markdown escaping (`\r`, `\x0b`, `\x0c`, `\x1c`–`\x1e`, `\x85`, `\u2028`, `\u2029`) to prevent heading or list injection.
* Verified SHA-256 digests in `.scanfuse-manifest-<kind>.json` before `--replace` removes stale files, and returned exit code 2 when overwriting existing PDFs without `--replace`.
* Capped deduplicated finding slugs (`-N` suffixes) within 100 characters, started each finding on a new page in PDF output, and restored `Development Status :: 4 - Beta` classifier for 1.1.x.

## 1.0.2 (2026-11-12)

* README and SECURITY list SARIF and PDF output.
* Package metadata links the homepage, documentation and issues, and marks the project as stable.
* `scanfuse --help` shows the exit codes in clean lines.

## 1.0.1 (2026-11-11)

Documentation and release fixes, no change to how reports are made.

* The images on the PyPI page were missing because the README used relative paths. They now point to GitHub.
* The screenshots show the 1.0.0 report with the theme menu, the flow image lists the SARIF and PDF output, and the example report in `examples/` was made again with 1.0.0.
* The package description on PyPI and in `scanfuse --help` names all output formats.
* Release workflow: the upload to PyPI waits for the standalone programs, so a failed program build no longer leaves a release on PyPI without archives on GitHub.

## 1.0.0 (2026-11-11)

First stable release. The command line, `.scanfuse.yaml` and the JSON format (`schema_version` 2) are now kept compatible within 1.x. The new input formats below are experimental and may still change.

### Added

* **SARIF and PDF output.** `--format-out sarif` writes `report.sarif` (SARIF 2.1.0), `--format-out pdf` writes `report.pdf` with one page per finding.
* **Experimental input formats:** SARIF 2.1.0, Semgrep JSON, Grype JSON, Nikto JSON and XML, testssl.sh JSON (`--jsonfile` and `--jsonfile-pretty`). They are not detected automatically; set them with `-f`.
* **`overrides` and `exclusions` in `.scanfuse.yaml`.** Overrides change the severity of matching findings or add tags; exclusions leave them out. Rules match on `cve`, `tool_id`, `port` and `host` (wildcards).
* **Report themes.** `report.html` has a System, Light and Dark switch and remembers the choice.
* New JSON fields: `tags` and `cvss_merge_conflict` (true when merged findings had CVSS vectors with different base metrics) on findings, `port` on hosts, `code` on evidence.
* Release archives contain `THIRD_PARTY_LICENSES.txt`.

### Changed

* Findings are merged first, then `.scanfuse.yaml` rules, `--min-severity` and `--host` are applied. Before, filters ran before merging, so a merged finding could lose the evidence of another tool or end up with a lower severity.
* `cvss_score` must be between 0 and 10. Values outside are dropped instead of written to the report.
* New dependency: `fpdf2` (LGPL-3.0) for the PDF output.

### Fixed

* 28 edge cases from an audit of the parsers (Burp, Nessus, Nmap, Nuclei, Trivy, ZAP), merging and formula escaping.
* Nessus keeps both the IPv4 and the IPv6 address of a host.
* Nmap keeps OS guesses without an accuracy value.
* Trivy files with invalid CVSS fields are read; the invalid values are skipped.
* A Nuclei JSON array with some invalid entries reports the import as partial instead of failing.
* Lines starting with `#` in titles and descriptions can no longer create Markdown headings.
* Indentation inside fenced code blocks in scanner descriptions is kept.
* CSV formula escaping also catches leading control characters and zero-width characters.
* Empty entries in `ignore_titles` no longer hide every finding.

## 0.2.0 (2026-11-07)

The project is renamed from `repx` to `scanfuse` (the name `repx` is taken on PyPI). The command, the Python package, the configuration file (`.repx.yaml` is now `.scanfuse.yaml`) and the environment variable for the packaged-program tests (`REPX_EXE` is now `SCANFUSE_EXE`) changed. repx 0.1 was never published.

This version changes the JSON format and the merge rules. Read "Changed" before you update scripts.

### Changed

* **`report.json` is now an object**, not a list: `{"schema_version": 2, "complete": true, "errors": [], "findings": [...]}`. Scripts that read the list must read `["findings"]` instead.
* **Merging is stricter.** Findings are merged only when the titles are equal (ignoring case and surrounding spaces), they have the same CVE or GHSA ids and the same port, and the same tool does not give them different tool ids. Similar titles are no longer merged. A merged finding keeps every host and every piece of evidence, and the description, remediation, severity, CVSS score and vector of each tool are listed in `sources`.
* CSV: `Hosts` shows `ip (host name)` when a host name is known. Six columns were added after the original eight: `CVSS Vector`, `Port`, `Identifiers`, `References`, `Other Reports`, `Import Status`.
* `--host` matches the IP or host name exactly (ignoring case). Before, it matched any part of the text, so `10.0.0.1` also matched `10.0.0.10`. `*` and `?` are wildcards.
* `--min-severity`, `--format`, `--format-out` accept only their documented values. `--template-dir` must exist. A wrong value now stops with exit code 2.
* An invalid `.scanfuse.yaml` (wrong types, not a mapping, YAML syntax error) is an error: exit code 1 and an incomplete report.
* The Markdown index lists findings by severity (before: alphabetically by severity name).
* Titles, host names, ids and tool names are escaped in the Markdown, so scanner text cannot add links or headings there. Descriptions keep their formatting but cannot create headings.
* Version 0.2.0. The version is defined only in `scanfuse/__init__.py`.

### Added

* **References and CWE ids.** Links that the scanner gives for a finding (ZAP `reference`, Burp `references`, Nessus `see_also`, Trivy `References` and `PrimaryURL`, Nuclei `info.reference`) are kept in the new field `references`. They appear under "References" in the Markdown and HTML report, in the JSON, and in the new CSV column `References`. CWE ids (ZAP `cweid`, Burp classifications, Trivy `CweIDs`) are identifiers. WASC ids from ZAP too.
* Nessus: the synopsis is put in front of the description, CVSS v3 is used if there is no v2 score, and the placeholder solution "n/a" is no longer shown as a remediation. Burp: confidence and location are kept in an evidence entry.
* `tools/check_public_samples.py` downloads the twelve public files, compares the number of findings with an independent count, merges, exports in all formats and prints the time. All twelve pass; the largest (2,587 ZAP alerts, 1,427 Trivy findings) take 1.4 s.
* Existing reports are protected. scanfuse stops with exit code 2 if files would be overwritten. With `--replace`, it builds the new report in a temporary folder and attempts to restore the old report if publication fails. A failed recovery retains backups; a process or system crash can leave a mixed report.
* A Nuclei JSONL file with malformed lines retains valid findings and marks the report incomplete.
* Reports from partly failed runs are marked: `complete: false` and `errors` in the JSON, an INCOMPLETE notice in `index.md` and `report.html`, and an `Import Status` column in the CSV.
* Ids and ports are kept: CVE, GHSA and CWE ids, and tool ids such as `nessus-plugin:12345`, as `identifiers`, and the port as `port`.
* Evidence records which tool reported it when findings are merged.
* `--csv-excel` (byte order mark, `;` separator), `--replace`, `--version`.
* MIT `LICENSE`, package metadata, a source package without internal files.
* `tools/large_check.py` for large inputs. CI builds and tests standalone programs on Linux, Windows and macOS, runs the tests on Python 3.12 and 3.13, checks the dependencies with pip-audit and installs the wheel in a clean environment.

### Fixed

Found by running scanfuse on twelve real scanner files from the public [DefectDojo sample-scan-files](https://github.com/DefectDojo/sample-scan-files) repository (MIT license): Nmap 6.40 and 7.12, ZAP 1.4, Trivy (three schemas), Nessus, Burp.

* **Burp files were not detected.** The format check read 1,024 characters, but Burp writes a long DTD in front of the first tag (`<issues>` starts at about byte 3,400). The file was then read as nmap and failed. scanfuse now reads 64 KB.
* **Older Trivy files were not read.** They are a plain JSON list of results without `SchemaVersion`. They were taken for Nuclei and failed. Both Trivy schemas are supported now.
* **ZAP 1.x reports gave one finding titled "Unknown Vulnerability".** Old ZAP files have `<alert>` instead of `<name>` and keep the URL, parameter and attack in the alert itself instead of in `<instances>`. In the sample, all 67 alerts had the same title, were merged into one, and lost their URLs. Now the title, the affected URL, the parameter, the attack and the other info are read. Newer ZAP files also keep `param`, `attack` and `otherinfo` of every instance now.
* Burp, ZAP and Nessus text fields contain HTML (`<p>`, `<br>`, `<li>`, `&quot;`). The report showed the markup as text. It is converted to plain text now, with line breaks and list items kept.
* nmap: the operating system guess was dropped. The guess with the highest accuracy is kept now, for example `Linux 5.0 - 5.7 (97%)`. The CPE names that version detection reports (`cpe:/a:...`) were dropped too and are kept as identifiers. Found by running nmap 7.94 against the local machine and comparing its XML with scanfuse's output.
* A scan without any open port (host down, all ports closed, list scan) ended without a word. scanfuse now says that the input contains no findings and that nothing was exported.
* Merging lost data: description, remediation, CVSS score and vector of the other tools, findings with the same title but different CVEs, packages or ports, and the second operating system of a host.
* A finding titled "Index" or "Report", or named like a Windows device (`CON`, `NUL`, `COM1`), overwrote or collided with other files.
* Evidence was escaped twice and changed (`<` became `&lt;`, three backticks became `'''`). It is now written unchanged inside a code fence that is longer than any backtick run in the data.
* Formula protection in CSV missed look-alike characters such as a full-width `＝` and a leading no-break space.
* `-f nuclei` on a file of another format produced a bogus finding. It is now an error.
* A missing file was reported as "could not auto-detect format". A directory or an output path that is a file caused a traceback. XML with entities gave a raw exception name. Messages for standard input showed the name of a temporary file. Square brackets in a file name could break the output.
* The wheel and the source package had no license, and the source package contained local planning files with user paths.

### Measured

Not a reference system: one Linux machine in the cloud (Ubuntu glibc 2.39, 4 CPUs, 16 GB). 100,000 results, 50,000 distinct titles, each repeated on another host with other evidence. All hosts, all evidence entries and the number of findings were checked after each run.

| Output | Time | Peak memory |
|---|---|---|
| JSON | 13.9 s | 909 MB |
| CSV | 10.4 s | 687 MB |
| Markdown with index and HTML | 123.9 s | 1040 MB |

### Checked with real scanner output

* Nmap 7.94 was run against 127.0.0.1: service and version scan with scripts, OS detection, a scan with only closed ports, a host discovery scan and a list scan. Two of those files are in `tests/fixtures/` (`real_nmap_*`).
* Twelve public files from the DefectDojo sample repository (see above). Eight of them are in `tests/fixtures/public/` with their license; the rest are downloaded by `tools/check_public_samples.py`.
* Nuclei has no public sample file in that repository. The Nuclei parser is still tested only with hand-made files. A real Nuclei export would help.
* The sample files are old (2013 to 2024). Current versions of ZAP, Burp, Nessus and Trivy may have fields that these files do not show.

### Not checked

* The HTML report in a browser by hand (search, severity filter, keyboard, narrow window).
* The CSV in Excel and LibreOffice. Only the file content was checked.
* Standalone programs on other Linux distributions (Debian, Kali, Fedora, Arch, Alpine), Linux on ARM and macOS on Intel.
* Whether the Windows program starts on a clean Windows 11 machine without developer tools. CI builds and tests it on a Windows runner.

## 0.1.0

First version, then called repx. Not published.
