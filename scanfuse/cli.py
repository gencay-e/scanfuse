import glob
import os
import shutil
import sys
import tempfile
from enum import StrEnum
from pathlib import Path

import jinja2
import typer
from rich.console import Console
from rich.markup import escape

from scanfuse import __version__
from scanfuse.baseline import (
    ScopeCheck,
    compare_baseline,
    look_alikes,
    same_tool,
    shifted,
    silent_tools,
)
from scanfuse.config import (
    apply_overrides,
    is_excluded,
    load_config,
    report_info,
    split_triaged,
    unmatched_rules,
)
from scanfuse.engine import OutputExistsError, ScanfuseEngine
from scanfuse.models import SEVERITY_RANK, Finding, Host, host_label
from scanfuse.parsers.base import PartialImportError, clean_text
from scanfuse.utils import mark_input

app = typer.Typer(
    name="scanfuse",
    help="Merge pentest scanner findings into one report: Markdown/HTML, JSON, CSV, SARIF, PDF or Word. Runs offline.",
    add_completion=False,
)
console = Console(emoji=False)  # `:a:` in an IPv6 address is no emoji

class InputFormat(StrEnum):
    auto = "auto"
    nmap = "nmap"
    nuclei = "nuclei"
    zap = "zap"
    burp = "burp"
    nessus = "nessus"
    trivy = "trivy"
    sarif = "sarif"
    semgrep = "semgrep"
    grype = "grype"
    nikto = "nikto"
    testssl = "testssl"
    manual = "manual"
    csv = "csv"


class OutputFormat(StrEnum):
    markdown = "markdown"
    json = "json"
    csv = "csv"
    sarif = "sarif"
    pdf = "pdf"
    docx = "docx"


class Severity(StrEnum):
    critical = "Critical"
    high = "High"
    medium = "Medium"
    low = "Low"
    info = "Info"


class Language(StrEnum):
    en = "en"
    de = "de"


# Exit codes: 0 = ok, 1 = the run was incomplete or failed, 2 = invalid usage or the output
# directory already contains files (use --replace).
EXIT_INCOMPLETE = 1
EXIT_USAGE = 2


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"scanfuse {__version__}")
        raise typer.Exit()


def _host_hint(changes: list[tuple[Finding, list[str], list[str]]]) -> str | None:
    """Names the hosts that unchanged findings lost or gained."""
    parts = []
    lost = [(f.title, hosts) for f, hosts, _ in changes]
    gained = [(f.title, hosts) for f, _, hosts in changes]
    for label, column in (("no longer on", lost), ("newly on", gained)):
        by_title: dict[str, list[str]] = {}
        for title, hosts in column:
            if hosts:
                by_title.setdefault(title, []).extend(hosts)
        if by_title:
            shown = [f"{title}: {', '.join(hosts[:5])}{' ...' if len(hosts) > 5 else ''}"
                     for title, hosts in ((title, list(dict.fromkeys(hosts))) for title, hosts in list(by_title.items())[:5])]
            parts.append(f"{label} {'; '.join(shown)}{' ...' if len(by_title) > 5 else ''}")
    if not parts:
        return None
    return (f"Some unchanged finding(s) have other hosts than in the baseline: {'; '.join(parts)}. "
            "The status does not show this.")


def _retest_hints(
    findings: list[Finding], previous: list[Finding], resolved: list[Finding], min_severity: str | None,
    ignore_rules: list[str] | None = None, triaged: list[Finding] | None = None,
    host_changes: list[tuple[Finding, list[str], list[str]]] | None = None,
) -> list[str]:
    """What the statuses of a retest do not show by themselves."""
    hints = []
    present = [*findings, *(triaged or [])]
    # `unknown` stands for no IP.
    seen = {name.casefold() for f in present for h in f.hosts for name in (h.ip, h.hostname) if name} - {"unknown"}
    pairs = {(h.ip.casefold(), (h.hostname or "").casefold()) for f in present for h in f.hosts}
    # With several names on one IP (virtual hosts), the IP alone does not say that a host was seen.
    names_by_ip: dict[str, set[str]] = {}
    ips_by_name: dict[str, set[str]] = {}
    for f in previous:
        for h in f.hosts:
            names_by_ip.setdefault(h.ip.casefold(), set()).add((h.hostname or "").casefold())
            ips_by_name.setdefault((h.hostname or "").casefold(), set()).add(h.ip.casefold())

    def several_ips(h: Host) -> bool:
        """The name alone does not say either that this one was seen."""
        return bool(h.hostname) and h.ip != "unknown" and len(ips_by_name.get((h.hostname or "").casefold(), set()) - {"unknown"}) > 1

    def was_seen(h: Host) -> bool:
        shared = h.hostname and len(names_by_ip.get(h.ip.casefold(), set()) - {""}) > 1
        if several_ips(h):
            return (h.ip.casefold(), (h.hostname or "").casefold()) in pairs if shared else h.ip.casefold() in seen
        return any(name.casefold() in seen for name in ((h.hostname,) if shared else (h.ip, h.hostname)) if name)

    # The IP `local` marks files and folders of a code scan.
    missing = dict.fromkeys(host_label(h) for f in previous for h in f.hosts
                            if host_label(h) and h.ip != "local" and not was_seen(h))
    if missing:
        names = ", ".join(list(missing)[:5]) + (" ..." if len(missing) > 5 else "")
        hints.append(f"{len(missing)} host(s) of the baseline have no finding at all in this run: {names}. "
                     "Check that they were online and scanned.")
    silent = silent_tools(present, resolved, was_seen, several_ips)
    if silent:
        names = ", ".join(silent[:5]) + (" ..." if len(silent) > 5 else "")
        hints.append(f"Some resolved findings come from a tool that reports nothing more there: {names}. "
                     "Check that the tool really scanned it again.")
    ignore_lower = [str(r).strip().lower() for r in (ignore_rules or []) if str(r).strip()]
    active = [f for f in findings if not any(rule in f.title.lower() for rule in ignore_lower)] if ignore_lower else findings
    if min_severity:
        lower = sum(f.status == "unchanged" and SEVERITY_RANK[f.severity] < SEVERITY_RANK[min_severity] for f in active)
        if lower:
            hints.append(f"{lower} finding(s) of the baseline still exist, but are now below --min-severity {min_severity} "
                         "and are not listed.")
    lowest = SEVERITY_RANK[min_severity] if min_severity else 0
    listed = {id(f) for f in active if SEVERITY_RANK[f.severity] >= lowest}
    host_hint = _host_hint([change for change in host_changes or [] if id(change[0]) in listed])
    if host_hint:
        hints.append(host_hint)
    # Without a comparable scope the findings have no status.
    new = [f for f in active if f.status != "unchanged"]
    alike = look_alikes(resolved, [*new, *(triaged or [])])
    if alike:
        hints.append(f"{len(alike)} resolved finding(s) have a new one with the same title or rule in the same file or on the same "
                     "host. Compare them: if the code only moved to another line or file, or the scanner only names the "
                     "problem or the address differently, they are still open.")
    moved = shifted([f for f in resolved if f not in alike], [f for f in active if f.status == "unchanged"])
    if moved:
        hints.append(f"{len(moved)} resolved finding(s) have an unchanged one of the same kind in the same file or package. If lines "
                     "or ids have shifted, another one of them can be the fixed one, or it is still open.")
    renamed = same_tool([f for f in resolved if f not in alike and f not in moved], new)
    if renamed:
        hints.append(f"{renamed} {'other ' if (alike or moved) else ''}resolved finding(s) come from a tool that also reports something new on "
                     "the same host. Check that it is not the same problem: a newer scanner version can use another name.")
    return hints


@app.command()
def parse(
    file_paths: list[str] = typer.Argument(None, help="Paths to the scan files (or '-' for stdin)"),
    format: InputFormat = typer.Option(
        InputFormat.auto, "--format", "-f", case_sensitive=False,
        help="Input format. auto detects all 11 supported scanner formats (including Nessus/Tenable and testssl.sh CSV), generic CSV files, and YAML files with manual findings.",
    ),
    output: str = typer.Option("report", "--output", "-o", help="Output directory"),
    config_file: Path | None = typer.Option(None, "--config", "-c", exists=True, file_okay=True, dir_okay=False, readable=True, help="Configuration YAML file (default: .scanfuse.yaml)"),
    baseline: Path | None = typer.Option(None, "--baseline", file_okay=True, dir_okay=False, help="Compare with a complete schema_version 2 report"),
    format_out: OutputFormat = typer.Option(
        OutputFormat.markdown, "--format-out", case_sensitive=False,
        help="Output format. markdown writes index.md, one page per finding and report.html.",
    ),
    min_severity: Severity | None = typer.Option(
        None, "--min-severity", "-s", case_sensitive=False, help="Minimum severity to include",
    ),
    host_filter: str = typer.Option(
        None, "--host",
        help="Only include findings affecting this host/IP (exact match, ignoring case; * and ? are wildcards)",
    ),
    template_dir: Path = typer.Option(
        None, "--template-dir", "-t", exists=True, file_okay=False, dir_okay=True,
        help="Custom directory containing Jinja2 templates (finding.md.j2, index.md.j2)",
    ),
    replace: bool = typer.Option(
        False, "--replace",
        help="Overwrite an existing report in the output directory. Without it, scanfuse stops if files would be overwritten.",
    ),
    csv_excel: bool = typer.Option(
        False, "--csv-excel", help="CSV with UTF-8 byte order mark and ';' separator, for Excel",
    ),
    merge_packages: bool = typer.Option(
        False, "--merge-packages",
        help="Merge Trivy and Grype findings for the same vulnerability in the same package",
    ),
    lang: Language | None = typer.Option(
        None, "--lang", case_sensitive=False,
        help="Report language (en or de; overrides report.language in configuration)",
    ),
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show the version and exit",
    ),
):
    """
    Parse scan files and extract findings.

    Exit codes:
    0 = complete.
    1 = incomplete or failed (an input, .scanfuse.yaml, or --baseline could not be read, no input was given, or the report could not be written).
    2 = invalid options, --output is a file, or output files already exist.
    """
    # Redirected output on Windows often cannot show every character. That must not stop the run.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    input_format = format.value
    output_format = format_out.value
    min_severity_name = min_severity.value if min_severity else None

    if not file_paths and not sys.stdin.isatty():
        file_paths = ["-"]

    if not file_paths:
        console.print("[red]Error: No input files provided.[/red]")
        raise typer.Exit(code=EXIT_INCOMPLETE)

    engine = ScanfuseEngine(output_dir=output, template_dir=str(template_dir) if template_dir else None)
    config_path = config_file or Path(".scanfuse.yaml")
    config: dict = {}
    config_error: str | None = None
    cover_error: str | None = None
    if config_path.exists() or config_file is not None:
        try:
            config = load_config(config_path)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            config_error = str(exc)
        try:
            engine.info = report_info(config, config_path.parent)
        except ValueError as exc:  # The rules of the configuration still apply.
            cover_error = str(exc)
    errors: list[dict[str, str]] = []
    for problem in filter(None, (config_error, cover_error)):
        console.print(f"[red]Error: {escape(clean_text(f'{config_path}: {problem}'))}[/red]")
        errors.append({"file": clean_text(config_path), "message": clean_text(problem)})
    cfg_lang = (config.get("report") or {}).get("language", "en") if config_error is None else "en"
    engine.language = lang.value if lang else (engine.info.language if engine.info else cfg_lang)

    out_path = Path(output)
    if out_path.exists() and not out_path.is_dir():
        console.print(f"[red]Error: output path is a file, not a directory: {escape(output)}[/red]")
        raise typer.Exit(code=EXIT_USAGE)

    all_findings = []

    for file_path in file_paths:
        is_temp = False
        target_path = file_path

        # A pipe, such as /dev/stdin or <(command), can be read only once: keep a copy.
        is_pipe = file_path != "-" and os.path.exists(file_path) and not os.path.isfile(file_path) and not os.path.isdir(file_path)
        if file_path == "-" or is_pipe:
            fd, target_path = tempfile.mkstemp(suffix=".tmp")
            is_temp = True
            try:
                with os.fdopen(fd, "wb") as f:
                    if is_pipe:
                        with open(file_path, "rb") as pipe:
                            shutil.copyfileobj(pipe, f)
                    else:
                        shutil.copyfileobj(sys.stdin.buffer, f)
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                os.remove(target_path)
                raise

        display_path = clean_text("stdin" if file_path == "-" else file_path)
        # Reports name the file only: a full path would show local folder and user names.
        input_name = os.path.basename(display_path)
        console.print(f"[bold blue]scanfuse[/bold blue] > Parsing {escape(display_path)} (Format: {input_format})")

        try:
            findings = mark_input(engine.process_file(target_path, input_format), input_name)
            all_findings.extend(findings)
            console.print(f"[green]OK[/green] Found {len(findings)} findings in {escape(display_path)}.")
        except PartialImportError as e:
            all_findings.extend(mark_input(e.findings, input_name))
            message = clean_text(str(e).replace(target_path, display_path))
            console.print(f"[red]Error parsing {escape(display_path)}:[/red] {escape(message)}")
            errors.append({"file": display_path, "message": message})
        except Exception as e:
            message = clean_text(str(e).replace(target_path, display_path))
            console.print(f"[red]Error parsing {escape(display_path)}:[/red] {escape(message)}")
            errors.append({"file": display_path, "message": message})
        finally:
            for note in engine.notes:
                cleaned_note = clean_text(note).replace(os.path.basename(target_path), input_name)
                if cleaned_note not in engine.all_notes:
                    engine.all_notes.append(cleaned_note)
                console.print(f"[yellow]Note: {escape(cleaned_note)}[/yellow]")
            if is_temp:
                os.remove(target_path)

    engine.scope = engine.report_scope(host_filter, min_severity_name, config, merge_packages)

    imported_resolved = [f for f in all_findings if f.status == "resolved"]
    all_findings = [f for f in all_findings if f.status != "resolved"]

    if all_findings or imported_resolved or baseline is not None or config_error is not None or cover_error is not None or not errors:
        ignore_rules: list[str] = list(config.get("ignore_titles", []))
        matched_rules: set[tuple[str, int]] = set()

        def _mark_ignored(items: list[Finding]) -> None:
            for idx, pat in enumerate(ignore_rules):
                pat_lower = str(pat).strip().lower()
                if pat_lower and any(pat_lower in f.title.lower() for f in items):
                    matched_rules.add(("ignore_titles", idx))
        if config_path.exists() and config_error is None:
            summary_parts = []
            for key, singular, plural in (
                ("ignore_titles", "ignore title", "ignore titles"),
                ("overrides", "override", "overrides"),
                ("exclusions", "exclusion", "exclusions"),
                ("triage", "triage rule", "triage rules"),
            ):
                count = len(config.get(key, []))
                if count:
                    summary_parts.append(f"{count} {singular if count == 1 else plural}")
            if config.get("report"):
                summary_parts.append("report settings")
            details = f" ({', '.join(summary_parts)})" if summary_parts else ""
            console.print(f"[bold blue]scanfuse[/bold blue] > Loaded configuration from {escape(str(config_path))}{details}.")

        # The host filter runs before merging, so that severity, CVSS and sources of a merged
        # finding come only from the selected hosts.
        if host_filter:
            all_findings = engine.filter_by_host(all_findings, host_filter)
            imported_resolved = engine.filter_by_host(imported_resolved, host_filter)

        # Configuration rules come before merging too: a rule for one host or tool must not hide or
        # change what other hosts and tools report.
        from scanfuse.utils import _unify_package_titles, deduplicate_findings, name_by_package
        if merge_packages:
            all_findings = _unify_package_titles(name_by_package(all_findings))
            imported_resolved = _unify_package_titles(name_by_package(imported_resolved))
        def _reset_foreign_package_titles(items: list[Finding]) -> list[Finding]:
            reset: list[Finding] = []
            for finding in items:
                if finding._package_id and finding._package_id.casefold() not in {
                    i.casefold() for i in finding.identifiers
                }:
                    updates = {"title": finding._reported_title} if (not finding._package and finding._reported_title) else {}
                    finding = finding.model_copy(update=updates)
                    finding._package_id = None
                reset.append(finding)
            return _unify_package_titles(name_by_package(reset))

        excluded: list[Finding] = []
        if config_error is None:
            before_rules = len(all_findings)
            before_resolved = len(imported_resolved)
            if baseline is not None:
                excluded = deduplicate_findings([f for f in all_findings if is_excluded(f, config)], merge_packages)
            all_findings = apply_overrides(all_findings, config, matched=matched_rules)
            imported_resolved = apply_overrides(imported_resolved, config, matched=matched_rules)
            engine.excluded = before_rules - len(all_findings)
            if merge_packages and engine.excluded:
                all_findings = _reset_foreign_package_titles(all_findings)
            if merge_packages and len(imported_resolved) < before_resolved:
                imported_resolved = _reset_foreign_package_titles(imported_resolved)
            if engine.excluded:
                console.print(f"[bold yellow]scanfuse[/bold yellow] > Excluded {engine.excluded} findings by configuration.")

        # Accepted, dismissed and suppressed findings are listed on their own. Only those with the
        # same reason are merged.
        all_findings, marked = split_triaged(all_findings, config if config_error is None else {}, matched=matched_rules)
        by_reason: dict[tuple[str, str], list[Finding]] = {}
        for item in marked:
            if item.triage:
                by_reason.setdefault((item.triage.status, item.triage.reason), []).append(item)
        engine.triaged = [merged for group in by_reason.values() for merged in deduplicate_findings(group, merge_packages)]
        if engine.triaged:
            console.print(f"[bold yellow]scanfuse[/bold yellow] > {len(engine.triaged)} finding(s) are accepted, dismissed or suppressed.")

        # Deduplicate next so that multi-tool evidence and consolidated max severity are preserved
        original_count = len(all_findings)
        all_findings = deduplicate_findings(all_findings, merge_packages)
        if len(all_findings) < original_count:
            console.print(f"[bold yellow]scanfuse[/bold yellow] > Merged {original_count} findings into {len(all_findings)}.")
        if imported_resolved:
            imported_resolved = deduplicate_findings(imported_resolved, merge_packages)

        if baseline is not None and config_error is not None:
            note = "Baseline comparison skipped because the configuration could not be loaded."
            console.print(f"[yellow]Note: {escape(note)}[/yellow]")
            if note not in engine.all_notes:
                engine.all_notes.append(note)
        elif baseline is not None:
            try:
                def scope_previous(previous: list[Finding]) -> list[Finding]:
                    return engine.filter_by_host(previous, host_filter) if host_filter else previous

                scope_check = ScopeCheck(engine.scope)
                resolved = compare_baseline(
                    all_findings, baseline, complete=not errors, filter_previous=scope_previous,
                    scope=scope_check, merge_packages=merge_packages, excluded=excluded, triaged=engine.triaged,
                )
                engine.baseline_comparison = scope_check.summary()
                note = clean_text(engine.baseline_comparison["note"])
                if scope_check.baseline is None:
                    console.print(f"[yellow]Note: {escape(note)}[/yellow]")
                elif scope_check.differences:
                    console.print(f"[bold yellow]Warning: {escape(note)}[/bold yellow]")
                if config_error is None:
                    resolved = apply_overrides(resolved, config, matched=matched_rules)
                _mark_ignored(resolved)
                engine.resolved = engine.filter_findings(
                    resolved, min_severity=min_severity_name, ignore_rules=ignore_rules,
                )
                for hint in _retest_hints(all_findings, scope_check.previous, engine.resolved, min_severity_name,
                                          ignore_rules=ignore_rules, triaged=engine.triaged,
                                          host_changes=scope_check.host_changes):
                    engine.baseline_comparison["note"] += f" {hint}"
                    console.print(f"[yellow]Note: {escape(clean_text(hint))}[/yellow]")
            except (OSError, ValueError) as exc:
                message = clean_text(f"{baseline}: {exc}")
                console.print(f"[red]Error: {escape(message)}[/red]")
                errors.append({"file": clean_text(baseline), "message": clean_text(exc)})
        elif imported_resolved:
            _mark_ignored(imported_resolved)
            engine.resolved = engine.filter_findings(
                imported_resolved, min_severity=min_severity_name, ignore_rules=ignore_rules,
            )

        _mark_ignored([*all_findings, *engine.triaged])
        before_titles = len(all_findings)
        all_findings = engine.filter_findings(all_findings, ignore_rules=ignore_rules)
        engine.excluded += before_titles - len(all_findings)
        all_findings = engine.filter_findings(all_findings, min_severity=min_severity_name)
        before_titles = len(engine.triaged)
        engine.triaged = engine.filter_findings(engine.triaged, ignore_rules=ignore_rules)
        engine.excluded += before_titles - len(engine.triaged)
        engine.triaged = engine.filter_findings(engine.triaged, min_severity=min_severity_name)
        if config_error is None and (config_path.exists() or config_file is not None):
            missed = unmatched_rules(config, matched_rules)
            if missed:
                shown = ", ".join(missed[:5]) + (" ..." if len(missed) > 5 else "")
                msg = clean_text(f"{len(missed)} configuration rule(s) matched no findings: {shown}")
                console.print(f"[yellow]Note: {escape(msg)}[/yellow]")
        if not all_findings and (host_filter or min_severity_name or ignore_rules):
            console.print("[yellow]No findings left after applying filters.[/yellow]")

        if engine.resolved and output_format in ("csv", "sarif"):
            console.print(f"[yellow]Note: {len(engine.resolved)} resolved finding(s) are not part of the {output_format.upper()} "
                          "report. JSON, Markdown, PDF and Word list them.[/yellow]")
        if engine.triaged and output_format == "csv":
            console.print(f"[yellow]Note: {len(engine.triaged)} accepted, dismissed or suppressed finding(s) are not part of the CSV report. "
                          "The other formats list them.[/yellow]")
        console.print(f"[bold blue]scanfuse[/bold blue] > Exporting {len(all_findings)} findings to {escape(output)}/")

        try:
            if output_format == "json":
                engine.export_json(all_findings, errors=errors, replace=replace)
            elif output_format == "csv":
                engine.export_csv(all_findings, errors=errors, replace=replace, excel=csv_excel)
            elif output_format == "sarif":
                engine.export_sarif(all_findings, errors=errors, replace=replace)
            elif output_format == "pdf":
                engine.export_pdf(all_findings, errors=errors, replace=replace)
            elif output_format == "docx":
                engine.export_docx(all_findings, errors=errors, replace=replace)
            else:
                engine.export_findings(all_findings, errors=errors, replace=replace)
        except OutputExistsError as e:
            console.print(f"[red]Error: {escape(str(e))}[/red]")
            raise typer.Exit(code=EXIT_USAGE)
        except jinja2.exceptions.TemplateError as e:
            console.print(f"[red]Error: template rendering failed: {escape(str(e))}[/red]")
            raise typer.Exit(code=EXIT_INCOMPLETE)
        except OSError as e:
            console.print(f"[red]Error: could not write the report: {escape(str(e))}[/red]")
            raise typer.Exit(code=EXIT_INCOMPLETE)
        console.print("[green]OK[/green] Done.")

    if errors:
        console.print(f"[yellow]The report is incomplete: {len(errors)} problem(s), see above.[/yellow]")
        raise typer.Exit(code=EXIT_INCOMPLETE)


_VALUE_OPTIONS = frozenset({
    "-f", "--format", "-o", "--output", "-c", "--config", "--baseline",
    "--format-out", "-s", "--min-severity", "--host", "-t", "--template-dir", "--lang",
})


def _expand_wildcards(args: list[str]) -> list[str]:
    """Windows shells leave `*.xml` to the program. Expand only positional input paths, never
    option flags or option values (such as `--host "10.0.0.*"` or `-o out*`), and keep existing
    literal paths containing `[` untouched."""
    result: list[str] = []
    skip_value = False
    after_double_dash = False
    for arg in args:
        if skip_value:
            result.append(arg)
            skip_value = False
            continue
        if not after_double_dash:
            if arg == "--":
                after_double_dash = True
                result.append(arg)
                continue
            if arg in _VALUE_OPTIONS:
                skip_value = True
                result.append(arg)
                continue
            if arg.startswith("-"):
                result.append(arg)
                continue
        path = os.path.expandvars(os.path.expanduser(arg))
        if os.path.exists(path) or not any(c in path for c in "*?["):
            result.append(path)
        else:
            result.extend(glob.glob(path, recursive=True) or [path])
    return result


def main() -> None:
    app(_expand_wildcards(sys.argv[1:]) if os.name == "nt" else sys.argv[1:])


if __name__ == "__main__":
    main()
