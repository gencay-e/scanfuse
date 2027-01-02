"""Fixed report labels in English (default) and German. Scanner texts stay unchanged."""

import re
from dataclasses import dataclass

LANGUAGES = ("en", "de")


@dataclass(frozen=True)
class ReportStrings:
    lang: str
    report_title_default: str
    summary_title: str
    pdf_title_default: str
    client_label: str
    period_label: str
    scope_label: str
    summary_heading: str
    import_status_heading: str
    import_complete_text: str
    import_incomplete_prefix: str
    import_incomplete_body: str
    incomplete_warning: str
    incomplete_detail_body: str
    see_import_status_below: str
    see_import_status_index: str
    see_import_errors_summary: str
    see_import_errors_page1: str
    notes_heading: str
    filters_heading: str
    filter_summary_template: str
    filter_only_host: str
    filter_only_severity: str
    filter_excluded_count: str
    retest_comparison_heading: str
    retest_comparison_label: str
    executive_summary_heading: str
    management_summary_heading: str
    total_findings_label: str
    findings_word: str
    occurrences_template: str
    status_complete: str
    status_incomplete: str
    retest_overview_heading: str
    status_col: str
    count_col: str
    severity_col: str
    risk_matrix_heading: str
    findings_overview_heading: str
    findings_heading: str
    affected_hosts_heading: str
    no_host_data: str
    triaged_heading: str
    triaged_intro: str
    reason_label: str
    resolved_heading: str
    resolved_badge: str
    import_errors_heading: str
    file_label: str
    message_label: str
    page_label: str
    at_word: str
    port_word: str
    locations_template: str
    source_word: str
    host_singular: str
    host_plural: str
    retest_status_label: str
    status_label: str
    cvss_score_label: str
    cvss_vector_label: str
    cvss_conflict_note: str
    port_label: str
    affected_label: str
    identifiers_label: str
    tags_label: str
    description_heading: str
    remediation_heading: str
    references_heading: str
    reported_by_heading: str
    title_label: str
    merge_explanation_heading: str
    hosts_heading: str
    no_host_info: str
    evidence_heading: str
    no_evidence: str
    evidence_shortened: str
    html_search_placeholder: str
    html_search_aria: str
    html_severity_aria: str
    html_all_severities: str
    html_count_template: str
    html_theme_label: str
    html_theme_system: str
    html_theme_light: str
    html_theme_dark: str
    severities: dict[str, str]
    statuses: dict[str, str]
    triage_statuses: dict[str, str]
    retest_row_labels: dict[str, str]

    def severity_label(self, severity: str) -> str:
        return self.severities.get(severity, severity)

    def status_value(self, status: str) -> str:
        return self.statuses.get(status, status)

    def triage_label(self, status: str) -> str:
        return self.triage_statuses.get(status, status)

    def hosts_count(self, count: int) -> str:
        return f"{count} {self.host_singular if count == 1 else self.host_plural}"

    def incomplete_detail(self, error_count: int, see: str) -> str:
        return self.incomplete_detail_body.format(count=error_count, see=see)

    def incomplete_banner(self, error_count: int, see: str) -> str:
        return f"> **{self.incomplete_warning}** {self.incomplete_detail(error_count, see)}\n\n" if error_count else ""


_STRINGS: dict[str, ReportStrings] = {
    "en": ReportStrings(
        lang="en",
        report_title_default="Pentest Report",
        summary_title="Pentest Report Summary",
        pdf_title_default="scanfuse Security Report",
        client_label="Client",
        period_label="Period",
        scope_label="Scope",
        summary_heading="Summary",
        import_status_heading="Import status",
        import_complete_text="Complete. All inputs were read.",
        import_incomplete_prefix="**INCOMPLETE.**",
        import_incomplete_body="{count} input problem(s). The findings below come only from inputs that could be read.",
        incomplete_warning="WARNING: INCOMPLETE REPORT.",
        incomplete_detail_body="{count} input problem(s). Findings from inputs that could not be read are missing. {see}",
        see_import_status_below="See Import status below.",
        see_import_status_index="See Import status in [index.md](index.md).",
        see_import_errors_summary="See Import errors in the Management Summary.",
        see_import_errors_page1="See Import errors on page 1.",
        notes_heading="Notes",
        filters_heading="Filters",
        filter_summary_template="This report is filtered: {parts}.",
        filter_only_host="only host {host}",
        filter_only_severity="only severity {severity} and higher",
        filter_excluded_count="{count} finding(s) left out by the configuration",
        retest_comparison_heading="Retest comparison",
        retest_comparison_label="Retest comparison",
        executive_summary_heading="Executive Summary",
        management_summary_heading="Management Summary",
        total_findings_label="Total Findings",
        findings_word="findings",
        occurrences_template="{count} occurrences",
        status_complete="complete",
        status_incomplete="incomplete",
        retest_overview_heading="Retest Overview",
        status_col="Status",
        count_col="Count",
        severity_col="Severity",
        risk_matrix_heading="Risk Matrix",
        findings_overview_heading="Findings Overview",
        findings_heading="Findings",
        affected_hosts_heading="Affected Hosts",
        no_host_data="No host data extracted.",
        triaged_heading="Accepted and dismissed findings",
        triaged_intro="These findings still exist, but are not counted above.",
        reason_label="Reason",
        resolved_heading="Resolved findings",
        resolved_badge="resolved",
        import_errors_heading="Import errors",
        file_label="file",
        message_label="message",
        page_label="Page",
        at_word="at",
        port_word="port",
        locations_template="{count} locations",
        source_word="Source",
        host_singular="host",
        host_plural="hosts",
        retest_status_label="Retest status",
        status_label="Status",
        cvss_score_label="CVSS Score",
        cvss_vector_label="CVSS Vector",
        cvss_conflict_note="conflict across merged sources",
        port_label="Port",
        affected_label="Affected",
        identifiers_label="Identifiers",
        tags_label="Tags",
        description_heading="Description",
        remediation_heading="Remediation",
        references_heading="References",
        reported_by_heading="Reported by",
        title_label="Title",
        merge_explanation_heading="Merge explanation",
        hosts_heading="Hosts",
        no_host_info="No host information.",
        evidence_heading="Evidence",
        no_evidence="No evidence provided.",
        evidence_shortened="\n[Evidence shortened; see full text in Markdown/JSON report.]",
        html_search_placeholder="Search by title, host, location or ID...",
        html_search_aria="Search by title, host, location or ID",
        html_severity_aria="Filter by severity",
        html_all_severities="All Severities",
        html_count_template="{shown} of {total} findings",
        html_theme_label="Theme",
        html_theme_system="System",
        html_theme_light="Light",
        html_theme_dark="Dark",
        severities={
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
            "Info": "Info",
        },
        statuses={"new": "new", "unchanged": "unchanged", "resolved": "resolved"},
        triage_statuses={
            "accepted": "accepted risk",
            "false_positive": "false positive",
            "suppressed": "suppressed",
        },
        retest_row_labels={
            "new": "New",
            "unchanged": "Unchanged",
            "resolved": "Resolved",
            "uncompared": "Uncompared",
            "triaged": "Accepted / dismissed / suppressed",
        },
    ),
    "de": ReportStrings(
        lang="de",
        report_title_default="Penetrationstest-Bericht",
        summary_title="Penetrationstest-Bericht (Übersicht)",
        pdf_title_default="scanfuse Sicherheitsbericht",
        client_label="Kunde",
        period_label="Zeitraum",
        scope_label="Scope",
        summary_heading="Zusammenfassung",
        import_status_heading="Importstatus",
        import_complete_text="Vollständig. Alle Eingaben wurden gelesen.",
        import_incomplete_prefix="**UNVOLLSTÄNDIG.**",
        import_incomplete_body="{count} Eingabeproblem(e). Die folgenden Funde stammen nur aus lesbaren Eingaben.",
        incomplete_warning="WARNUNG: UNVOLLSTÄNDIGER BERICHT.",
        incomplete_detail_body="{count} Eingabeproblem(e). Funde aus nicht lesbaren Eingaben fehlen. {see}",
        see_import_status_below="Siehe Importstatus unten.",
        see_import_status_index="Siehe Importstatus in [index.md](index.md).",
        see_import_errors_summary="Siehe Importfehler in der Management-Zusammenfassung.",
        see_import_errors_page1="Siehe Importfehler auf Seite 1.",
        notes_heading="Hinweise",
        filters_heading="Filter",
        filter_summary_template="Dieser Bericht ist gefiltert: {parts}.",
        filter_only_host="nur Host {host}",
        filter_only_severity="nur Schweregrad {severity} und höher",
        filter_excluded_count="{count} Fund(e) durch die Konfiguration ausgeschlossen",
        retest_comparison_heading="Retest-Vergleich",
        retest_comparison_label="Retest-Vergleich",
        executive_summary_heading="Management-Zusammenfassung",
        management_summary_heading="Management-Zusammenfassung",
        total_findings_label="Funde gesamt",
        findings_word="Funde",
        occurrences_template="{count} Vorkommen",
        status_complete="vollständig",
        status_incomplete="unvollständig",
        retest_overview_heading="Retest-Übersicht",
        status_col="Status",
        count_col="Anzahl",
        severity_col="Schweregrad",
        risk_matrix_heading="Risikomatrix",
        findings_overview_heading="Fund-Übersicht",
        findings_heading="Funde",
        affected_hosts_heading="Betroffene Hosts",
        no_host_data="Keine Host-Daten vorhanden.",
        triaged_heading="Akzeptierte und verworfene Funde",
        triaged_intro="Diese Funde bestehen weiterhin, werden oben aber nicht mitgezählt.",
        reason_label="Begründung",
        resolved_heading="Behobene Funde",
        resolved_badge="behoben",
        import_errors_heading="Importfehler",
        file_label="Datei",
        message_label="Meldung",
        page_label="Seite",
        at_word="unter",
        port_word="Port",
        locations_template="{count} Stellen",
        source_word="Quelle",
        host_singular="Host",
        host_plural="Hosts",
        retest_status_label="Retest-Status",
        status_label="Status",
        cvss_score_label="CVSS-Score",
        cvss_vector_label="CVSS-Vektor",
        cvss_conflict_note="Konflikt zwischen zusammengeführten Quellen",
        port_label="Port",
        affected_label="Betroffen",
        identifiers_label="Kennungen",
        tags_label="Tags",
        description_heading="Beschreibung",
        remediation_heading="Empfehlung",
        references_heading="Referenzen",
        reported_by_heading="Gemeldet von",
        title_label="Titel",
        merge_explanation_heading="Zusammenführungserklärung",
        hosts_heading="Hosts",
        no_host_info="Keine Host-Informationen.",
        evidence_heading="Belege",
        no_evidence="Keine Belege vorhanden.",
        evidence_shortened="\n[Beleg gekürzt; vollständiger Text im Markdown-/JSON-Bericht.]",
        html_search_placeholder="Nach Titel, Host, Stelle oder ID suchen...",
        html_search_aria="Nach Titel, Host, Stelle oder ID suchen",
        html_severity_aria="Nach Schweregrad filtern",
        html_all_severities="Alle Schweregrade",
        html_count_template="{shown} von {total} Funden",
        html_theme_label="Darstellung",
        html_theme_system="System",
        html_theme_light="Hell",
        html_theme_dark="Dunkel",
        severities={
            "Critical": "Kritisch",
            "High": "Hoch",
            "Medium": "Mittel",
            "Low": "Niedrig",
            "Info": "Info",
        },
        statuses={"new": "neu", "unchanged": "unverändert", "resolved": "behoben"},
        triage_statuses={
            "accepted": "akzeptiertes Risiko",
            "false_positive": "Fehlalarm",
            "suppressed": "unterdrückt",
        },
        retest_row_labels={
            "new": "Neu",
            "unchanged": "Unverändert",
            "resolved": "Behoben",
            "uncompared": "Nicht verglichen",
            "triaged": "Akzeptiert / verworfen / unterdrückt",
        },
    ),
}


def get_strings(language: str = "en") -> ReportStrings:
    key = (language or "en").strip().lower()
    if key not in _STRINGS:
        raise ValueError(f"Unsupported report language '{language}'. Use one of: {', '.join(LANGUAGES)}")
    return _STRINGS[key]


_SCOPE_LABEL_DE = {
    "scanner families": "Scanner-Familien",
    "SARIF tools": "SARIF-Tools",
    "--host": "--host",
    "--min-severity": "--min-severity",
}
_MERGE_RULE_DE = {
    (
        "same title (ignoring case and surrounding space), same identifiers without a tool prefix "
        "(CVE, GHSA, CWE, ...), same port, same (method, location) places and file ranges, "
        "and no different ids of the same tool"
    ): (
        "gleicher Titel (Groß-/Kleinschreibung und Randleerzeichen ignoriert), gleiche Kennungen "
        "ohne Tool-Präfix (CVE, GHSA, CWE, ...), gleicher Port, gleiche (Methode, Stelle)-Einträge "
        "und Dateibereiche sowie keine unterschiedlichen IDs desselben Tools"
    ),
    "same vulnerability in the same package (--merge-packages)": (
        "dieselbe Schwachstelle im selben Paket (--merge-packages)"
    ),
}


def localize_merge_rule(rule: str, language: str = "en") -> str:
    if (language or "en").strip().lower() != "de":
        return rule
    return _MERGE_RULE_DE.get(rule, rule)


def _translate_scope_part_de(part: str) -> str:
    if part == "configuration (different fingerprint)":
        return "Konfiguration (abweichender Fingerabdruck)"
    match = re.fullmatch(
        r"(scanner families|SARIF tools|--host|--min-severity) \(baseline: (.*), this run: (.*)\)",
        part,
    )
    if not match:
        return part
    label, before, after = match.groups()
    if label == "--min-severity":
        before_de = "keine" if before == "none" else _STRINGS["de"].severity_label(before)
        after_de = "keine" if after == "none" else _STRINGS["de"].severity_label(after)
    else:
        before_de = "keine" if before == "none" else before
        after_de = "keine" if after == "none" else after
    return f"{_SCOPE_LABEL_DE[label]} (Baseline: {before_de}, dieser Lauf: {after_de})"


def localize_baseline_note(note: str, language: str = "en") -> str:
    """Translate fixed baseline scope/retest hint sentences to German; leave English untouched."""
    if not note or (language or "en").strip().lower() != "de":
        return note
    text = note
    text = text.replace(
        "Scope unknown: the baseline report does not record its filters, scanners or "
        "configuration. The new and resolved statuses assume that both runs used the same scope.",
        "Scope unbekannt: Der Baseline-Bericht enthält keine Angaben zu Filtern, Scannern oder "
        "Konfiguration. Die Status „neu“ und „behoben“ setzen denselben Scope voraus.",
    )
    text = text.replace(
        "The baseline has the same scope as this run.",
        "Die Baseline hat denselben Scope wie dieser Lauf.",
    )
    mismatch = re.search(
        r"Scope mismatch: (.*?)\. Findings outside the scope shared by both runs get no new or resolved status\.",
        text,
    )
    if mismatch:
        parts = [
            _translate_scope_part_de(part)
            for part in re.split(
                r"; (?=(?:scanner families|SARIF tools|--host|--min-severity|configuration) \()",
                mismatch.group(1),
            )
        ]
        replacement = (
            f"Abweichender Scope: {'; '.join(parts)}. Funde außerhalb des gemeinsamen Scopes "
            "erhalten keinen Status „neu“ oder „behoben“."
        )
        text = text[: mismatch.start()] + replacement + text[mismatch.end() :]
    text = re.sub(
        r"(\d+) host\(s\) of the baseline have no finding at all in this run: (.*?)\. "
        r"Check that they were online and scanned\.",
        r"\1 Host(s) der Baseline haben in diesem Lauf keinen einzigen Fund: \2. "
        r"Prüfen, ob sie erreichbar waren und gescannt wurden.",
        text,
    )
    text = re.sub(
        r"Some unchanged finding\(s\) have other hosts than in the baseline: (.*)\. The status does not show this\.",
        lambda m: "Einige unveränderte Funde haben andere Hosts als in der Baseline: "
        + re.sub(r"^no longer on ", "nicht mehr auf ", re.sub(r"^((?:no longer on .*; )?)newly on ", r"\1neu auf ", m[1]))
        + ". Der Status zeigt das nicht.",
        text,
    )
    text = re.sub(
        r"Some resolved findings come from a tool that reports nothing more there: (.*?)\. "
        r"Check that the tool really scanned it again\.",
        r"Einige behobene Funde stammen von einem Tool, das dort nichts mehr meldet: \1. "
        r"Prüfen, ob das Tool wirklich erneut gescannt hat.",
        text,
    )
    text = re.sub(
        r"(\d+) finding\(s\) of the baseline still exist, but are now below --min-severity (\S+) "
        r"and are not listed\.",
        lambda m: (
            f"{m.group(1)} Fund(e) der Baseline bestehen weiterhin, liegen aber nun unter --min-severity "
            f"{_STRINGS['de'].severity_label(m.group(2))} und werden nicht aufgelistet."
        ),
        text,
    )
    text = re.sub(
        r"(\d+) resolved finding\(s\) have a new one with the same title or rule in the same file or on the same "
        r"host\. Compare them: if the code only moved to another line or file, or the scanner only names the "
        r"problem or the address differently, they are still open\.",
        r"\1 behobene(r) Fund(e) haben einen neuen Fund mit demselben Titel oder derselben Regel in derselben "
        r"Datei oder auf demselben Host. Bitte vergleichen: Falls der Code nur verschoben wurde oder der Scanner "
        r"Problem bzw. Adresse anders benennt, sind sie weiterhin offen.",
        text,
    )
    text = re.sub(
        r"(\d+) resolved finding\(s\) have an unchanged one of the same kind in the same file or package\. "
        r"If lines or ids have shifted, another one of them can be the fixed one, or it is still open\.",
        r"\1 behobene(r) Fund(e) haben einen unveränderten Fund gleicher Art in derselben Datei oder demselben "
        r"Paket. Wenn sich Zeilen oder IDs verschoben haben, könnte ein anderer behoben sein oder dieser "
        r"weiterhin offen sein.",
        text,
    )
    text = re.sub(
        r"(\d+) (other )?resolved finding\(s\) come from a tool that also reports something new on "
        r"the same host\. Check that it is not the same problem: a newer scanner version can use another name\.",
        lambda m: (
            f"{m.group(1)} {'weitere(r) ' if m.group(2) else ''}behobene(r) Fund(e) stammen von einem Tool, "
            "das auf demselben Host auch etwas Neues meldet. Prüfen, ob es nicht dasselbe Problem ist: "
            "Eine neuere Scanner-Version kann einen anderen Namen verwenden."
        ),
        text,
    )
    return text
