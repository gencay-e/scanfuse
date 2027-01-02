"""Word export: a document that testers and customers can keep editing."""

import unicodedata
from collections import Counter
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from docx import Document
from docx.document import Document as WordDocument
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from PIL import Image

from scanfuse.config import ReportInfo
from scanfuse.i18n import ReportStrings, get_strings, localize_baseline_note
from scanfuse.models import SEVERITIES, Finding, SourceRecord, host_label
from scanfuse.publish import check_target, publish_file
from scanfuse.reporters._presentation import (
    group_findings_for_display,
    resolved_summary,
    retest_summary_rows,
)
from scanfuse.reporters.markdown import evidence_text, incomplete_detail

_NAVY = RGBColor(0x1B, 0x36, 0x5D)
_TEXT = RGBColor(0x24, 0x29, 0x2F)
_HEADER_FILL = "E8EEF5"
_EVIDENCE_FILL = "F6F8FA"
_SEV_RGB = {
    "Critical": RGBColor(0xB9, 0x1C, 0x1C),
    "High": RGBColor(0xC2, 0x41, 0x0C),
    "Medium": RGBColor(0xA1, 0x62, 0x07),
    "Low": RGBColor(0x1D, 0x4E, 0xD8),
    "Info": RGBColor(0x47, 0x55, 0x69),
}
_SEV_FILL = {
    "Critical": "FEF2F2",
    "High": "FFF7ED",
    "Medium": "FEFCE8",
    "Low": "EFF6FF",
    "Info": "F8FAFC",
}


def export_docx(
    output_dir: Path,
    findings: list[Finding],
    errors: list[dict[str, str]] | None = None,
    replace: bool = False,
    resolved: list[Finding] | None = None,
    baseline_note: str | None = None,
    filters: str = "",
    notes: list[str] | None = None,
    triaged: list[Finding] | None = None,
    info: ReportInfo | None = None,
    language: str = "en",
) -> list[str]:
    target = output_dir / "report.docx"
    check_target(target, replace)
    t = get_strings(language)
    has_cover = bool(info and info.has_cover)
    raw_count = len(findings)
    findings = group_findings_for_display(findings)
    resolved_grouped = group_findings_for_display(resolved or [])
    triaged = group_findings_for_display(triaged or [])
    retest_active = (
        baseline_note is not None
        or bool(resolved_grouped)
        or any(f.status is not None for f in findings)
    )
    retest_rows = retest_summary_rows(
        findings, resolved_grouped, triaged, active=retest_active, labels=t.retest_row_labels,
    )
    doc = Document()
    _configure_styles(doc)
    _add_page_footer(doc.sections[0], t.page_label)
    title = _clean(info.title if info and info.title else t.report_title_default)
    # The template of python-docx names itself as the author and has a date of 2013.
    properties = doc.core_properties
    properties.title, properties.author, properties.comments = title[:255], "", ""
    properties.created = properties.modified = datetime.now(UTC).replace(tzinfo=None)

    if errors:
        warning = f"{t.incomplete_warning} {incomplete_detail(errors, t.see_import_errors_summary, language=language)}"
        doc.sections[0].header.paragraphs[0].text = warning  # on every page
        run = doc.add_paragraph().add_run(warning)
        run.bold = True
        run.font.color.rgb = RGBColor(0xCF, 0x22, 0x2E)
    if info and info.logo:
        # python-docx refuses some JPEG files that every other program reads, such as CMYK ones.
        logo = BytesIO()
        with Image.open(BytesIO(info.logo)) as image:
            image.convert("RGBA" if image.has_transparency_data else "RGB").save(logo, "PNG")
        picture = doc.add_picture(logo)
        scale = min(Cm(6) / picture.width, Cm(3) / picture.height)
        picture.width, picture.height = max(1, int(picture.width * scale)), max(1, int(picture.height * scale))
    doc.add_heading(title, 0)
    if info and has_cover:
        for label, text in info.details(t):
            _field(doc, label, text)
        if info.scope:
            _field(doc, t.scope_label, "")
            _bullets(doc, list(info.scope))
        if info.summary:
            doc.add_heading(t.summary_heading, 1)
            _paragraphs(doc, info.summary)
        doc.add_page_break()

    doc.add_heading(t.management_summary_heading, 1)
    status = t.status_incomplete if errors else t.status_complete
    summary_details = f"{t.occurrences_template.format(count=raw_count)}, {status}" if raw_count != len(findings) else status
    doc.add_paragraph(f"{len(findings)} {t.findings_word} ({summary_details})")
    counts = Counter(finding.severity for finding in findings)
    table = doc.add_table(rows=1, cols=2, style="Table Grid")
    _style_header_row(table.rows[0].cells, t.severity_col, t.count_col)
    for severity in SEVERITIES:
        cells = table.add_row().cells
        cells[0].text = t.severity_label(severity)
        cells[1].text = str(counts[severity])
        _shade_cell(cells[0], _SEV_FILL[severity])
        _bold_cell_text(cells[0], _SEV_RGB[severity])
    if retest_rows:
        doc.add_heading(t.retest_overview_heading, 2)
        retest_table = doc.add_table(rows=1, cols=2, style="Table Grid")
        _style_header_row(retest_table.rows[0].cells, t.status_col, t.count_col)
        for label, count in retest_rows:
            cells = retest_table.add_row().cells
            cells[0].text, cells[1].text = label, str(count)
    if errors:
        doc.add_heading(t.import_errors_heading, 2)
        _bullets(doc, [f"{error['file']}: {error['message']}" for error in errors])
    if notes:
        doc.add_heading(t.notes_heading, 2)
        _bullets(doc, notes)
    if filters:
        doc.add_heading(t.filters_heading, 2)
        _paragraphs(doc, filters)
    if baseline_note:
        doc.add_heading(t.retest_comparison_heading, 2)
        _paragraphs(doc, localize_baseline_note(baseline_note, language))
    if resolved_grouped:
        doc.add_heading(t.resolved_heading, 2)
        _bullets(doc, [_line(item, t.severity_label(item.severity), t) for item in resolved_grouped])
    if triaged:
        doc.add_heading(t.triaged_heading, 2)
        doc.add_paragraph(t.triaged_intro)
        _bullets(doc, [
            f"{_line(item, f'{t.severity_label(item.severity)}, {t.triage_label(item.triage.status)}', t)}\n"
            f"{t.reason_label}: {item.triage.reason}"
            for item in triaged if item.triage
        ])

    if findings:
        doc.add_page_break()
        doc.add_heading(t.findings_heading, 1)
    for finding in sorted(findings, key=lambda f: SEVERITIES.index(f.severity)):
        _finding(doc, finding, t, language)
    return publish_file(target, doc.save, replace)


def _configure_styles(doc: WordDocument) -> None:
    try:
        normal = doc.styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(10)
        normal.font.color.rgb = _TEXT
    except KeyError:
        pass
    for name in ("Title", "Heading 1", "Heading 2", "Heading 3"):
        try:
            doc.styles[name].font.color.rgb = _NAVY
        except KeyError:
            pass


def _shade_cell(cell: Any, fill_hex: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    cell._tc.get_or_add_tcPr().append(shd)


def _shade_paragraph(paragraph: Any, fill_hex: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    ppr = paragraph._p.get_or_add_pPr()
    for tag in ("w:spacing", "w:ind", "w:jc", "w:rPr"):
        sibling = ppr.find(qn(tag))
        if sibling is not None:
            sibling.addprevious(shd)
            return
    ppr.append(shd)


def _bold_cell_text(cell: Any, color: RGBColor) -> None:
    for paragraph in cell.paragraphs:
        for run in paragraph.runs:
            run.bold = True
            run.font.color.rgb = color


def _style_header_row(cells: Any, left: str, right: str) -> None:
    cells[0].text, cells[1].text = left, right
    for cell in cells:
        _shade_cell(cell, _HEADER_FILL)
        _bold_cell_text(cell, _NAVY)


def _add_page_field(paragraph: Any, field_name: str) -> None:
    def _small_run() -> Any:
        run = paragraph.add_run()
        run.font.size = Pt(8)
        return run

    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    _small_run()._r.append(fld_begin)

    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {field_name} "
    _small_run()._r.append(instr)

    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    _small_run()._r.append(fld_sep)

    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    _small_run()._r.append(fld_end)


def _add_page_footer(section: Any, page_label: str) -> None:
    footer = section.footer
    paragraph = footer.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    prefix = paragraph.add_run(f"{page_label} ")
    prefix.font.size = Pt(8)
    _add_page_field(paragraph, "PAGE")
    sep = paragraph.add_run(" / ")
    sep.font.size = Pt(8)
    _add_page_field(paragraph, "NUMPAGES")


def _finding(doc: WordDocument, finding: Finding, t: ReportStrings, language: str) -> None:
    heading = doc.add_heading(_clean(" ".join(finding.title.split())), 2)
    heading.paragraph_format.space_before = Pt(12)
    _field(doc, t.severity_col, t.severity_label(finding.severity), color=_SEV_RGB.get(finding.severity), bold_value=True)
    if finding.status:
        _field(doc, t.retest_status_label, t.status_value(finding.status))
    if cvss := _cvss(finding):
        _field(doc, "CVSS", cvss + (f" ({t.cvss_conflict_note})" if finding.cvss_merge_conflict else ""))
    _field(doc, t.source_word, finding.source_tool)
    for label, values in (
        (t.hosts_heading, [host_label(host) for host in finding.hosts]), (t.port_label, [finding.port or ""]),
        (t.identifiers_label, finding.identifiers), (t.tags_label, finding.tags),
    ):
        if text := ", ".join(dict.fromkeys(value for value in values if value)):
            _field(doc, label, text)
    if places := finding.affected():
        _field(doc, t.affected_label, "")
        _bullets(doc, places)
    doc.add_heading(t.description_heading, 3)
    _paragraphs(doc, finding.description)
    if finding.remediation:
        doc.add_heading(t.remediation_heading, 3)
        _paragraphs(doc, finding.remediation)
    if finding.references:
        doc.add_heading(t.references_heading, 3)
        _bullets(doc, finding.references)
    if finding.sources:
        doc.add_heading(t.reported_by_heading, 3)
        seen_alt_desc: set[str] = {finding.description} if finding.description else set()
        seen_alt_rem: set[str] = {finding.remediation} if finding.remediation else set()
        for source in finding.sources:
            hosts = ", ".join(dict.fromkeys(filter(None, map(host_label, source.hosts or []))))
            parts = [source.title, t.severity_label(source.severity), f"CVSS {_cvss(source)}" if _cvss(source) else "", hosts]
            _field(doc, source.source_tool, " | ".join(part for part in parts if part))
            if source.description and source.description not in seen_alt_desc:
                seen_alt_desc.add(source.description)
                _field(doc, t.description_heading, source.description)
            if source.remediation and source.remediation not in seen_alt_rem:
                seen_alt_rem.add(source.remediation)
                _field(doc, t.remediation_heading, source.remediation)
    if lines := finding.merge_lines(language):
        doc.add_heading(t.merge_explanation_heading, 3)
        _bullets(doc, lines)
    if finding.evidence:
        doc.add_heading(t.evidence_heading, 3)
    for evidence in finding.evidence:
        _field(doc, evidence.type, finding.evidence_origin(evidence, language))
        ev_para = doc.add_paragraph(style="No Spacing")
        ev_para.paragraph_format.left_indent = Cm(0.3)
        ev_para.paragraph_format.space_after = Pt(4)
        _shade_paragraph(ev_para, _EVIDENCE_FILL)
        run = ev_para.add_run(_clean(evidence_text(evidence, language=language)))
        run.font.name, run.font.size = "Courier New", Pt(8)


def _cvss(item: Finding | SourceRecord) -> str:
    if item.cvss_score is None:
        return item.cvss_vector or ""
    return f"{item.cvss_score}" + (f" ({item.cvss_vector})" if item.cvss_vector else "")


def _line(finding: Finding, details: str, t: ReportStrings) -> str:
    context = resolved_summary(finding, port_prefix=t.port_word, locations_template=t.locations_template)
    return f"{finding.title} ({details})" + (f" | {context}" if context else "")


def _field(
    doc: WordDocument,
    label: str,
    text: str,
    *,
    color: RGBColor | None = None,
    bold_value: bool = False,
) -> None:
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(2)
    paragraph.add_run(f"{_clean(label)}: ").bold = True
    value_run = paragraph.add_run(_clean(text))
    if bold_value:
        value_run.bold = True
    if color is not None:
        value_run.font.color.rgb = color


def _bullets(doc: WordDocument, items: list[str]) -> None:
    for item in items:
        doc.add_paragraph(_clean(item), style="List Bullet")


def _paragraphs(doc: WordDocument, text: str) -> None:
    for part in _clean(text).split("\n\n"):
        if part.strip():
            doc.add_paragraph(part.strip("\n"))


def _clean(text: str) -> str:
    """Without the characters that XML cannot hold."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c for c in text if c in "\n\t" or (unicodedata.category(c) not in ("Cc", "Cs") and c not in "\ufffe\uffff"))
