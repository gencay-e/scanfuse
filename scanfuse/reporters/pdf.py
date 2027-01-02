import unicodedata
from collections import Counter
from io import BytesIO
from pathlib import Path
from typing import Any

from fpdf import FPDF

from scanfuse.config import ReportInfo
from scanfuse.i18n import get_strings, localize_baseline_note
from scanfuse.models import Finding, host_label
from scanfuse.publish import check_target, publish_file
from scanfuse.reporters._presentation import (
    group_findings_for_display,
    resolved_summary,
    retest_summary_rows,
)
from scanfuse.reporters.markdown import evidence_text, incomplete_detail

_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

_NAVY = (27, 54, 93)
_TEXT = (36, 41, 47)
_MUTED = (90, 98, 108)
_LIGHT_BG = (244, 246, 249)
_HEADER_BG = (232, 238, 245)
_BORDER = (208, 215, 222)
_ERROR_RED = (207, 34, 46)
_SEV_COLORS: dict[str, tuple[int, int, int]] = {
    "Critical": (185, 28, 28),
    "High": (194, 65, 12),
    "Medium": (161, 98, 7),
    "Low": (29, 78, 216),
    "Info": (71, 85, 105),
}
_SEV_FILLS: dict[str, tuple[int, int, int]] = {
    "Critical": (254, 242, 242),
    "High": (255, 247, 237),
    "Medium": (254, 252, 232),
    "Low": (239, 246, 255),
    "Info": (248, 250, 252),
}


def _nb_alias(texts: list[str], *, is_unicode: bool) -> str:
    """Return a page-count placeholder token absent from every normalized text rendered in the PDF."""
    safe_texts = [_safe(text, is_unicode=is_unicode) for text in texts if text]
    counter = 0
    while True:
        token = f"{{__NB{counter}__}}"
        if not any(token in text for text in safe_texts):
            return token
        counter += 1


def export_pdf(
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
    target = output_dir / "report.pdf"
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
    font_path = _unicode_font_path()
    bold_path = _bold_font_path(font_path) if font_path else None
    if font_path:
        font_name = "ReportUnicode"
        is_unicode = True
    else:
        font_name = "helvetica"
        is_unicode = False

    def _res_ctx(item: Finding) -> str:
        return resolved_summary(item, port_prefix=t.port_word, locations_template=t.locations_template)

    localized_baseline_note = localize_baseline_note(baseline_note, language) if baseline_note else None
    probe_texts: list[str] = [filters or "", localized_baseline_note or "", *(notes or [])]
    if info and has_cover:
        probe_texts += [info.title or "", info.summary or "", *info.scope, *(text for _, text in info.details(t))]
    for err in errors or []:
        for k, v in err.items():
            probe_texts.extend([str(k), str(v)])
    for item in resolved_grouped:
        probe_texts.extend([item.title, _res_ctx(item)])
    for item in triaged:
        probe_texts.extend([item.title, _res_ctx(item), item.triage.reason if item.triage else ""])
    for f in findings:
        probe_texts.extend([
            f.title, f.description, f.remediation or "", f.cvss_vector or "", f.port or "",
            f.source_tool, *f.identifiers, *f.references, *f.tags, *f.affected(), *f.merge_lines(language),
            *(host_label(h) for h in f.hosts),
            *(s_item.source_tool for s_item in f.sources),
            *(host_label(h) for s_item in f.sources for h in (s_item.hosts or ())),
            *(s_item.title for s_item in f.sources),
            *(s_item.description for s_item in f.sources),
            *(s_item.remediation or "" for s_item in f.sources),
            *(s_item.cvss_vector or "" for s_item in f.sources),
            *(e.type for e in f.evidence),
            *(e.source or "" for e in f.evidence),
            *(h for e in f.evidence for h in e.hosts),
            *(e.data for e in f.evidence),
            *(e.code or "" for e in f.evidence),
        ])
    total_alias = _nb_alias(probe_texts, is_unicode=is_unicode)

    class ReportPDF(FPDF):
        def write_text(self, h: float, text: str, **kwargs: Any) -> None:
            kwargs.setdefault("align", "L")
            kwargs.setdefault("new_x", "LMARGIN")
            kwargs.setdefault("new_y", "NEXT")
            self.multi_cell(0, h, text, **kwargs)

        def header(self) -> None:
            # Every page of an incomplete run starts with the warning.
            if not errors:
                return
            self.set_font(font_name, size=9)
            self.set_text_color(*_ERROR_RED)
            self.set_draw_color(*_ERROR_RED)
            see = t.see_import_errors_summary if has_cover else t.see_import_errors_page1
            self.write_text(5.5, s(f"{t.incomplete_warning} {incomplete_detail(errors, see, language=language)}"), border=1)
            self.set_text_color(*_TEXT)
            self.set_draw_color(*_BORDER)
            self.ln(2)

        def footer(self) -> None:
            self.set_y(-12)
            self.set_draw_color(*_BORDER)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.set_font(font_name, size=8)
            self.set_text_color(*_MUTED)
            self.cell(0, 8, s(f"{t.page_label} ") + str(self.page_no()) + "/" + total_alias, align="C")
            self.set_text_color(*_TEXT)

    pdf = ReportPDF()
    glyphs_regular: set[int] | None = None
    glyphs_bold: set[int] | None = None
    bold_style = "B"
    if font_path:
        try:
            pdf.add_font("ReportUnicode", fname=str(font_path))
            glyphs_regular = set(getattr(pdf.fonts["reportunicode"], "cmap"))
            if bold_path:
                try:
                    pdf.add_font("ReportUnicode", style="B", fname=str(bold_path))
                    glyphs_bold = set(getattr(pdf.fonts["reportunicodeB"], "cmap"))
                except Exception:
                    bold_style = ""
            else:
                bold_style = ""
        except Exception:
            font_name = "helvetica"
            is_unicode = False
            glyphs_regular = None
            glyphs_bold = None
            bold_style = "B"
            total_alias = _nb_alias(probe_texts, is_unicode=False)
    pdf.alias_nb_pages(total_alias)

    def s(val: object) -> str:
        text = _safe(val, is_unicode=is_unicode)
        # A character that the font does not have would vanish without a trace.
        active = glyphs_bold if ("B" in pdf.font_style and glyphs_bold is not None) else glyphs_regular
        return text if active is None else "".join(c if c == "\n" or ord(c) in active else "?" for c in text)

    pdf.set_title(s(info.title if info and info.title else t.pdf_title_default))
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_draw_color(*_BORDER)
    pdf.set_text_color(*_TEXT)
    pdf.add_page()

    if info and has_cover:
        pdf.set_fill_color(*_NAVY)
        pdf.rect(0, 0, pdf.w, 4, style="F")
        pdf.ln(8)
        if info.logo:
            pdf.image(BytesIO(info.logo), w=60, h=30, keep_aspect_ratio=True)
            pdf.ln(10)
        pdf.set_font(font_name, style=bold_style, size=24)
        pdf.set_text_color(*_NAVY)
        pdf.write_text(12, s(info.title or t.report_title_default))
        pdf.ln(2)
        pdf.set_draw_color(*_NAVY)
        pdf.set_line_width(0.6)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.set_line_width(0.2)
        pdf.set_draw_color(*_BORDER)
        pdf.set_text_color(*_TEXT)
        pdf.ln(5)
        pdf.set_font(font_name, size=11)
        lines = [f"{label}: {text}" for label, text in info.details(t)]
        if info.scope:
            lines += [f"{t.scope_label}:", *(f"- {entry}" for entry in info.scope)]
        for line in lines:
            pdf.write_text(6.5, s(line))
        if info.summary:
            pdf.ln(5)
            pdf.set_font(font_name, style=bold_style, size=14)
            pdf.set_text_color(*_NAVY)
            pdf.cell(0, 9, s(t.summary_heading), new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(*_TEXT)
            pdf.set_font(font_name, size=10.5)
            pdf.write_text(5.8, s(info.summary))
        pdf.add_page()
    else:
        pdf.set_fill_color(*_NAVY)
        pdf.rect(0, 0, pdf.w, 3, style="F")
        pdf.ln(2)
        pdf.set_font(font_name, style=bold_style, size=20)
        pdf.set_text_color(*_NAVY)
        pdf.cell(0, 12, s(t.pdf_title_default), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_TEXT)

    pdf.start_section(t.management_summary_heading, level=0)
    pdf.set_font(font_name, style=bold_style, size=12)
    status = t.status_incomplete if errors else t.status_complete
    summary_details = f"{t.occurrences_template.format(count=raw_count)}, {status}" if raw_count != len(findings) else status
    pdf.cell(
        0,
        8,
        s(f"{t.management_summary_heading}: {len(findings)} {t.findings_word} ({summary_details})"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(1)

    counts = Counter(f.severity for f in findings)
    pdf.set_font(font_name, style=bold_style, size=9.5)
    pdf.set_fill_color(*_HEADER_BG)
    pdf.set_text_color(*_NAVY)
    pdf.cell(42, 6.5, s(t.severity_col), border=1, fill=True)
    pdf.cell(26, 6.5, s(t.count_col), border=1, fill=True, align="C", new_x="LMARGIN", new_y="NEXT")
    for severity in _SEVERITIES:
        pdf.set_fill_color(*_SEV_FILLS[severity])
        pdf.set_text_color(*_SEV_COLORS[severity])
        pdf.set_font(font_name, style=bold_style, size=9.5)
        pdf.cell(42, 6, s(t.severity_label(severity)), border=1, fill=True)
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=9.5)
        pdf.cell(26, 6, str(counts.get(severity, 0)), border=1, align="C", new_x="LMARGIN", new_y="NEXT")

    if retest_rows:
        pdf.ln(3)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_NAVY)
        pdf.cell(0, 6.5, s(t.retest_overview_heading), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font(font_name, style=bold_style, size=9.5)
        pdf.set_fill_color(*_HEADER_BG)
        pdf.cell(75, 6.5, s(t.status_col), border=1, fill=True)
        pdf.cell(25, 6.5, s(t.count_col), border=1, fill=True, align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=9.5)
        for label, count in retest_rows:
            pdf.cell(75, 6, s(label), border=1)
            pdf.cell(25, 6, str(count), border=1, align="C", new_x="LMARGIN", new_y="NEXT")

    if errors:
        pdf.ln(3)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_ERROR_RED)
        pdf.cell(0, 6.5, s(f"{t.import_errors_heading} ({len(errors)})"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=8.5)
        for error in errors:
            for key, value in error.items():
                key_label = {"file": t.file_label, "message": t.message_label}.get(key, key)
                pdf.write_text(4.5, s(f"{key_label}: {value}"))
    if notes:
        pdf.ln(3)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_NAVY)
        pdf.cell(0, 6.5, s(f"{t.notes_heading} ({len(notes)})"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=8.5)
        for note in notes:
            pdf.write_text(4.5, s(f"- {note}"))
    if filters:
        pdf.ln(2.5)
        pdf.set_font(font_name, size=9.5)
        pdf.set_text_color(*_MUTED)
        pdf.write_text(5, s(filters))
        pdf.set_text_color(*_TEXT)
    if localized_baseline_note:
        pdf.ln(2.5)
        pdf.set_font(font_name, size=9.5)
        pdf.write_text(5, s(f"{t.retest_comparison_label}: {localized_baseline_note}"))
    if resolved_grouped:
        pdf.ln(3)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_NAVY)
        pdf.write_text(6.5, s(f"{t.resolved_heading}: {len(resolved_grouped)}"))
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=9)
        for item in resolved_grouped:
            ctx = _res_ctx(item)
            line = f"- {item.title} ({t.severity_label(item.severity)})" + (f" | {ctx}" if ctx else "")
            pdf.write_text(4.8, s(line))
    if triaged:
        pdf.ln(3)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_NAVY)
        pdf.write_text(6.5, s(f"{t.triaged_heading}: {len(triaged)}"))
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, size=9)
        for item in triaged:
            if item.triage:
                ctx = _res_ctx(item)
                line = (
                    f"- {item.title} ({t.severity_label(item.severity)}, {t.triage_label(item.triage.status)})"
                    + (f" | {ctx}" if ctx else "")
                )
                pdf.write_text(4.8, s(f"{line}\n{t.reason_label}: {item.triage.reason}"))

    sorted_findings = sorted(findings, key=lambda f: _SEVERITIES.index(f.severity))
    links = [pdf.add_link() for _ in sorted_findings]
    if sorted_findings:
        pdf.ln(3.5)
        pdf.set_font(font_name, style=bold_style, size=10.5)
        pdf.set_text_color(*_NAVY)
        pdf.cell(0, 6.5, s(t.findings_overview_heading), new_x="LMARGIN", new_y="NEXT")
        for finding, link_id in zip(sorted_findings, links, strict=True):
            pdf.set_fill_color(*_SEV_FILLS[finding.severity])
            pdf.set_text_color(*_SEV_COLORS[finding.severity])
            pdf.set_font(font_name, style=bold_style, size=8.5)
            pdf.cell(22, 5.2, s(f"[{t.severity_label(finding.severity)}]"), border=0, fill=True, link=link_id)
            pdf.set_text_color(*_NAVY)
            pdf.set_font(font_name, size=8.5)
            full_title = " ".join(s(finding.title).split())
            truncated = len(full_title) > 250
            clean_title = full_title[:250]
            max_title_w = pdf.epw - 22 - 2 * pdf.c_margin - 1
            if truncated or pdf.get_string_width(clean_title) > max_title_w:
                while clean_title and pdf.get_string_width(clean_title + "...") > max_title_w:
                    clean_title = clean_title[:-1]
                clean_title = clean_title.rstrip() + "..."
            pdf.cell(0, 5.2, clean_title, link=link_id, align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_TEXT)

        pdf.add_page()
        pdf.start_section(t.findings_heading, level=0)

    first_on_page = True
    for finding, link_id in zip(sorted_findings, links, strict=True):
        if not first_on_page:
            if pdf.get_y() > pdf.h - 65:
                pdf.add_page()
            else:
                pdf.ln(3)
                pdf.set_draw_color(*_BORDER)
                pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
                pdf.ln(4)
        first_on_page = False

        header_page = pdf.page_no()
        header_y = pdf.get_y()
        pdf.set_link(link_id, y=header_y, page=header_page)
        bookmark = f"[{t.severity_label(finding.severity)}] {' '.join(s(finding.title).split())[:80]}"
        pdf.start_section(bookmark, level=1)

        pdf.set_fill_color(*_SEV_FILLS[finding.severity])
        pdf.set_text_color(*_TEXT)
        pdf.set_font(font_name, style=bold_style, size=12.5)
        pdf.set_x(pdf.l_margin + 3)
        pdf.multi_cell(pdf.epw - 3, 6.8, s(finding.title), fill=True, align="L", new_x="LMARGIN", new_y="NEXT")
        end_y = pdf.get_y()
        if pdf.page_no() == header_page and end_y > header_y:
            pdf.set_fill_color(*_SEV_COLORS[finding.severity])
            pdf.rect(pdf.l_margin, header_y, 2.5, end_y - header_y, style="F")

        pdf.set_font(font_name, size=9.5)
        pdf.set_text_color(*_MUTED)
        status_part = f" | {t.status_label}: {t.status_value(finding.status)}" if finding.status else ""
        pdf.write_text(5.5, s(f"{t.severity_label(finding.severity)} | {finding.source_tool}{status_part}"))
        pdf.set_text_color(*_TEXT)
        pdf.ln(1)

        pdf.set_font(font_name, size=9.5)
        pdf.write_text(5, s(finding.description))
        if finding.hosts:
            pdf.write_text(5, s(f"{t.hosts_heading}: " + ", ".join(host_label(host) or "unknown" for host in finding.hosts)))
        places = finding.affected()
        if places:
            pdf.write_text(5, s(f"{t.affected_label}:\n" + "\n".join(places)))
        if finding.remediation:
            pdf.write_text(5, s(f"{t.remediation_heading}: " + finding.remediation))
        if finding.cvss_score is not None or finding.cvss_vector:
            cvss_parts = []
            if finding.cvss_score is not None:
                cvss_parts.append(str(finding.cvss_score))
            if finding.cvss_vector:
                cvss_parts.append(f"({finding.cvss_vector})" if finding.cvss_score is not None else finding.cvss_vector)
            if finding.cvss_merge_conflict:
                cvss_parts.append(f"[CVSS {t.cvss_conflict_note}]" if language != "en" else "[CVSS conflict across merged sources]")
            pdf.write_text(5, s("CVSS: " + " ".join(cvss_parts)))
        if finding.port:
            pdf.write_text(5, s(f"{t.port_label}: " + finding.port))
        if finding.identifiers:
            pdf.write_text(5, s(f"{t.identifiers_label}: " + ", ".join(finding.identifiers)))
        if finding.references:
            pdf.write_text(5, s(f"{t.references_heading}: " + ", ".join(finding.references)))
        if finding.tags:
            pdf.write_text(5, s(f"{t.tags_label}: " + ", ".join(finding.tags)))

        seen_alt_desc: set[str] = {finding.description} if finding.description else set()
        seen_alt_rem: set[str] = {finding.remediation} if finding.remediation else set()
        for source in finding.sources:
            src_parts = [f"{t.reported_by_heading}: {source.source_tool}", source.title, t.severity_label(source.severity)]
            if source.cvss_score is not None:
                src_parts.append(f"CVSS {source.cvss_score}" + (f" ({source.cvss_vector})" if source.cvss_vector else ""))
            elif source.cvss_vector:
                src_parts.append(f"CVSS {source.cvss_vector}")
            if source.hosts:
                host_names = [label for h in source.hosts if (label := host_label(h))]
                if host_names:
                    src_parts.append(f"{t.hosts_heading}: " + ", ".join(dict.fromkeys(host_names)))
            pdf.write_text(4.8, s(" | ".join(src_parts)))
            # Merged results can differ here, for example in the package or the data flow.
            if source.description and source.description not in seen_alt_desc:
                seen_alt_desc.add(source.description)
                pdf.write_text(4.8, s(f"{t.description_heading}: {source.description}"))
            if source.remediation and source.remediation not in seen_alt_rem:
                seen_alt_rem.add(source.remediation)
                pdf.write_text(4.8, s(f"{t.remediation_heading}: {source.remediation}"))
        merge_lines = finding.merge_lines(language)
        if merge_lines:
            pdf.set_font(font_name, size=8.5)
            pdf.set_text_color(*_MUTED)
            pdf.write_text(4.5, s(f"{t.merge_explanation_heading}:\n" + "\n".join(merge_lines)))
            pdf.set_text_color(*_TEXT)
            pdf.set_font(font_name, size=9.5)
        for evidence in finding.evidence:
            pdf.ln(1)
            pdf.set_font(font_name, size=8.5)
            pdf.set_fill_color(*_LIGHT_BG)
            pdf.set_draw_color(*_BORDER)
            pdf.write_text(
                4.5,
                s(f"{t.evidence_heading} ({evidence.type}; {finding.evidence_origin(evidence, language)}): {evidence_text(evidence, language=language)}"),
                border=1,
                fill=True,
            )
        pdf.set_font(font_name, size=9.5)

    return publish_file(target, pdf.output, replace)


def _safe(value: object, is_unicode: bool = True) -> str:
    text = ("" if value is None else str(value)).replace("\r\n", "\n").replace("\r", "\n").expandtabs(4)
    text = "".join(c for c in text if c == "\n" or unicodedata.category(c) != "Cc")
    if not is_unicode:
        return text.encode("latin-1", "replace").decode("latin-1")
    return text


def _unicode_font_path() -> Path | None:
    candidates = (
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/segoeui.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/freefont/FreeSans.ttf"),
        Path("/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf"),
        Path("/Library/Fonts/Arial.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _bold_font_path(regular_path: Path) -> Path | None:
    pairs = {
        "arial.ttf": "arialbd.ttf",
        "segoeui.ttf": "segoeuib.ttf",
        "DejaVuSans.ttf": "DejaVuSans-Bold.ttf",
        "FreeSans.ttf": "FreeSansBold.ttf",
        "LiberationSans-Regular.ttf": "LiberationSans-Bold.ttf",
        "Arial.ttf": "Arial Bold.ttf",
    }
    bold_name = pairs.get(regular_path.name)
    if not bold_name:
        return None
    candidate = regular_path.with_name(bold_name)
    return candidate if candidate.is_file() else None
