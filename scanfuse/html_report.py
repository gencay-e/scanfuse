"""Render untrusted report Markdown as restricted HTML: fragments and the report.html page."""

import base64
import hashlib
import html
import re

import markdown
import nh3

from scanfuse.config import ReportInfo
from scanfuse.i18n import ReportStrings, get_strings
from scanfuse.models import SEVERITY_RANK, Finding, host_label
from scanfuse.reporters.markdown import incomplete_detail

REPORT_TAGS = {
    "a", "b", "blockquote", "br", "code", "del", "div", "em",
    "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "li", "ol",
    "p", "pre", "s", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul",
}
_FLAT_MD_LINK = re.compile(r"^([a-z0-9-]+)\.md(?:#.*)?$")


def render_report_fragment(content: str, finding_slugs: set[str] | None = None) -> str:
    def _rewrite_internal_md_link(tag: str, attribute: str, value: str) -> str:
        if tag == "a" and attribute == "href":
            match = _FLAT_MD_LINK.match(value)
            if match:
                slug = match.group(1)
                if finding_slugs is None or slug in finding_slugs:
                    return f"#{slug}"
        return value

    try:
        rendered = markdown.markdown(content, extensions=["tables", "fenced_code", "sane_lists"])
    except RecursionError:
        # Lists nested hundreds of times: show the Markdown source instead of no report.
        rendered = f"<pre>{html.escape(content, quote=False)}</pre>"
    cleaned = nh3.clean(
        rendered,
        tags=REPORT_TAGS,
        attributes={"a": {"href", "title"}, "ol": {"start"}},
        attribute_filter=_rewrite_internal_md_link,
        url_schemes={"http", "https", "mailto"},
    )
    # `md_text` escapes `<script>` and Markdown escapes the `&` again inside inline code. One level
    # is enough; code blocks were not escaped before.
    return re.sub(r"(?<!<pre>)<code>[^<]*</code>",
                  lambda code: re.sub(r"&amp;(lt|gt|amp);", r"&\1;", code[0]), cleaned)


# The HTML report has exactly one inline style and one inline script. The Content-Security-Policy
# allows only these two, by their SHA-256 hashes, and nothing from other sources; report text
# cannot add markup that runs or loads anything.
_REPORT_STYLE = """
:root { --fg: #24292f; --bg: #ffffff; --muted-bg: #f6f8fa; --border: #d0d7de; --head-bg: #eaeef2; --link: #0969da; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) { --fg: #e6edf3; --bg: #0d1117; --muted-bg: #161b22; --border: #30363d; --head-bg: #21262d; --link: #4493f8; }
}
:root[data-theme="dark"] { --fg: #e6edf3; --bg: #0d1117; --muted-bg: #161b22; --border: #30363d; --head-bg: #21262d; --link: #4493f8; color-scheme: dark; }
:root[data-theme="light"] { color-scheme: light; }
@media print {
  :root { --fg: #24292f !important; --bg: #ffffff !important; --muted-bg: #f6f8fa !important; --border: #d0d7de !important; --head-bg: #eaeef2 !important; --link: #0969da !important; color-scheme: light !important; }
  /* With an active filter, the number of findings shown stays on paper. */
  .filter-bar { margin: 0 !important; padding: 0 !important; border: 0 !important; background: none !important; }
  .filter-bar > :not(#filterCount), #filterCount:empty { display: none !important; }
  /* Paper does not scroll. */
  pre { white-space: pre-wrap !important; overflow: visible !important; }
}
body { font-family: system-ui, sans-serif; margin: 40px auto; max-width: 900px; padding: 0 12px; line-height: 1.6; color: var(--fg); background: var(--bg); overflow-wrap: anywhere; }
a { color: var(--link); }
table { border-collapse: collapse; width: 100%; margin: 20px 0; }
th, td { border: 1px solid var(--border); padding: 8px; text-align: left; }
th { background-color: var(--head-bg); }
pre { background: var(--muted-bg); padding: 15px; overflow-x: auto; border: 1px solid var(--border); }
code { background: var(--muted-bg); }
hr { margin: 40px 0; border: 0; border-top: 2px solid var(--border); }
.filter-bar { padding: 15px; background: var(--muted-bg); border: 1px solid var(--border); margin-bottom: 20px; border-radius: 4px; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.incomplete-banner { padding: 12px 15px; margin-bottom: 20px; border: 2px solid #cf222e; border-radius: 4px; background: var(--muted-bg); }
.filter-bar input, .filter-bar select { padding: 8px; border: 1px solid var(--border); border-radius: 4px; background: var(--bg); color: var(--fg); }
.logo { max-width: 240px; max-height: 120px; }
.filter-bar input { width: 20rem; max-width: 100%; box-sizing: border-box; }
/* The severity colors of the PDF. White text on them has a contrast of at least 4.5:1. */
.sev { display: inline-block; min-width: 4.5em; padding: 0 0.5em; border-radius: 4px; color: #ffffff; font-size: 0.85em; font-weight: 600; text-align: center; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.finding-block > h1:first-of-type { padding-left: 0.4em; border-left: 0.2em solid; }
.sev-critical { background: #b91c1c; } [data-severity="Critical"] > h1:first-of-type { border-color: #b91c1c; }
.sev-high { background: #c2410c; } [data-severity="High"] > h1:first-of-type { border-color: #c2410c; }
.sev-medium { background: #a16207; } [data-severity="Medium"] > h1:first-of-type { border-color: #a16207; }
.sev-low { background: #1d4ed8; } [data-severity="Low"] > h1:first-of-type { border-color: #1d4ed8; }
.sev-info { background: #475569; } [data-severity="Info"] > h1:first-of-type { border-color: #475569; }
"""

_REPORT_SCRIPT = """
const themeSelector = document.getElementById('reportTheme');
const themeKey = 'scanfuse.report.theme';
function applyTheme(value) {
  if (value === 'light' || value === 'dark') document.documentElement.dataset.theme = value;
  else delete document.documentElement.dataset.theme;
}
try {
  const savedTheme = localStorage.getItem(themeKey);
  if (savedTheme === 'light' || savedTheme === 'dark') themeSelector.value = savedTheme;
} catch (_) { /* Storage may be unavailable for local files. */ }
applyTheme(themeSelector.value);
themeSelector.addEventListener('change', () => {
  applyTheme(themeSelector.value);
  try {
    if (themeSelector.value === 'system') localStorage.removeItem(themeKey);
    else localStorage.setItem(themeKey, themeSelector.value);
  } catch (_) { /* The selection still works for this report. */ }
});
document.getElementById('searchTitle').addEventListener('input', filterFindings);
document.getElementById('filterSeverity').addEventListener('change', filterFindings);
// The entries of the findings overview by the finding they link to. The script runs before the
// report is parsed, so they are collected later.
const overview = new Map();
document.addEventListener('DOMContentLoaded', () => {
  const ids = new Set([...document.querySelectorAll('.finding-block')].map(el => el.id));
  document.querySelectorAll('li > a[href^="#"]').forEach(link => {
    const id = link.getAttribute('href').slice(1);
    if (ids.has(id) && !overview.has(id)) overview.set(id, link.closest('li'));
  });
});
// "Back" can restore the fields without an event.
window.addEventListener('pageshow', filterFindings);
function filterFindings() {
  const search = document.getElementById('searchTitle').value.toLowerCase();
  const sev = document.getElementById('filterSeverity').value;
  const blocks = document.querySelectorAll('.finding-block');
  let shown = 0;
  blocks.forEach(el => {
    const titleMatch = el.getAttribute('data-title').includes(search);
    const sevMatch = sev === 'All' || el.getAttribute('data-severity') === sev;
    const visible = titleMatch && sevMatch;
    if (visible) shown += 1;
    el.style.display = visible ? 'block' : 'none';
    const entry = overview.get(el.id);
    if (entry) entry.style.display = visible ? '' : 'none';
  });
  const countEl = document.getElementById('filterCount');
  const countTpl = countEl.dataset.countTemplate || '{shown} of {total} findings';
  countEl.textContent =
    (search || sev !== 'All') ? countTpl.replace('{shown}', shown).replace('{total}', blocks.length) : '';
}
"""


def _csp_hash(inline: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(inline.encode("utf-8")).digest()).decode("ascii") + "'"


REPORT_CSP = (
    f"default-src 'none'; script-src {_csp_hash(_REPORT_SCRIPT)}; style-src {_csp_hash(_REPORT_STYLE)}; "
    "base-uri 'none'; form-action 'none'"
)


def _color_severities(fragment: str, t: ReportStrings) -> str:
    """Turn the severity in the overview, the risk matrix and the findings into a colored label.

    Runs after the sanitizer and adds only fixed markup. Accepted and resolved findings stay plain,
    because they are not open.
    """
    labels = {html.escape(t.severity_label(name)): name.lower() for name in SEVERITY_RANK}
    names = "|".join(re.escape(label) for label in labels)
    heading = re.escape(html.escape(t.severity_col))
    pattern = (rf'(<li>)\[({names})\](?= <a href="#)|(<td>)({names})(?=</td>)'
               rf"|(<strong>{heading}</strong>: )({names})(?=</p>|,)")

    def label(match: re.Match[str]) -> str:
        before, text = (group for group in match.groups() if group is not None)
        return f'{before}<span class="sev sev-{labels[text]}">{text}</span>'

    return re.sub(pattern, label, fragment)


def render_html(index_content: str, findings: list[Finding], rendered: list[str],
                errors: list[dict[str, str]] | None = None, info: ReportInfo | None = None,
                language: str = "en") -> str:
    t = get_strings(language)
    finding_slugs = {finding.slug for finding in findings if finding.slug}
    index_html = _color_severities(render_report_fragment(index_content, finding_slugs=finding_slugs), t)
    finding_htmls = []
    for finding, content in zip(findings, rendered):
        html_c = _color_severities(render_report_fragment(content, finding_slugs=finding_slugs), t)
        clean_title = html.escape(
            " ".join([finding.title, *finding.affected(), *finding.identifiers,
                      *(host_label(h) for h in finding.hosts)]).strip().lower(), quote=True
        )
        # Add an id corresponding to the slug for the anchor links
        finding_htmls.append(f'<div id="{finding.slug}" class="finding-block" data-severity="{finding.severity}" data-title="{clean_title}"><hr>\n{html_c}</div>')

    html_body = index_html + "\n" + "\n".join(finding_htmls)

    out = f"<!DOCTYPE html>\n<html lang='{t.lang}'>\n<head>\n<meta charset='utf-8'>\n"
    out += f'<meta http-equiv="Content-Security-Policy" content="{REPORT_CSP}{"; img-src data:" if info and info.logo else ""}">\n'
    out += "<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
    out += "<meta name='color-scheme' content='light dark'>\n"
    out += f"<title>{html.escape(info.title if info and info.title else t.report_title_default)}</title>\n"
    # The report stays usable without JavaScript and follows the system by default.
    out += f"<style>{_REPORT_STYLE}</style>\n</head>\n<body>\n"
    if errors:
        out += (f'<div class="incomplete-banner" role="alert"><strong>{t.incomplete_warning}</strong> '
                f'{html.escape(incomplete_detail(errors, t.see_import_status_below, language=language))}</div>\n')

    # Inject Filter Bar
    out += (
        '\n<div class="filter-bar">\n'
        f'  <input type="text" id="searchTitle" placeholder="{html.escape(t.html_search_placeholder, quote=True)}" '
        f'aria-label="{html.escape(t.html_search_aria, quote=True)}">\n'
        f'  <select id="filterSeverity" aria-label="{html.escape(t.html_severity_aria, quote=True)}">\n'
        f'    <option value="All">{html.escape(t.html_all_severities)}</option>\n'
        f'    <option value="Critical">{html.escape(t.severity_label("Critical"))}</option>\n'
        f'    <option value="High">{html.escape(t.severity_label("High"))}</option>\n'
        f'    <option value="Medium">{html.escape(t.severity_label("Medium"))}</option>\n'
        f'    <option value="Low">{html.escape(t.severity_label("Low"))}</option>\n'
        f'    <option value="Info">{html.escape(t.severity_label("Info"))}</option>\n'
        '  </select>\n'
        f'  <span id="filterCount" role="status" data-count-template="{html.escape(t.html_count_template, quote=True)}"></span>\n'
        f'  <label for="reportTheme">{html.escape(t.html_theme_label)}</label>\n'
        '  <select id="reportTheme">\n'
        f'    <option value="system">{html.escape(t.html_theme_system)}</option>\n'
        f'    <option value="light">{html.escape(t.html_theme_light)}</option>\n'
        f'    <option value="dark">{html.escape(t.html_theme_dark)}</option>\n'
        '  </select>\n'
        '</div>\n'
    )
    out += f"<script>{_REPORT_SCRIPT}</script>\n"
    if info and info.logo:
        out += f'<img class="logo" alt="Logo" src="data:image/{info.logo_type};base64,{base64.b64encode(info.logo).decode("ascii")}">\n'
    out += html_body
    out += "\n</body>\n</html>"
    return out
