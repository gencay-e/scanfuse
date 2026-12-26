"""Markdown export: one file per finding and index.md, rendered with Jinja2 templates."""

import html
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jinja2 import ChoiceLoader, Environment, FileSystemLoader

from scanfuse.models import SEVERITY_RANK, Finding
from scanfuse.publish import publish
from scanfuse.utils import unique_slug

_MD_SPECIAL = re.compile(r"([\\`*_\[\]])")


# Every character that str.splitlines() and Markdown renderers (a lone CR) treat as a line break.
_LINE_BREAKS = re.compile(r"\r\n|[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def _unify_line_breaks(text: str) -> str:
    """Turn every kind of line break into '\\n', so that the line-start rules below see them."""
    return _LINE_BREAKS.sub("\n", text)


def md_escape(value: object) -> str:
    """Make untrusted text safe for Markdown: it shows as plain text and cannot add HTML,
    links, headings, lists or emphasis."""
    text = _unify_line_breaks("" if value is None else str(value))
    text = html.escape(text, quote=False)
    text = _MD_SPECIAL.sub(r"\\\1", text)
    text = re.sub(r"^([^\S\n]*)(#+)", r"\1\\\2", text, flags=re.MULTILINE)
    text = re.sub(r"^([^\S\n]*)([+\-])(?=\s|$)", r"\1\\\2", text, flags=re.MULTILINE)
    text = re.sub(r"^([^\S\n]*)(\d+)([.)])(?=\s|$)", r"\1\2\\\3", text, flags=re.MULTILINE)
    text = re.sub(r"^([^\S\n]*)(-{2,})[^\S\n]*$", r"\1\\\2", text, flags=re.MULTILINE)
    text = re.sub(r"^([^\S\n]*)=(=*)[^\S\n]*$", r"\1&#61;\2", text, flags=re.MULTILINE)
    return _no_tilde_fence(text)


def _no_tilde_fence(text: str) -> str:
    """Write the first of three or more tildes as an entity, so that they start no code block."""
    return re.sub(r"(?<!~)~(?=~~)", "&#126;", text)


_LIST_ITEM = re.compile(r"(?:[*+-]|\d+[.)])\s")


def _separate_lists(text: str) -> str:
    """Put a blank line before and after a list, so that Markdown does not join it with the
    paragraph above or below. Items of one list stay together."""
    out: list[str] = []
    in_list = False
    for line in text.split("\n"):
        is_item = bool(_LIST_ITEM.match(line))
        if line and is_item != in_list and out and out[-1] != "":
            out.append("")
        out.append(line)
        in_list = is_item if line else False
    return "\n".join(out)


# Longer text is shown as it is, in a code block.
_MAX_FORMATTED = 20_000

_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")


def _split_fences(text: str) -> list[tuple[str, bool]]:
    """Split text into (text, False) and (content of a fenced code block, True), by the rules of
    CommonMark. A fence that is never closed starts no block here."""
    lines = text.split("\n")
    # Closing fences by character; a block ends at the first one that is long enough.
    closing = [(i, m[1]) for i, line in enumerate(lines) if (m := _FENCE.fullmatch(line)) and not m[2].strip()]
    longest: dict[str, list[tuple[int, int]]] = {"`": [], "~": []}
    for i, run in reversed(closing):
        stack = longest[run[0]]
        if not stack or len(run) > stack[-1][1]:
            stack.append((i, len(run)))
    parts: list[tuple[str, bool]] = []
    start = index = 0
    while index < len(lines):
        match = _FENCE.fullmatch(lines[index])
        if match and not (match[1][0] == "`" and "`" in match[2]):
            run = match[1]
            # Skip the search when no later fence is long enough.
            if any(i > index and length >= len(run) for i, length in longest[run[0]]):
                end = index + 1
                while not ((m := _FENCE.fullmatch(lines[end])) and m[1][0] == run[0]
                           and len(m[1]) >= len(run) and not m[2].strip()):
                    end += 1
                if index > start:
                    parts.append(("\n".join(lines[start:index]), False))
                parts.append(("\n".join(lines[index + 1:end]), True))
                start = index = end + 1
                continue
        index += 1
    if start < len(lines):
        parts.append(("\n".join(lines[start:]), False))
    return parts


def md_text(value: object) -> str:
    """For longer scanner text (description, remediation): raw HTML is escaped, Markdown
    formatting such as emphasis, code and links is kept, but the text cannot start a heading,
    so it cannot fake a section of the report. Images become plain links: opening a report
    must not load anything."""
    text = _unify_line_breaks("" if value is None else str(value))
    result = []
    parts = _split_fences(text)
    too_long = sum(len(part) for part, is_code in parts if not is_code) > _MAX_FORMATTED
    for part, is_code in parts:
        if is_code or too_long:
            # The code gets a fence of our own, which nothing inside it can close.
            fence = code_fence(part)
            result.append(f"{fence}\n{part}\n{fence}")
        else:
            # Outside code blocks: strip leading blanks so indented lines don't become 4-space code blocks
            p = re.sub(r"^[ \t]+", "", html.escape(part, quote=False), flags=re.MULTILINE)
            p = _separate_lists(p)
            p = re.sub(r"^((?:(?:[*+-]|\d+[.)])[^\S\n]+)*)(#+)", r"\1\\\2", p, flags=re.MULTILINE)
            p = re.sub(r"^(-+)[^\S\n]*$", r"\\\1", p, flags=re.MULTILINE)
            p = re.sub(r"^=(=*)[^\S\n]*$", r"&#61;\1", p, flags=re.MULTILINE)
            # Three backticks at the start of a line without a partner, also inside a list item.
            p = re.sub(r"^((?:(?:[*+-]|\d+[.)])[^\S\n]+)*)`(?=``)", r"\1&#96;", p, flags=re.MULTILINE)
            p = re.sub(r"!+\[", "[", _no_tilde_fence(p))
            # Links only to the web, by mail or inside the report, and not from a definition elsewhere.
            p = re.sub(r"\]\((?=\s*(?!https?:|mailto:)[a-z][a-z0-9+.\\-]*:)", r"]\\(", p, flags=re.IGNORECASE)
            p = re.sub(r"^\[(?=[^\]\n]*\]:)", r"\\[", p, flags=re.MULTILINE)
            # The HTML converter needs minutes for text like this, which no scanner writes.
            p = re.sub(r"`{20,}", lambda run: "&#96;" * len(run[0]), p)
            if p.count("[") > 200:
                p = re.sub(r"(?<!\\)\[", r"\\[", p)
            result.append(p)
    return "\n".join(result)


def md_reference(value: str) -> str:
    """Keep HTTP references clickable without allowing Markdown or HTML injection."""
    from urllib.parse import quote, urlsplit
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() in {"http", "https"} and parsed.netloc:
            return "<" + quote(value, safe=":/?#[]@!$&'()*+,;=%") + ">"
    except ValueError:
        pass
    return md_escape(" ".join(value.split()))


def code_fence(data: object) -> str:
    """A backtick fence that is longer than any run of backticks inside `data`."""
    longest = max((len(run) for run in re.findall(r"`+", str(data))), default=0)
    return "`" * max(3, longest + 1)

INCOMPLETE_WARNING = "WARNING: INCOMPLETE REPORT."


def incomplete_detail(errors: list[dict[str, str]], see: str) -> str:
    """What the incomplete-run banner says after the warning; `see` points to the list of problems."""
    return f"{len(errors)} input problem(s). Findings from inputs that could not be read are missing. {see}"


def incomplete_banner(errors: list[dict[str, str]], see: str) -> str:
    """A Markdown warning for the top of a page of an incomplete run, or '' for a complete run."""
    return f"> **{INCOMPLETE_WARNING}** {incomplete_detail(errors, see)}\n\n" if errors else ""


def template_env(custom_template_dir: Path | None) -> Environment:
    if hasattr(sys, '_MEIPASS'):
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_dir = Path(sys._MEIPASS) / "scanfuse"
    else:
        base_dir = Path(__file__).parent.parent

    builtin_template_dir = base_dir / "templates"

    # Support fallback to builtins if custom template is missing
    loaders: list[FileSystemLoader] = []
    if custom_template_dir and custom_template_dir.exists():
        loaders.append(FileSystemLoader(str(custom_template_dir)))
    loaders.append(FileSystemLoader(str(builtin_template_dir)))

    env = Environment(loader=ChoiceLoader(loaders), autoescape=False)
    env.filters['md'] = md_escape
    env.filters['mdtext'] = md_text
    env.filters['singleline'] = lambda value: ' '.join(str(value).split())
    env.filters['fence'] = code_fence
    env.filters['reference'] = md_reference
    return env


def export_markdown(output_dir: Path, findings: list[Finding], errors: list[dict[str, str]] | None,
                    replace: bool, *, template_dir: Path | None, resolved: list[Finding],
                    baseline_comparison: dict[str, Any] | None, filters: str = "",
                    render_html: Callable[[str, list[Finding], list[str], list[dict[str, str]] | None], str],
                    ) -> list[str]:
    """
    Export findings to markdown files using Jinja2 templates, plus index.md and report.html.
    `errors` lists inputs that could not be read; the report is then marked as incomplete.
    """
    errors = errors or []
    env = template_env(template_dir)
    finding_template = env.get_template("finding.md.j2")
    index_template = env.get_template("index.md.j2")

    def produce(staging: Path) -> list[str]:
        names: list[str] = []
        rendered_findings = []
        slugs_seen: set[str] = set()
        slug_counters: dict[str, int] = {}
        for finding in findings:
            finding.slug = unique_slug(finding.title, slugs_seen, slug_counters)
            content = finding_template.render(finding=finding)
            (staging / f"{finding.slug}.md").write_text(
                incomplete_banner(errors, "See Import status in [index.md](index.md).") + content, encoding="utf-8",
            )
            names.append(f"{finding.slug}.md")
            rendered_findings.append(content)

        by_severity = sorted(
            findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.title.casefold())
        )
        index_content = index_template.render(
            findings=findings, findings_sorted=by_severity, errors=errors,
            complete=not errors, resolved=resolved,
            baseline_comparison=baseline_comparison, filters=filters,
        ).rstrip() + "\n"
        (staging / "index.md").write_text(incomplete_banner(errors, "See Import status below.") + index_content, encoding="utf-8")
        names.append("index.md")

        # Generate standalone HTML
        try:
            html_text = render_html(index_content, findings, rendered_findings, errors)
            (staging / "report.html").write_text(html_text, encoding="utf-8")
            names.append("report.html")
        except ImportError:
            pass  # Markdown module not installed
        return names

    return publish(output_dir, "markdown", produce, replace)
