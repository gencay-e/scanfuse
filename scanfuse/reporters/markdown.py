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
    text = re.sub(r"^(\s*)(#+)", r"\1\\\2", text, flags=re.MULTILINE)
    text = re.sub(r"^(\s*)([+\-])(?=\s|$)", r"\1\\\2", text, flags=re.MULTILINE)
    text = re.sub(r"^(\s*)(\d+)([.)])(?=\s|$)", r"\1\2\\\3", text, flags=re.MULTILINE)
    text = re.sub(r"^(\s*)(=+|-{2,})\s*$", r"\1\\\2", text, flags=re.MULTILINE)
    return text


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


def md_text(value: object) -> str:
    """For longer scanner text (description, remediation): raw HTML is escaped, Markdown
    formatting such as emphasis, code and links is kept, but the text cannot start a heading,
    so it cannot fake a section of the report."""
    text = _unify_line_breaks("" if value is None else str(value))
    # Split text by fenced code blocks (```...```) to preserve code indentation.
    fence = re.compile(r"^(?P<fence>`{3,}|~{3,})(?![`~])[^\n]*\n[\s\S]*?^(?P=fence)[ \t]*$", re.MULTILINE)
    parts: list[tuple[str, bool]] = []
    offset = 0
    for match in fence.finditer(text):
        parts.extend(((text[offset:match.start()], False), (match.group(), True)))
        offset = match.end()
    parts.append((text[offset:], False))
    result = []
    for part, is_code in parts:
        if is_code:
            # Inside fenced code block: preserve indentation
            result.append(part)
        else:
            # Outside code blocks: strip leading blanks so indented lines don't become 4-space code blocks
            p = re.sub(r"^[ \t]+", "", html.escape(part, quote=False), flags=re.MULTILINE)
            p = _separate_lists(p)
            p = re.sub(r"^(\s*)(#+)", r"\1\\\2", p, flags=re.MULTILINE)
            p = re.sub(r"^(\s*)(=+|-{2,})\s*$", r"\1\\\2", p, flags=re.MULTILINE)
            result.append(p)
    return "".join(result)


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
                    baseline_comparison: dict[str, Any] | None,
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
        for finding in findings:
            finding.slug = unique_slug(finding.title, slugs_seen)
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
            baseline_comparison=baseline_comparison,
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
