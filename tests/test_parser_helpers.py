"""Literal-value checks of the shared parser helpers and of the OS merge of deduplicated hosts."""
import pytest

from scanfuse.models import Finding, Host
from scanfuse.parsers.base import cwe_ids_from_text, html_to_text, path_to_uri, positive_int
from scanfuse.utils import deduplicate_findings


@pytest.mark.parametrize(("path", "uri"), [
    ("C:\\Users\\dev\\app.py", "file:///C:/Users/dev/app.py"),
    ("c:/src/my app.py", "file:///c:/src/my%20app.py"),
    ("\\\\server\\share\\a b.py", "file://server/share/a%20b.py"),
    ("/home/dev/a#b.py", "file:///home/dev/a%23b.py"),
    ("src/a b/c.py", "src/a%20b/c.py"),
    ("  src/x.py  ", "src/x.py"),
    ("   ", None),
])
def test_path_to_uri(path, uri):
    assert path_to_uri(path) == uri


@pytest.mark.parametrize(("value", "expected"), [
    (1, 1), (2, 2), (0, None), (-3, None), (True, None), (1.0, None), ("1", None), (None, None),
])
def test_positive_int(value, expected):
    assert positive_int(value) == expected


def test_cwe_ids_from_text_keeps_cwe_1_and_drops_cwe_0_and_duplicates():
    assert cwe_ids_from_text("CWE-1 and CWE-0", "cwe 79, CWE-079", None) == ["CWE-1", "CWE-79"]
    assert cwe_ids_from_text(None) == []


@pytest.mark.parametrize(("raw", "text"), [
    (None, ""),
    ("  plain  ", "plain"),
    ("Tom &amp; Jerry", "Tom & Jerry"),
    ("a<br>b", "a\nb"),
    ("<BR>x", "x"),
    ("<ul><li>one</li><li>two</li></ul>", "- one\n\n- two"),
    ("<table><tr><td>a</td><td>b</td></tr></table>", "a  b"),
    ("<th>h</th>|", "h |"),
    ("|<th>h</th>|", "| h |"),
    ("<p>one</p><p>two</p>", "one\n\ntwo"),
    ("a&nbsp;b", "a b"),
    ("a   <br>b", "a\nb"),
    ("<div>a</div><div></div><div></div><div>b</div>", "a\n\nb"),
    ("x<script>alert(1)</script>y", "xy"),
    ("x<style>p{}</style>y<script>z</script>w", "xyw"),
    ("<SCRIPT>bad()</SCRIPT>after", "after"),
    ("</td>x</th>", "x"),
    ("a</script>b", "ab"),
    ("<span>a</span><em>b</em>", "ab"),
])
def test_html_to_text(raw, text):
    assert html_to_text(raw) == text


def test_html_to_text_end_tag_of_a_block_adds_a_line_break():
    assert html_to_text("one</p>two") == "one\ntwo"
    assert html_to_text("one</li>two") == "one\ntwo"
    assert html_to_text("one</b>two") == "onetwo"


def _host_finding(os_name):
    return Finding(title="Open Port: 22/tcp (ssh)", severity="Info", description="d", source_tool="nmap",
                   port="22/tcp", hosts=[Host(ip="10.0.0.1", os=os_name)])


def test_merged_host_keeps_each_os_guess_once():
    merged, = deduplicate_findings([
        _host_finding("Windows 10 (90%)"), _host_finding("Linux 5.4 (95%)"),
        _host_finding("Windows 10 (90%)"), _host_finding(None),
    ])
    assert [h.os for h in merged.hosts] == ["Windows 10 (90%) / Linux 5.4 (95%)"]


def test_merged_host_does_not_repeat_an_os_list_it_already_has():
    merged, = deduplicate_findings([_host_finding("A / B"), _host_finding("A / B"), _host_finding("B")])
    assert [h.os for h in merged.hosts] == ["A / B"]
