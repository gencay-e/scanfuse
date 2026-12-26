import codecs
import re
import unicodedata
from abc import ABC, abstractmethod
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, unquote

from scanfuse.models import Finding


def as_dict(value: object) -> dict[str, Any]:
    """Return `value` when it is a dict, otherwise an empty dict."""
    return value if isinstance(value, dict) else {}


def positive_int(value: object) -> int | None:
    """A line or column number: an int of at least 1, otherwise None."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else None


def path_to_uri(path: str) -> str | None:
    """A file path as a URI reference for SARIF: relative paths stay relative, absolute paths
    become file URIs, and characters that are not allowed in a URI are percent-encoded."""
    text = path.strip().replace("\\", "/")
    if not text:
        return None
    if re.match(r"^[A-Za-z]:/", text):
        return "file:///" + quote(text, safe="/:")
    if text.startswith("//"):
        return "file:" + quote(text, safe="/")
    if text.startswith("/"):
        return "file://" + quote(text, safe="/")
    return quote(text, safe="/")


def looks_like_utf16_le(raw: bytes) -> bool:
    """True when bytes without a BOM follow UTF-16-LE's NUL-in-odd-bytes pattern."""
    odd_nuls = raw[1::2].count(0)
    even_nuls = raw[0::2].count(0)
    return len(raw) >= 4 and odd_nuls > len(raw) // 4 and even_nuls * 4 < odd_nuls


def decode_scan_text(raw: bytes, complete: bool = True) -> str:
    """Text of a scanner file: UTF-16 with a byte order mark, UTF-8 with or without BOM,
    UTF-16 little endian without BOM (detected via NUL pattern or on decode fallback), otherwise
    Latin-1.

    A broken UTF-16 file with a byte order mark raises UnicodeDecodeError. With
    `complete=False` the bytes are the start of a longer file, and a character cut off at
    the end is left out instead of making the UTF-8 decoding fail.
    """
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return codecs.getincrementaldecoder("utf-16")().decode(raw, final=complete)
    if looks_like_utf16_le(raw):
        try:
            return codecs.getincrementaldecoder("utf-16-le")().decode(raw, final=complete)
        except UnicodeDecodeError:
            pass
    try:
        return codecs.getincrementaldecoder("utf-8-sig")().decode(raw, final=complete)
    except UnicodeDecodeError:
        if b"\x00" in raw:
            try:
                return codecs.getincrementaldecoder("utf-16-le")().decode(raw, final=complete)
            except UnicodeDecodeError:
                pass
        return raw.decode("latin-1")


class PartialImportError(ValueError):
    """Input contains usable findings and errors that must be reported."""

    def __init__(self, message: str, findings: list[Finding]) -> None:
        super().__init__(message)
        self.findings = findings


_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CWE_TEXT = re.compile(r"\bCWE[-\s#:]*(\d{1,5})\b", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s<>\"'\\]+", re.IGNORECASE)


class _TextExtractor(HTMLParser):
    """Turns the small HTML subset that scanners put into text fields into plain text."""

    _BLOCK = {"p", "div", "ul", "ol", "table", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "br":
            self.parts.append("\n")
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag in ("td", "th"):
            self.parts.append(" ")
        elif tag in self._BLOCK:
            self.parts.append("\n\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag in ("td", "th"):
            self.parts.append(" ")
        elif tag in self._BLOCK or tag == "li":
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def html_to_text(value: object) -> str:
    """Plain text from a field that may contain HTML tags or HTML entities.

    Line breaks and list items are kept. Scripts are dropped. Text without markup is returned
    with entities decoded and surrounding space removed.
    """
    text = "" if value is None else str(value)
    if "<" not in text and "&" not in text:
        return text.strip()
    parser = _TextExtractor()
    parser.feed(text)
    parser.close()
    result = "".join(parser.parts).replace("\xa0", " ")
    result = "\n".join(line.rstrip(" \t") for line in result.split("\n"))
    result = re.sub(r"\n{3,}", "\n\n", result)
    return result.strip()


def _trim_url(url: str) -> str:
    """Without what follows an address in a sentence or in Markdown: `(https://a.test/x).` and
    `[https://a.test/x](https://a.test/x)`. Brackets that belong together stay."""
    opened: list[str] = []
    for position, char in enumerate(url):
        if char in "([{":
            opened.append(char)
        elif char in ")]}":
            if not opened or opened.pop() + char not in ("()", "[]", "{}"):
                url = url[:position]
                break
    return url.rstrip(".,;:|*")


def extract_urls(*values: object, in_text: bool = True) -> list[str]:
    """http(s) URLs found in strings, HTML or lists of them, without duplicates. With `in_text`,
    what belongs to the text around an address is cut off."""
    found: list[str] = []
    items: list[object] = []
    for value in values:
        items.extend(value if isinstance(value, (list, tuple)) else [value])
    for item in items:
        text = str(item or "")
        for match in _URL.findall(text):
            url = _trim_url(match) if in_text else match
            if url and url not in found:
                found.append(url)
    return found


def cwe_ids_from_text(*values: object) -> list[str]:
    """CWE ids named in free text, as 'CWE-79'."""
    found: list[str] = []
    for value in values:
        for number in _CWE_TEXT.findall(str(value or "")):
            cwe = f"CWE-{int(number)}"
            if int(number) > 0 and cwe not in found:
                found.append(cwe)
    return found


def clean_ids(*values: object) -> list[str]:
    """Return unique, non-empty identifier strings in the order given."""
    result: list[str] = []
    for value in values:
        if isinstance(value, (list, tuple)):
            items = list(value)
        else:
            items = [value]
        for item in items:
            if item is None:
                continue
            text = str(item).strip()
            if text and text not in result:
                result.append(text)
    return result


def cve_ids(value: object) -> list[str]:
    """Extract CVE ids from a string or list of strings."""
    found: list[str] = []
    items = value if isinstance(value, (list, tuple)) else [value]
    for item in items:
        for match in _CVE.findall(str(item or "")):
            cve = match.upper()
            if cve not in found:
                found.append(cve)
    return found


def cwe_id(value: object) -> str | None:
    """Return 'CWE-<n>' for a numeric or 'CWE-n' value, otherwise None."""
    text = str(value or "").strip().upper().removeprefix("CWE-")
    return f"CWE-{text}" if text.isdigit() and int(text) > 0 else None


def clean_text(value: object) -> str:
    """One line of text from a scan file or file name for messages: without terminal control
    characters and without invalid Unicode (lone surrogates), which cannot be written."""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    return "".join(c if c in "\n\t" or unicodedata.category(c) != "Cc" else "?" for c in text)


class BaseParser(ABC):
    """
    Abstract base class for all scanfuse parsers.
    """

    # Hints for the user that are no import error.
    notes: tuple[str, ...] = ()
    # Names of the tools that wrote a SARIF file.
    tools: tuple[str, ...] = ()

    @abstractmethod
    def parse(self, file_path: str) -> list[Finding]:
        """
        Parse the given file and return a list of Finding objects.
        Must handle malformed files gracefully and raise ValueError if the format is fundamentally wrong.
        """


def package_name(name: str, purl: object) -> str:
    """The name of a package as every scanner should write it. The package URL settles two cases:
    Java (Trivy writes `group:artifact`, Grype only `artifact`) and Python (`My_Pkg`, `my-pkg`)."""
    text = unquote(purl).split("?")[0].split("#")[0] if isinstance(purl, str) else ""
    path = text.rpartition("@")[0] or text
    if path.startswith("pkg:maven/"):
        return ":".join(part for part in path.removeprefix("pkg:maven/").rsplit("/", 1) if part) or name
    if path.startswith("pkg:pypi/"):
        return re.sub(r"[-_.]+", "-", name).lower()
    return name
