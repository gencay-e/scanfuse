"""Hostile and odd input for all parsers, checked through the CLI against literal expectations.

What each format accepts (byte level):

* JSON formats (Nuclei JSON/JSONL, Trivy, SARIF, Semgrep, Grype, testssl.sh): UTF-8 with or
  without BOM and any line endings. UTF-16, bytes that are not UTF-8 and raw control characters
  such as NUL are input errors (exit code 1). NaN and Infinity are read as JSON numbers but never
  become a CVSS score; with duplicate keys the last value wins.
* XML formats (Nmap, Nessus, Burp, ZAP): what the XML parser accepts: UTF-8 with or without BOM,
  UTF-16 with BOM unless the XML declaration names another encoding, any line endings. Entity
  declarations are refused, external DTDs are not loaded.
* Nikto (JSON, XML, CSV): UTF-8 with or without BOM, UTF-16 with BOM, otherwise Latin-1. A NUL in
  CSV is kept as text; in JSON or XML it is an input error.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from scan_inputs import SUFFIX, Issue, Record, ScanFile, Target, render
from typer.testing import CliRunner

from scanfuse.cli import app

TARGET = Target(ip="192.0.2.7", hostname="probe.example", flag=True)
RECORD = Record(issue=Issue(ident=4242, title="Probe finding", severity="High", cve="CVE-2024-4242", cvss=7.5),
                target=TARGET, port=8443, word="probe", line=5, column=2, method="GET", variant=True)

# name: (format, style, title of the one finding). Titles follow from the input: Nmap names the
# open port and service, Grype the CVE and package, testssl.sh the check id.
DOCS = {
    "nmap": ("nmap", 0, "Open Port: 8443/tcp (svc4242 (Probe finding 1.5))"),
    "nessus": ("nessus", 0, "Probe finding"),
    "burp": ("burp", 0, "Probe finding"),
    "zap": ("zap", 0, "Probe finding"),
    "nikto-xml": ("nikto", 1, "Probe finding"),
    "nuclei": ("nuclei", 0, "Probe finding"),
    "trivy": ("trivy", 0, "Probe finding"),
    "sarif": ("sarif", 0, "Probe finding"),
    "semgrep": ("semgrep", 0, "Probe finding"),
    "grype": ("grype", 0, "CVE-2024-4242 in pkg-probe"),
    "nikto-json": ("nikto", 0, "Probe finding"),
    "nikto-csv": ("nikto", 2, "Probe finding"),
    "testssl": ("testssl", 0, "check_4242"),
}
XML_DOCS = ["nmap", "nessus", "burp", "zap", "nikto-xml"]
JSON_DOCS = ["nuclei", "trivy", "sarif", "semgrep", "grype", "nikto-json", "testssl"]
ROOTS = {"nmap": "nmaprun", "nessus": "NessusClientData_v2", "burp": "issues", "zap": "OWASPZAPReport",
         "nikto-xml": "niktoscan"}
FORBIDDEN = "the XML uses entity or DTD declarations, which scanfuse does not process for safety"
MARKER = "LOCAL-FILE-MARKER-5f1c0d"

runner = CliRunner()


def source(name: str) -> str:
    fmt, style, _ = DOCS[name]
    return render(ScanFile(fmt, style, TARGET, (RECORD,)))


def write(tmp_path: Path, name: str, data: str | bytes) -> Path:
    path = tmp_path / f"{name}{SUFFIX[DOCS[name][0]]}"
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


def run(tmp_path: Path, *args: str) -> tuple[int, str]:
    """Exit code and output (with Rich's line wrapping undone) of one CLI run inside tmp_path."""
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        result = runner.invoke(app, list(args))
    finally:
        os.chdir(cwd)
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    assert "Traceback" not in result.stdout
    return result.exit_code, " ".join(result.stdout.split())


def titles(out: Path) -> list[str]:
    return [f["title"] for f in json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]]


def with_doctype(name: str, internal_subset: str = "", system: str = "") -> str:
    """The document with a DOCTYPE after its XML declaration."""
    doc = source(name)
    doctype = f"<!DOCTYPE {ROOTS[name]}" + (f' SYSTEM "{system}"' if system else "")
    doctype += f" [{internal_subset}]>" if internal_subset else ">"
    if doc.startswith("<?xml"):
        end = doc.index("?>") + 2
        return doc[:end] + doctype + doc[end:]
    return doctype + doc


def in_title(doc: str, replacement: str) -> str:
    """Put `replacement` (markup) where the document has the title text."""
    assert "Probe finding" in doc
    return doc.replace("Probe finding", replacement)


# ---------------------------------------------------------------------------------- XML entities


@pytest.fixture
def secret_files(tmp_path: Path) -> tuple[Path, Path]:
    secret = tmp_path / "secret.txt"
    secret.write_text(MARKER, encoding="utf-8")
    dtd = tmp_path / "evil.dtd"
    dtd.write_text(f'<!ENTITY leak SYSTEM "{secret.as_uri()}">', encoding="utf-8")
    return secret, dtd


def xxe_payloads(name: str, secret: Path, dtd: Path) -> dict[str, str]:
    def doc_with(subset: str, reference: str) -> str:
        return in_title(with_doctype(name, subset), reference)

    return {
        "internal": doc_with('<!ENTITY x "Injected">', "&x;"),
        "external": doc_with(f'<!ENTITY x SYSTEM "{secret.as_uri()}">', "&x;"),
        "parameter": doc_with(f'<!ENTITY % p SYSTEM "{dtd.as_uri()}"> %p;', "&leak;"),
    }


@pytest.mark.parametrize("name", XML_DOCS)
def test_xml_entity_declarations_are_refused_and_never_leak(tmp_path, secret_files, name):
    secret, dtd = secret_files
    good = tmp_path / "good.jsonl"
    good.write_text(source("nuclei"), encoding="utf-8")
    for kind, doc in xxe_payloads(name, secret, dtd).items():
        evil = write(tmp_path, f"{name}", doc)
        # The format named: nothing to export, so no report is written.
        code, output = run(tmp_path, evil.name, "-f", DOCS[name][0], "-o", f"explicit-{kind}")
        assert code == 1, (kind, output)
        assert f"{FORBIDDEN} (EntitiesForbidden)" in output, (kind, output)
        assert MARKER not in output
        assert not (tmp_path / f"explicit-{kind}").exists()
        # Detected, next to a good file: an incomplete report that names the problem.
        for out_format in ("json", "markdown"):
            out = tmp_path / f"auto-{kind}-{out_format}"
            code, output = run(tmp_path, evil.name, good.name, "-o", out.name, "--format-out", out_format)
            assert code == 1, (kind, output)
            assert f"{FORBIDDEN} (EntitiesForbidden)" in output, (kind, output)
            assert MARKER not in output
            files = [p for p in out.rglob("*") if p.is_file()]
            assert files, kind
            for path in files:
                text = path.read_text(encoding="utf-8")
                assert MARKER not in text and "Injected" not in text, (kind, path.name)
        report = json.loads((tmp_path / f"auto-{kind}-json" / "report.json").read_text(encoding="utf-8"))
        assert report["complete"] is False
        assert [f["title"] for f in report["findings"]] == ["Probe finding"]
        assert report["errors"][0]["message"].endswith(f"{FORBIDDEN} (EntitiesForbidden)")


@pytest.mark.parametrize("name", XML_DOCS)
def test_external_dtd_is_not_loaded(tmp_path, secret_files, name):
    _, dtd = secret_files
    # The DTD declares an entity: loading it would be refused (exit code 1), so exit code 0
    # shows that it was not read.
    path = write(tmp_path, name, with_doctype(name, system=dtd.as_uri()))
    code, output = run(tmp_path, path.name, "-o", "out", "--format-out", "json")
    assert code == 0, output
    assert titles(tmp_path / "out") == [DOCS[name][2]]
    assert MARKER not in (tmp_path / "out" / "report.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", XML_DOCS)
def test_reference_to_an_entity_of_an_external_dtd_never_reads_it(tmp_path, secret_files, name):
    _, dtd = secret_files
    path = write(tmp_path, name, in_title(with_doctype(name, system=dtd.as_uri()), "&leak;"))
    code, output = run(tmp_path, path.name, "-o", "out", "--format-out", "json")
    assert MARKER not in output
    if name == "nmap":
        # Nmap has the text only in an attribute, where the XML parser leaves the reference out.
        assert code == 0, output
        assert titles(tmp_path / "out") == ["Open Port: 8443/tcp (svc4242 (1.5))"]
        assert MARKER not in (tmp_path / "out" / "report.json").read_text(encoding="utf-8")
    else:
        assert code == 1
        assert "undefined entity &leak;" in output
        assert not (tmp_path / "out").exists()


_BOMB_SCRIPT = """
import sys
if sys.platform == "linux":
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    cap = 1 << 30
    limit = cap if hard == resource.RLIM_INFINITY else min(cap, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
from scanfuse.cli import app
sys.argv = ["scanfuse", *sys.argv[1:]]
app()
"""


@pytest.mark.parametrize("name", XML_DOCS)
def test_entity_expansion_bombs_fail_fast(tmp_path, name):
    laughs = "".join(f'<!ENTITY l{i} "{f"&l{i - 1};" * 10}">' for i in range(1, 10))
    bombs = {
        "billion-laughs": in_title(with_doctype(name, '<!ENTITY l0 "lol">' + laughs), "&l9;"),
        "quadratic": in_title(with_doctype(name, f'<!ENTITY a "{"A" * 50_000}">'), "&a;" * 2_000),
    }
    paths = []
    for kind, doc in bombs.items():
        paths.append(tmp_path / f"{kind}{SUFFIX[DOCS[name][0]]}")
        paths[-1].write_text(doc, encoding="utf-8")
    # A child process with a time limit (and, on POSIX, a 1 GiB address space limit), so a
    # missing protection fails the test instead of hanging or exhausting memory.
    for fmt in ("auto", DOCS[name][0]):
        result = subprocess.run(  # noqa: S603 - fixed interpreter and arguments
            [sys.executable, "-c", _BOMB_SCRIPT, *(p.name for p in paths), "-f", fmt, "-o", "out"],
            capture_output=True, text=True, timeout=30, cwd=tmp_path,
            env={**os.environ, "COLUMNS": "400"},
        )
        assert result.returncode == 1, result.stdout + result.stderr
        assert result.stdout.count(f"{FORBIDDEN} (EntitiesForbidden)") == 2, result.stdout
        assert "Traceback" not in result.stderr
        assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("name", XML_DOCS)
def test_deep_xml_nesting_outside_records_is_read(tmp_path, name):
    doc = source(name)
    root_end = doc.index(">", doc.index(f"<{ROOTS[name]}")) + 1
    doc = doc[:root_end] + "<x>" * 100_000 + "</x>" * 100_000 + doc[root_end:]
    code, output = run(tmp_path, write(tmp_path, name, doc).name, "-o", "out", "--format-out", "json")
    assert code == 0, output
    assert titles(tmp_path / "out") == [DOCS[name][2]]


# ------------------------------------------------------------------------------------- JSON


FORMAT_ERRORS = {
    "nuclei": "Not a valid Nuclei JSON/JSONL file. The file may be cut off. If it is another tool's output, set --format.",
    "trivy": "Not a valid Trivy JSON file:",
    "sarif": "SARIF input must declare version 2.1.0",
    "semgrep": "Not a valid Semgrep JSON report",
    "grype": "Not a valid Grype JSON report",
    "nikto-json": "Not a valid Nikto JSON report",
    "testssl": "Not a valid testssl.sh JSON report",
}


@pytest.mark.parametrize("name", JSON_DOCS)
@pytest.mark.parametrize("value", ['"text"', "42", "null", "true", "NaN"])
def test_json_with_a_wrong_top_level_type_is_an_error(tmp_path, name, value):
    path = write(tmp_path, name, value)
    code, output = run(tmp_path, path.name, "-f", DOCS[name][0], "-o", "out")
    assert code == 1
    assert FORMAT_ERRORS[name] in output
    code, output = run(tmp_path, path.name, "-o", "out")
    assert code == 1
    assert f"Could not detect the format of {path.name}. Use --format." in output
    assert not (tmp_path / "out").exists()


def _add_top_level_key(name: str, key: str, value: str) -> str:
    """The document with one more key in its top-level object (in each JSONL record for Nuclei)."""
    doc = source(name)
    if name == "testssl":  # the flat --jsonfile layout is a list: extend its one object
        return doc.replace("[\n  {", "[\n  {" + f'"{key}": {value},', 1)
    if name == "nuclei":
        return "\n".join("{" + f'"{key}": {value},' + line[1:] for line in doc.splitlines()) + "\n"
    return "{" + f'"{key}": {value},' + doc.lstrip()[1:]


@pytest.mark.parametrize("name", JSON_DOCS)
def test_large_flat_json_is_read(tmp_path, name):
    # About 6 MB: a long array and a long string beside the record.
    padding = '{"numbers": [' + "0," * 1_000_000 + '0], "text": "' + "x" * 4_000_000 + '"}'
    path = write(tmp_path, name, _add_top_level_key(name, "padding", padding))
    assert path.stat().st_size > 6_000_000
    code, output = run(tmp_path, path.name, "-o", "out", "--format-out", "json")
    assert code == 0, output
    assert titles(tmp_path / "out") == [DOCS[name][2]]


# Where each format keeps a CVSS score, as it appears in the rendered document.
CVSS_FIELDS = {
    "nuclei": '"cvss-score": 7.5',
    "trivy": '"V3Score": 7.5',
    "sarif": '"security-severity": "7.5"',
    "grype": '"baseScore": 7.5',
}


@pytest.mark.parametrize("name", JSON_DOCS)
@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_never_reach_a_report(tmp_path, name, token):
    doc = _add_top_level_key(name, "extra", token)
    if name in CVSS_FIELDS:
        key = CVSS_FIELDS[name].split(":")[0]
        assert CVSS_FIELDS[name] in doc
        doc = doc.replace(CVSS_FIELDS[name], f"{key}: {token}")
    path = write(tmp_path, name, doc)
    for out_format, report in (("json", "report.json"), ("sarif", "report.sarif")):
        code, output = run(tmp_path, path.name, "-o", out_format, "--format-out", out_format)
        assert code == 0, output

        def reject(constant: str) -> None:
            raise AssertionError(f"{report} contains {constant}")

        data = json.loads((tmp_path / out_format / report).read_text(encoding="utf-8"), parse_constant=reject)
        if out_format == "json":
            assert [f["title"] for f in data["findings"]] == [DOCS[name][2]]
            if name in CVSS_FIELDS:
                assert data["findings"][0]["cvss_score"] is None


@pytest.mark.parametrize("name", JSON_DOCS)
def test_duplicate_json_keys_take_the_last_value(tmp_path, name):
    doc, count = re.subn(r'("[^"]+"): "Probe finding"', r'\1: "Decoy title", \1: "Probe finding"', source(name))
    assert count >= 1
    path = write(tmp_path, name, doc)
    code, output = run(tmp_path, path.name, "-o", "out", "--format-out", "json")
    assert code == 0, output
    report = (tmp_path / "out" / "report.json").read_text(encoding="utf-8")
    assert titles(tmp_path / "out") == [DOCS[name][2]]
    assert "Decoy title" not in report


# -------------------------------------------------------------------------------- encodings


def _mixed_line_endings(text: str) -> str:
    """CRLF, CR and LF in turn."""
    lines = text.split("\n")
    endings = ["\r\n", "\r", "\n"]
    return "".join(line + endings[i % 3] for i, line in enumerate(lines[:-1])) + lines[-1]


ENCODINGS = {
    "utf-8-bom": lambda text: b"\xef\xbb\xbf" + text.encode("utf-8"),
    "utf-16-le-bom": lambda text: b"\xff\xfe" + text.encode("utf-16-le"),
    "utf-16-be-bom": lambda text: b"\xfe\xff" + text.encode("utf-16-be"),
    "crlf": lambda text: text.replace("\n", "\r\n").encode("utf-8"),
    "mixed-line-endings": lambda text: _mixed_line_endings(text).encode("utf-8"),
    "invalid-utf-8": lambda text: text.encode("utf-8").replace(b"Probe finding", b"Probe\xff finding"),
    "nul": lambda text: text.encode("utf-8").replace(b"Probe finding", b"Probe\x00finding"),
}
UTF16_JSON_ERRORS = {
    "nuclei": "Invalid Nuclei text encoding: 'utf-8' codec can't decode byte",
    "trivy": "Invalid JSON in {file}: 'utf-8' codec can't decode byte",
    "sarif": "Invalid SARIF file {file}: 'utf-8' codec can't decode byte",
    "semgrep": "Invalid Semgrep JSON: 'utf-8' codec can't decode byte",
    "grype": "Invalid Grype/Syft JSON: 'utf-8' codec can't decode byte",
    "testssl": "Invalid testssl.sh JSON: 'utf-8' codec can't decode byte",
}
NUL_JSON_ERRORS = {
    "nuclei": "Not a valid Nuclei JSON/JSONL file.",  # its only line is not JSON
    "trivy": "Invalid JSON in {file}: Invalid control character at",
    "sarif": "Invalid SARIF file {file}: Invalid control character at",
    "semgrep": "Invalid Semgrep JSON: Invalid control character at",
    "grype": "Invalid Grype/Syft JSON: Invalid control character at",
    "testssl": "Invalid testssl.sh JSON: Invalid control character at",
    "nikto-json": "Invalid Nikto JSON: Invalid control character at",
}
XML_NOT_WELL_FORMED = {
    "nmap": "Invalid XML in {file}: not well-formed (invalid token)",
    "nessus": "Invalid XML in {file}: not well-formed (invalid token)",
    "burp": "Invalid XML in {file}: not well-formed (invalid token)",
    "zap": "Invalid XML in {file}: not well-formed (invalid token)",
    "nikto-xml": "Invalid Nikto XML: not well-formed (invalid token)",
}


def expected_outcome(name: str, encoding: str) -> tuple[str | None, str | None]:
    """(title, None) for an accepted file, (None, error text) for a rejected one."""
    title = DOCS[name][2]
    if encoding in ("utf-8-bom", "crlf", "mixed-line-endings"):
        return title, None
    if encoding.startswith("utf-16"):
        if name == "nmap":  # the Nmap document declares encoding="UTF-8"
            return None, "Invalid XML in {file}: encoding specified in XML declaration is incorrect"
        if name in UTF16_JSON_ERRORS:
            return None, UTF16_JSON_ERRORS[name]
        return title, None
    if encoding == "invalid-utf-8":
        if name.startswith("nikto"):  # read as Latin-1
            return title.replace("Probe finding", "Probeÿ finding"), None
        if name in XML_NOT_WELL_FORMED:
            return None, XML_NOT_WELL_FORMED[name]
        return None, UTF16_JSON_ERRORS[name]
    if name == "nikto-csv":  # a NUL in CSV is kept as text
        return "Probe\x00finding", None
    return None, (XML_NOT_WELL_FORMED | NUL_JSON_ERRORS)[name]


@pytest.mark.parametrize("name", list(DOCS))
@pytest.mark.parametrize("encoding", list(ENCODINGS))
def test_encodings_line_endings_and_bad_bytes(tmp_path, name, encoding):
    path = write(tmp_path, name, ENCODINGS[encoding](source(name)))
    title, error = expected_outcome(name, encoding)
    modes = [DOCS[name][0]]
    if not (name == "nmap" and encoding.startswith("utf-16")):  # detection needs the root element
        modes.append("auto")
    for fmt in modes:
        out = tmp_path / f"out-{fmt}"
        code, output = run(tmp_path, path.name, "-f", fmt, "-o", out.name, "--format-out", "json")
        if error is None:
            assert code == 0, (fmt, output)
            assert titles(out) == [title]
        else:
            assert code == 1, (fmt, output)
            assert error.format(file=path.name) in output, (fmt, output)
            assert not out.exists()


@pytest.mark.parametrize("payload", ['{"vulns": [{"id": 1}]}', '[{"foo": "bar"}]'])
def test_unknown_valid_json_structure_is_not_blamed_on_nuclei(tmp_path, payload):
    path = tmp_path / "other.json"
    path.write_text(payload, encoding="utf-8")
    code, output = run(tmp_path, path.name, "-o", "out")
    assert code == 1
    assert "unknown JSON structure" in output
    assert "Nuclei" not in output
    assert not (tmp_path / "out").exists()
