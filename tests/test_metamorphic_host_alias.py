"""Metamorphic property: `--host <ip>` and `--host <host name>` select the same findings.

Each example writes raw scanner files (see tests/scan_inputs.py) in which every record names
its host by IPv4 address and host name, with one fixed name per address. Filtering with the
address and with the name (in random letter case, the filter ignores case) must give exactly
the same findings in report.json, including merged sources, evidence and observations.

Formats that carry both an IP and a host name for one host:

* nmap: `<address addr>` and `<hostnames><hostname name>`.
* nessus: `host-ip` with `host-fqdn`, or `host-ip` with a ReportHost named by its host name.
* nuclei: the `ip` field and the host name of the `host` / `matched-at` URL (web templates;
  network templates with `ip:port` only carry the IP and are not generated here).
* burp: `<host ip="...">` and the host name of its URL.
* nikto: `ip` and `host` (JSON), `targetip` and `targethostname` (XML), and the host name and
  IP columns (CSV).
* testssl: `"ip": "host/ip"` (`--jsonfile`) and `targetHost` with `ip` (`--jsonfile-pretty`).

Excluded, because no finding carries both:

* zap: the site `host` attribute is either an IP or a host name.
* trivy, grype, semgrep: no network host; the host is the image or file (IP `local` or
  `unknown`).
* sarif: hosts come only from http(s) artifact URIs, as the URL host name without an address.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scan_inputs import ScanFile, examples, read_report, run_cli, scan_files, write_files

ALIAS_FORMATS = ("nmap", "nessus", "nuclei", "burp", "nikto", "testssl")


def _assert_alias_invariant(data: st.DataObject, files: list[ScanFile]) -> None:
    target = data.draw(st.sampled_from(sorted({r.target for f in files for r in f.records}, key=repr)), label="target")
    name = "".join(
        c.upper() if upper else c
        for c, upper in zip(target.hostname, data.draw(st.lists(st.booleans(), min_size=len(target.hostname),
                                                                max_size=len(target.hostname)), label="case"))
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs = write_files(root / "in", files)
        run_cli(inputs, root / "by_ip", "--format-out", "json", "--host", target.ip)
        run_cli(inputs, root / "by_name", "--format-out", "json", "--host", name)
        by_ip, by_name = read_report(root / "by_ip"), read_report(root / "by_name")
    assert by_ip["findings"], "the selected host has records, so --host must keep findings"
    assert all({h["ip"] for h in f["hosts"]} == {target.ip} for f in by_ip["findings"])
    assert by_ip["findings"] == by_name["findings"]
    assert by_ip["resolved"] == by_name["resolved"]


@pytest.mark.parametrize("fmt", ALIAS_FORMATS)
@given(data=st.data())
@examples(25)
def test_host_filter_by_ip_and_by_host_name_select_the_same_findings(fmt: str, data: st.DataObject) -> None:
    _assert_alias_invariant(data, data.draw(scan_files((fmt,), both=True), label="files"))


@given(data=st.data())
@examples(50)
def test_host_filter_aliases_agree_for_mixed_formats(data: st.DataObject) -> None:
    _assert_alias_invariant(data, data.draw(scan_files(ALIAS_FORMATS, both=True, max_files=4), label="files"))
