"""Nessus field mapping. Expected values are literals from the XML written in each test."""
import pytest

from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.nessus import NessusParser


def _parse(tmp_path, hosts):
    path = tmp_path / "scan.nessus"
    path.write_text(f'<NessusClientData_v2><Report name="r">{hosts}</Report></NessusClientData_v2>',
                    encoding="utf-8")
    return NessusParser().parse(str(path))


FULL_ITEM = (
    '<ReportItem port="443" svc_name="www" protocol="tcp" severity="4" pluginID="12345" pluginName="Bad TLS">'
    "<synopsis>Short.</synopsis><description>Long.</description><solution>Upgrade.</solution>"
    "<plugin_output>Seen: TLSv1.0</plugin_output>"
    "<cvss_base_score>9.3</cvss_base_score><cvss_vector>CVSS2#AV:N/AC:M/Au:N/C:C/I:C/A:C</cvss_vector>"
    "<cvss3_base_score>9.8</cvss3_base_score><cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>"
    "<cve>CVE-2024-0001</cve><cve>CVE-2024-0002</cve><cwe>79</cwe>"
    "<see_also>https://a.test/1\nhttps://b.test/2</see_also></ReportItem>"
)


def test_nessus_field_mapping(tmp_path):
    finding, = _parse(tmp_path, '<ReportHost name="192.0.2.5"><HostProperties>'
                                '<tag name="host-ip">192.0.2.5</tag><tag name="host-fqdn">web.test</tag>'
                                '<tag name="operating-system">Linux Kernel 5.4</tag></HostProperties>'
                                f"{FULL_ITEM}</ReportHost>")
    assert (finding.title, finding.severity, finding.source_tool) == ("Bad TLS", "Critical", "nessus")
    assert finding.description == "Short.\n\nLong."
    assert finding.remediation == "Upgrade."
    assert (finding.cvss_score, finding.cvss_vector) == (9.8, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert finding.port == "443/tcp"
    assert [(h.ip, h.hostname, h.os) for h in finding.hosts] == [("192.0.2.5", "web.test", "Linux Kernel 5.4")]
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("port-info", "Port: 443/tcp\nService: www"), ("plugin-output", "Seen: TLSv1.0")]
    assert finding.identifiers == ["nessus-plugin:12345", "CVE-2024-0001", "CVE-2024-0002", "CWE-79"]
    assert finding.references == ["https://a.test/1", "https://b.test/2"]


@pytest.mark.parametrize(("severity", "expected"), [
    ("0", "Info"), ("1", "Low"), ("2", "Medium"), ("3", "High"), ("4", "Critical"), ("9", "Info"), (None, "Info"),
])
def test_nessus_severity_mapping(tmp_path, severity, expected):
    attr = "" if severity is None else f' severity="{severity}"'
    finding, = _parse(tmp_path, f'<ReportHost name="192.0.2.5"><ReportItem pluginName="p"{attr}/></ReportHost>')
    assert finding.severity == expected


def test_nessus_minimal_item_defaults(tmp_path):
    finding, = _parse(tmp_path, '<ReportHost name="192.0.2.5"><ReportItem/></ReportHost>')
    assert (finding.title, finding.description, finding.remediation) == ("Unknown Plugin", "", None)
    assert (finding.port, finding.evidence, finding.identifiers, finding.references) == (None, [], [], [])
    assert (finding.cvss_score, finding.cvss_vector) == (None, None)
    assert [(h.ip, h.hostname, h.os) for h in finding.hosts] == [("192.0.2.5", None, None)]


def test_nessus_port_without_service_and_cvss3_only(tmp_path):
    finding, = _parse(tmp_path, '<ReportHost name="192.0.2.5"><ReportItem port="53" protocol="udp" pluginName="p">'
                                "<description>Text</description><synopsis>Text</synopsis>"
                                "<cvss3_base_score>7.5</cvss3_base_score>"
                                "<cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H</cvss3_vector>"
                                "</ReportItem></ReportHost>")
    assert finding.description == "Text"
    assert finding.port == "53/udp"
    assert [(e.type, e.data) for e in finding.evidence] == [("port-info", "Port: 53/udp")]
    assert (finding.cvss_score, finding.cvss_vector) == (7.5, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")


@pytest.mark.parametrize("solution", ["n/a", "None", "NA"])
def test_nessus_placeholder_solution_is_no_remediation(tmp_path, solution):
    finding, = _parse(tmp_path, f'<ReportHost name="192.0.2.5"><ReportItem><solution>{solution}</solution>'
                                "</ReportItem></ReportHost>")
    assert finding.remediation is None


@pytest.mark.parametrize(("score", "expected"), [
    ("0.0", 0.0), ("10.0", 10.0), ("-0.1", None), ("10.1", None), ("nan", None), ("high", None),
])
def test_nessus_cvss_score_bounds(tmp_path, score, expected):
    finding, = _parse(tmp_path, f'<ReportHost name="192.0.2.5"><ReportItem><cvss_base_score>{score}'
                                "</cvss_base_score></ReportItem></ReportHost>")
    assert finding.cvss_score == expected


def test_nessus_host_ips(tmp_path):
    finding, = _parse(tmp_path, '<ReportHost name="web.test"><HostProperties>'
                                '<tag name="host-ip">192.0.2.5</tag><tag name="host-ip">192.0.2.5</tag>'
                                '<tag name="host-ipv6">2001:db8::5</tag><tag name="host-ip">unknown</tag>'
                                '<tag name="host-ip"> </tag><tag name="other">x</tag></HostProperties>'
                                "<ReportItem/></ReportHost>")
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("192.0.2.5", "web.test"), ("2001:db8::5", "web.test")]


@pytest.mark.parametrize(("name", "ip", "hostname"), [
    ("192.0.2.6", "192.0.2.6", None),
    ("web.test", "unknown", "web.test"),
    ("Unknown", "unknown", None),
    ("", "unknown", None),
])
def test_nessus_report_host_name_without_properties(tmp_path, name, ip, hostname):
    finding, = _parse(tmp_path, f'<ReportHost name="{name}"><ReportItem/></ReportHost>')
    assert [(h.ip, h.hostname) for h in finding.hosts] == [(ip, hostname)]


def test_nessus_fqdn_tag_wins_over_report_host_name(tmp_path):
    finding, = _parse(tmp_path, '<ReportHost name="name.test"><HostProperties><tag name="host-fqdn">fqdn.test</tag>'
                                '<tag name="host-ip">192.0.2.7</tag></HostProperties><ReportItem/></ReportHost>')
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("192.0.2.7", "fqdn.test")]


def test_nessus_errors(tmp_path):
    empty = tmp_path / "empty.nessus"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid XML"):
        NessusParser().parse(str(empty))
    other = tmp_path / "other.nessus"
    other.write_text("<other/>", encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        NessusParser().parse(str(other))
    assert str(exc.value) == "Not a valid Nessus file (missing <NessusClientData_v2> root tag)"
    cut = tmp_path / "cut.nessus"
    cut.write_text('<NessusClientData_v2><Report><ReportHost name="192.0.2.5"><ReportItem pluginName="kept"/>'
                   '</ReportHost><ReportHost name="192.0.2.6"><ReportItem', encoding="utf-8")
    with pytest.raises(PartialImportError) as partial:
        NessusParser().parse(str(cut))
    assert [f.title for f in partial.value.findings] == ["kept"]
