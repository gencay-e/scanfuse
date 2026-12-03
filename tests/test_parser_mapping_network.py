"""Host, port, field and error handling of the network and web scanner parsers, checked on raw input."""
import base64
import json

import pytest

from scanfuse.models import host_key
from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.burp import BurpParser
from scanfuse.parsers.grype import GrypeParser
from scanfuse.parsers.nessus import NessusParser
from scanfuse.parsers.nikto import NiktoParser
from scanfuse.parsers.nmap import NmapParser
from scanfuse.parsers.nuclei import NucleiParser
from scanfuse.parsers.testssl import TestsslParser
from scanfuse.parsers.zap import ZapParser


def _write(tmp_path, text, name="input"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# --- Nmap -------------------------------------------------------------------------------------

def _nmap(tmp_path, hosts, finished='<runstats><finished exit="success"/></runstats>'):
    return NmapParser().parse(_write(tmp_path, f'<?xml version="1.0"?><nmaprun>{hosts}{finished}</nmaprun>'))


def _nmap_host(addresses, ports, extra="", status="up"):
    status_xml = f'<status state="{status}"/>' if status else ""
    return f"<host>{status_xml}{addresses}{extra}<ports>{ports}</ports></host>"


_OPEN_22 = '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'


def test_nmap_skips_down_hosts_and_hosts_without_an_ip_but_keeps_later_hosts(tmp_path):
    findings = _nmap(tmp_path, "".join([
        _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', _OPEN_22, status="down"),
        _nmap_host('<address addr="00:11:22:33:44:55" addrtype="mac"/>', _OPEN_22),
        _nmap_host('<address addr="00:11:22:33:44:66" addrtype="mac"/><address addr="2001:db8::5" addrtype="ipv6"/>',
                   _OPEN_22),
        _nmap_host('<address addr="10.0.0.2" addrtype="ipv4"/>', _OPEN_22, status=None),
    ]))
    assert [f.hosts[0].ip for f in findings] == ["2001:db8::5", "10.0.0.2"]


def test_nmap_host_names(tmp_path):
    findings = _nmap(tmp_path, "".join([
        _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', _OPEN_22,
                   '<hostnames><hostname name="ptr.test" type="PTR"/><hostname name="first.test" type="user"/>'
                   '<hostname name="second.test" type="user"/></hostnames>'),
        _nmap_host('<address addr="10.0.0.2" addrtype="ipv4"/>', _OPEN_22, "<hostnames/>"),
    ]))
    assert [f.hosts[0].hostname for f in findings] == ["first.test", None]


@pytest.mark.parametrize(("osmatches", "os_name"), [
    ('<osmatch name="Linux 5.4" accuracy="95"/><osmatch name="Linux 4.x" accuracy="bad"/>', "Linux 5.4 (95%)"),
    ('<osmatch name="Linux 4.x" accuracy="bad"/>', "Linux 4.x"),
    ('<osmatch name="Linux 4.x"/>', "Linux 4.x"),
    ('<osmatch name="First" accuracy="90"/><osmatch name="Second" accuracy="90"/>', "First (90%)"),
    ('<osmatch name="Zero" accuracy="0"/>', "Zero (0%)"),
    ('<osmatch name="One" accuracy="1"/>', "One (1%)"),
])
def test_nmap_os_guess(tmp_path, osmatches, os_name):
    finding, = _nmap(tmp_path, _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', _OPEN_22,
                                          f"<os>{osmatches}</os>"))
    assert finding.hosts[0].os == os_name


def test_nmap_port_fields(tmp_path):
    ports = "".join([
        '<port portid="53"><state state="open|filtered"/><service product="dnsmasq" version="2.8"/></port>',
        '<port protocol="tcp" portid="80"><service name="http"/></port>',
        '<port protocol="udp"><state state="open"/></port>',
        '<port protocol="tcp" portid="443"><state state="open"/><service name="https"><cpe/><cpe> </cpe>'
        '<cpe>cpe:/a:nginx:nginx</cpe></service></port>',
    ])
    dns, no_portid, https = _nmap(tmp_path, _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', ports))
    assert dns.title == "Open/Filtered Port: 53/tcp (dnsmasq 2.8)"
    assert dns.port == "53/tcp"
    assert dns.evidence[0].data == "Port: 53/tcp\nState: open|filtered\nService: unknown\nProduct: dnsmasq\nVersion: 2.8"
    assert dns.description == "A open|filtered tcp port was discovered on port 53 running dnsmasq 2.8."
    assert no_portid.title == "Open Port: /udp (unknown)"
    assert no_portid.port is None
    assert https.identifiers == ["cpe:/a:nginx:nginx"]


def test_nmap_script_output(tmp_path):
    ports = (
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/>'
        '<script id="http-title" output="Welcome"/>'
        '<script id="text-only">  body text  </script>'
        '<script id="structured"><table key="t"><elem key="k">v</elem><elem>bare</elem></table>'
        '<elem key="z">w</elem></script>'
        '<script id="empty" output=""/>'
        "</port>"
    )
    finding, = _nmap(tmp_path, _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', ports))
    assert finding.evidence[0].data == (
        "Port: 80/tcp\nState: open\nService: http\n"
        "Script http-title: Welcome\nScript text-only: body text\n"
        "Script structured: k: v; bare; z: w\nScript empty:"
    )


def test_nmap_aborted_run_keeps_the_findings(tmp_path):
    with pytest.raises(PartialImportError) as excinfo:
        _nmap(tmp_path, _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', _OPEN_22),
              finished='<runstats><finished exit="error" errormsg="interrupted"/></runstats>')
    assert str(excinfo.value) == "interrupted"
    assert [f.title for f in excinfo.value.findings] == ["Open Port: 22/tcp (ssh)"]


def test_nmap_finished_without_exit_state_is_not_an_error(tmp_path):
    finding, = _nmap(tmp_path, _nmap_host('<address addr="10.0.0.1" addrtype="ipv4"/>', _OPEN_22),
                     finished="<runstats><finished/></runstats>")
    assert finding.port == "22/tcp"


# --- Nuclei -----------------------------------------------------------------------------------

def _nuclei(tmp_path, *lines):
    return NucleiParser().parse(_write(tmp_path, "\n".join(
        line if isinstance(line, str) else json.dumps(line) for line in lines), "nuclei.jsonl"))


def _hit(**fields):
    return {"template-id": "t1", "info": {"name": "Hit", "severity": "medium"}, **fields}


@pytest.mark.parametrize(("fields", "ip", "hostname", "port"), [
    ({"host": "10.0.0.1:8080"}, "10.0.0.1", None, 8080),
    ({"host": "10.0.0.1"}, "10.0.0.1", None, None),
    ({"host": "[2001:db8::1]:443"}, "2001:db8::1", None, 443),
    ({"host": "[2001:db8::1]:abc"}, "2001:db8::1", None, None),
    ({"host": "[2001:db8::1]"}, "2001:db8::1", None, None),
    ({"host": "[::1]:1"}, "::1", None, 1),
    ({"host": "[::1]:65535"}, "::1", None, 65535),
    ({"host": "[::1]:65536"}, "::1", None, None),
    ({"host": "db.test:1"}, "unknown", "db.test", 1),
    ({"host": "db.test:65535"}, "unknown", "db.test", 65535),
    ({"host": "db.test:65536"}, "unknown", "db.test:65536", None),
    ({"host": "db.test", "port": "8443/tcp"}, "unknown", "db.test", 8443),
    ({"host": "db.test", "port": 1}, "unknown", "db.test", 1),
    ({"host": "db.test", "port": 65535}, "unknown", "db.test", 65535),
    ({"host": "db.test", "port": 65536}, "unknown", "db.test", None),
    ({"ip": "10.0.0.1", "host": "10.0.0.1"}, "10.0.0.1", None, None),
    ({"ip": "10.0.0.1"}, "10.0.0.1", None, None),
    ({"ip": "10.0.0.1", "matched-at": "http://10.0.0.2/x"}, "10.0.0.1", None, 80),
    ({"host": "app.test", "matched-at": "https://other.test/x"}, "unknown", "app.test", 443),
    ({"matched-at": "http://10.0.0.5/x"}, "10.0.0.5", None, 80),
    ({"matched-at": "http://[bad/x", "host": "https://app.test"}, "unknown", "app.test", 443),
])
def test_nuclei_host_and_port(tmp_path, fields, ip, hostname, port):
    finding, = _nuclei(tmp_path, _hit(**fields))
    host = finding.hosts[0]
    assert (host.ip, host.hostname, host.port) == (ip, hostname, port)
    assert finding.port == (f"{port}/tcp" if port is not None else None)


@pytest.mark.parametrize(("matched_at", "location"), [
    ("http://app.test", "/"),
    ("http://app.test/a?b=1", "/a?b=1"),
    ("https://app.test/a", "/a"),
    ("app.test:22", None),
    ("http://[bad/x", None),
])
def test_nuclei_location(tmp_path, matched_at, location):
    finding, = _nuclei(tmp_path, _hit(**{"matched-at": matched_at}))
    assert finding.observations[0].location == location


def test_nuclei_field_mapping(tmp_path):
    finding, = _nuclei(tmp_path, {"template-id": "t1", "host": "app.test", "info": {
        "name": "Hit", "severity": "medium", "reference": ["https://ref.test/1"],
        "classification": {"cwe-id": "CWE-79", "cve-id": ["CVE-2024-0001"]},
    }})
    assert finding.severity == "Medium"
    assert finding.remediation is None
    assert finding.references == ["https://ref.test/1"]
    assert finding.identifiers == ["nuclei-template:t1", "CVE-2024-0001", "CWE-79"]
    assert finding.source_tool == "nuclei"


def test_nuclei_severity_that_is_not_a_string(tmp_path):
    finding, = _nuclei(tmp_path, {"template-id": "t1", "info": {"severity": 5}})
    assert finding.severity == "Info"


@pytest.mark.parametrize(("score", "kept"), [(0.0, 0.0), (0.5, 0.5), (10.0, 10.0), (10.5, None), (11, None), (-1, None)])
def test_nuclei_cvss_score_range(tmp_path, score, kept):
    finding, = _nuclei(tmp_path, {"template-id": "t1", "info": {"classification": {"cvss-score": score}}})
    assert finding.cvss_score == kept


def test_nuclei_lines_with_bom_blank_lines_and_minimal_keys(tmp_path):
    path = tmp_path / "nuclei.jsonl"
    path.write_bytes(b"\xef\xbb\xbf" + "\n".join([
        json.dumps({"template-id": "a"}), "", json.dumps({"matched-at": "http://app.test/"}),
        json.dumps({"info": {"name": "C"}}),
    ]).encode())
    assert [f.title for f in NucleiParser().parse(str(path))] == ["a", "unknown", "C"]


def test_nuclei_non_nuclei_line_is_reported_and_later_lines_kept(tmp_path):
    with pytest.raises(PartialImportError) as excinfo:
        _nuclei(tmp_path, _hit(), {"foo": 1}, {"template-id": "t2"})
    assert str(excinfo.value) == "Invalid JSON on line 2"
    assert [f.title for f in excinfo.value.findings] == ["Hit", "t2"]


def test_nuclei_array_with_an_invalid_item_keeps_later_items(tmp_path):
    with pytest.raises(PartialImportError) as excinfo:
        _nuclei(tmp_path, json.dumps([_hit(), {"foo": 1}, {"template-id": "t3"}], indent=1))
    assert str(excinfo.value) == "Invalid Nuclei finding at array position 2"
    assert [f.title for f in excinfo.value.findings] == ["Hit", "t3"]


def test_nuclei_single_pretty_printed_object(tmp_path):
    finding, = _nuclei(tmp_path, json.dumps(_hit(), indent=2))
    assert finding.title == "Hit"


def test_nuclei_file_with_only_blank_lines_is_not_valid(tmp_path):
    with pytest.raises(ValueError, match="Not a valid Nuclei JSON/JSONL file"):
        _nuclei(tmp_path, "", "  ")


# --- Nikto ------------------------------------------------------------------------------------

def test_nikto_json_nesting_limit(tmp_path):
    def nested(depth):
        value: dict = {"msg": "deep", "ip": "10.0.0.1"}
        for _ in range(depth):
            value = {"scanDetails": value}
        return value

    finding, = NiktoParser().parse(_write(tmp_path, json.dumps(nested(100)), "ok.json"))
    assert finding.title == "deep"
    with pytest.raises(ValueError, match=r"^Nikto JSON nesting is too deep$"):
        NiktoParser().parse(_write(tmp_path, json.dumps(nested(200)), "deep.json"))


def test_nikto_xml_with_leading_space(tmp_path):
    xml = ('\n  <niktoscan><scandetails targetip="10.0.0.1" targetport="abc">'
           '<item id="1"><description>Header missing</description></item></scandetails></niktoscan>')
    finding, = NiktoParser().parse(_write(tmp_path, xml, "nikto.xml"))
    assert (finding.title, finding.hosts[0].ip, finding.hosts[0].port, finding.port) == (
        "Header missing", "10.0.0.1", None, None)


def test_nikto_xml_without_target_ip(tmp_path):
    xml = '<niktoscan><scandetails><item id="1"><description>x</description></item></scandetails></niktoscan>'
    finding, = NiktoParser().parse(_write(tmp_path, xml, "nikto.xml"))
    assert finding.hosts[0].ip == "unknown"


def test_nikto_xml_items_outside_scan_details_use_the_host_element(tmp_path):
    xml = '<niktoscan><host>10.0.0.9</host><item id="2"><description>y</description></item></niktoscan>'
    finding, = NiktoParser().parse(_write(tmp_path, xml, "nikto.xml"))
    assert (finding.title, finding.hosts[0].ip) == ("y", "10.0.0.9")


def test_nikto_observation_names_the_host_name_when_the_ip_is_unknown(tmp_path):
    data = {"vulnerabilities": [{"msg": "m", "targethostname": "web.test", "url": "http://[bad/x"}]}
    finding, = NiktoParser().parse(_write(tmp_path, json.dumps(data), "nikto.json"))
    observation = finding.observations[0]
    assert observation.host == "web.test" == host_key(finding.hosts[0])
    assert observation.location == "http://[bad/x"


_NIKTO_ROW = '"web.test","10.0.0.1","80","000123","GET","/admin","Admin found"'


def test_nikto_csv_skips_space_only_lines_before_and_inside_the_report(tmp_path):
    text = "  \n \n" + "\n".join(['"Nikto - v2.5.0/"', "   ", _NIKTO_ROW])
    finding, = NiktoParser().parse(_write(tmp_path, text, "nikto.csv"))
    assert (finding.title, finding.port) == ("Admin found", "80/tcp")


def test_nikto_csv_one_column_row_is_an_error(tmp_path):
    text = "\n".join(['"Nikto - v2.5.0/"', "garbage", _NIKTO_ROW])
    with pytest.raises(PartialImportError, match=r"^Invalid Nikto CSV row 2: expected 7 columns, got 1$"):
        NiktoParser().parse(_write(tmp_path, text, "nikto.csv"))


def test_nikto_csv_header_with_only_a_host_column(tmp_path):
    finding, = NiktoParser().parse(_write(tmp_path, "Host,Port,ID\n10.0.0.1,80,999\n", "nikto.csv"))
    assert (finding.title, finding.hosts[0].ip) == ("999", "10.0.0.1")


# --- testssl.sh -------------------------------------------------------------------------------

def _testssl(tmp_path, items):
    return TestsslParser().parse(_write(tmp_path, json.dumps(items), "testssl.json"))


def test_testssl_field_mapping(tmp_path):
    item = {"id": "heartbleed", "ip": "web.test/10.0.0.1", "port": "443", "severity": "HIGH",
            "finding": "VULNERABLE", "cve": "CVE-2014-0160", "cwe": "CWE-119"}
    finding, = _testssl(tmp_path, [item])
    assert finding.source_tool == "testssl.sh"
    assert [(h.ip, h.hostname, h.port) for h in finding.hosts] == [("10.0.0.1", "web.test", 443)]
    assert finding.identifiers == ["heartbleed", "CVE-2014-0160", "CWE-119"]
    assert [(e.type, json.loads(e.data)) for e in finding.evidence] == [("tls", item)]


def test_testssl_target_without_ip_part(tmp_path):
    finding, = _testssl(tmp_path, [{"id": "x", "ip": "web.test/", "severity": "LOW"}])
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == ("unknown", "web.test")


def test_testssl_infinite_port_is_reported_and_later_entries_kept(tmp_path):
    path = _write(tmp_path, '[{"id": "a", "port": 1e999, "severity": "HIGH"}, {"id": "b", "severity": "LOW"}]',
                  "testssl.json")
    with pytest.raises(PartialImportError) as excinfo:
        TestsslParser().parse(path)
    assert str(excinfo.value) == "testssl.sh port must be a finite number"
    assert [f.title for f in excinfo.value.findings] == ["b"]


# --- ZAP and Burp -----------------------------------------------------------------------------

def _zap(tmp_path, alert):
    xml = f'<OWASPZAPReport><site host="10.0.0.1" port="80"><alerts>{alert}</alerts></site></OWASPZAPReport>'
    return ZapParser().parse(_write(tmp_path, xml, "zap.xml"))


def test_zap_wasc_id_and_bad_instance_uri(tmp_path):
    finding, = _zap(tmp_path, "<alertitem><name>A</name><riskcode>1</riskcode><wascid>1</wascid><instances>"
                              "<instance><uri>http://[bad/x</uri><method>get</method></instance></instances></alertitem>")
    assert finding.identifiers == ["WASC-1"]
    assert finding.observations[0].location == "http://[bad/x"


def _burp(tmp_path, issue):
    xml = f"<issues><issue><name>Issue</name><severity>High</severity><host ip=\"10.0.0.1\">https://app.test</host>{issue}</issue></issues>"
    return BurpParser().parse(_write(tmp_path, xml, "burp.xml"))


def test_burp_details_do_not_repeat_the_path_as_location(tmp_path):
    finding, = _burp(tmp_path, "<path>/a</path><location>/a</location><confidence>Certain</confidence>")
    assert [(e.type, e.data) for e in finding.evidence] == [("path", "/a"), ("burp-details", "Confidence: Certain")]


def test_burp_base64_bodies_with_line_breaks_and_invalid_utf8(tmp_path):
    request = base64.b64encode(b"GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n\xfe").decode()
    request = request[:12] + "\n" + request[12:]
    response = base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\n\xff").decode()
    response = response[:8] + "\n" + response[8:]
    finding, = _burp(tmp_path, f'<requestresponse><request base64="true">{request}</request>'
                               f'<response base64="true">{response}</response></requestresponse>')
    assert finding.evidence[0].data == (
        "Request:\nGET /a HTTP/1.1\r\nHost: app.test\r\n\r\n\ufffd\n\nResponse:\nHTTP/1.1 200 OK\r\n\r\n\ufffd"
    )
    assert finding.observations[0].method == "GET"


def test_burp_cwe_from_references(tmp_path):
    finding, = _burp(tmp_path, "<type>1049088</type><references>&lt;li&gt;CWE-89: SQL Injection&lt;/li&gt;</references>")
    assert finding.identifiers == ["burp-type:1049088", "CWE-89"]


# --- Nessus and Grype -------------------------------------------------------------------------

def test_nessus_empty_host_ip_tag_and_cvss_without_vector(tmp_path):
    xml = ('<NessusClientData_v2><Report><ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip"/>'
           '</HostProperties><ReportItem port="0" severity="2" pluginID="1" pluginName="P">'
           "<cvss_base_score>5.0</cvss_base_score></ReportItem></ReportHost></Report></NessusClientData_v2>")
    finding, = NessusParser().parse(_write(tmp_path, xml, "scan.nessus"))
    assert [h.ip for h in finding.hosts] == ["10.0.0.5"]
    assert (finding.cvss_score, finding.cvss_vector) == (5.0, None)


def _grype(tmp_path, vulnerability, related=None):
    match = {"vulnerability": {"id": "cve-2024-1234", **vulnerability}, "artifact": {"name": "demo"}}
    if related is not None:
        match["relatedVulnerabilities"] = related
    finding, = GrypeParser().parse(_write(tmp_path, json.dumps({"matches": [match]}), "grype.json"))
    return finding


def test_grype_lower_case_cve_id_gives_the_cve(tmp_path):
    assert _grype(tmp_path, {}).identifiers == ["cve-2024-1234", "CVE-2024-1234"]


@pytest.mark.parametrize(("vulnerability", "score", "vector"), [
    # Legacy cvssV3/cvssV2 keys give the version when the vector has no prefix.
    ({"cvssV2": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "cvssV3": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
     None, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ({"cvssV2": [{"vector": "AV:N/AC:L/Au:N/C:C/I:C/A:C", "baseScore": 9.0}],
      "cvssV3": [{"vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "baseScore": 5.0}]},
     5.0, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    ({"cvss": ["junk", {"version": "3.1", "vector": "CVSS:3.1/AV:N", "metrics": {"baseScore": 6.1}}]},
     6.1, "CVSS:3.1/AV:N"),
])
def test_grype_cvss_selection(tmp_path, vulnerability, score, vector):
    finding = _grype(tmp_path, vulnerability)
    assert (finding.cvss_score, finding.cvss_vector) == (score, vector)
