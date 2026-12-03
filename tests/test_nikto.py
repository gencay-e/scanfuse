import json

import pytest

from scanfuse.parsers.base import PartialImportError
from scanfuse.parsers.nikto import NiktoParser, split_scalar_field


def test_nikto_json(tmp_path):
    path = tmp_path / "nikto.json"
    path.write_text(json.dumps({"vulnerabilities": [{
        "id": "OSVDB-1", "host": "192.0.2.5", "msg": "Directory listing",
        "severity": "medium",
    }]}), encoding="utf-8")
    finding = NiktoParser().parse(str(path))[0]
    assert finding.title == "Directory listing"
    assert finding.severity == "Medium"


FIXTURES = __import__("pathlib").Path(__file__).parent / "fixtures"


def test_nikto_json_host_list():
    # `nikto -Format json` writes a list of hosts, each with its vulnerabilities.
    findings = NiktoParser().parse(str(FIXTURES / "nikto.json"))
    assert len(findings) == 2
    assert findings[0].title.startswith("The anti-clickjacking X-Frame-Options header")
    assert findings[0].hosts[0].ip == "192.0.2.10"
    assert findings[0].port == "80/tcp"
    assert "999986" in findings[0].identifiers


def test_nikto_xml_reads_target_from_scandetails():
    finding = NiktoParser().parse(str(FIXTURES / "nikto.xml"))[0]
    assert finding.hosts[0].ip == "192.0.2.10"
    assert finding.hosts[0].hostname == "web.test"
    assert finding.port == "80/tcp"


def test_absolute_urls_preserve_distinct_queries(tmp_path):
    from scanfuse.utils import deduplicate_findings

    path = tmp_path / "queries.json"
    path.write_text(json.dumps({"vulnerabilities": [
        {"id": "1", "host": "192.0.2.5", "msg": "Same rule", "method": "GET",
         "url": f"https://example.test/search?{query}"}
        for query in ("q=one", "q=two")
    ]}), encoding="utf-8")
    findings = NiktoParser().parse(str(path))
    assert {f.observations[0].location for f in findings} == {"/search?q=one", "/search?q=two"}
    assert len(deduplicate_findings(findings)) == 2


# Nikto 2.1.5 CSV: the raw field "192.0.2.1SCALAR(0x56321acc4790)"8081" holds IP and port.
SCALAR_CELL = '192.0.2.1SCALAR(0x56321acc4790)8081"'


def test_split_scalar_field_recovers_ip_and_port():
    assert split_scalar_field(SCALAR_CELL) == ("192.0.2.1", "8081")
    assert split_scalar_field("192.0.2.1") is None
    assert split_scalar_field("192.0.2.1SCALAR(0x56321acc4790)8081") is None
    assert split_scalar_field("192.0.2.1SCALAR(0xZZ)8081\"") is None
    assert split_scalar_field("SCALAR(0x56321acc4790)8081\"") is None
    assert split_scalar_field("192.0.2.1SCALAR(0x56321acc4790)70000\"") is None


def test_nikto_215_csv_row_with_scalar_field(tmp_path):
    path = tmp_path / "nikto.csv"
    path.write_text('"Nikto - v2.1.5/2.1.5"\n'
                    '"example.test","192.0.2.1SCALAR(0x56321acc4790)"8081","OSVDB-3092","GET","/admin/",'
                    '"This might be interesting."\n', encoding="utf-8")
    (finding,) = NiktoParser().parse(str(path))
    assert finding.title == "This might be interesting."
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == ("192.0.2.1", "example.test")
    assert finding.port == "8081/tcp"
    assert finding.identifiers == ["OSVDB-3092"]
    assert (finding.observations[0].method, finding.observations[0].location) == ("GET", "/admin/")


def test_nikto_csv_banner_row_is_not_a_finding(tmp_path):
    path = tmp_path / "banner.csv"
    path.write_text('"Nikto - v2.1.5/2.1.5"\n"example.test","192.0.2.1","8081","","","","Apache/2.4.41 "\n',
                    encoding="utf-8")
    assert NiktoParser().parse(str(path)) == []


def test_nikto_csv_other_six_column_rows_are_still_rejected(tmp_path):
    path = tmp_path / "broken.csv"
    path.write_text('"Nikto - v2.1.5/2.1.5"\n'
                    '"example.test","192.0.2.1SCALAR(0x56321acc4790)"8081","OSVDB-0","GET","/","Kept"\n'
                    '"example.test","192.0.2.1:8081","OSVDB-0","GET","/","Broken"\n', encoding="utf-8")
    with pytest.raises(PartialImportError) as err:
        NiktoParser().parse(str(path))
    assert str(err.value) == "Invalid Nikto CSV row 3: expected 7 columns, got 6"
    assert [f.title for f in err.value.findings] == ["Kept"]


def test_broken_nikto_json_is_an_error_and_not_read_as_csv(tmp_path):
    # A raw control character makes the JSON invalid. Read as CSV, the file gave 0 findings and exit code 0.
    source = tmp_path / "nikto.json"
    source.write_bytes(b'[{"host":"192.0.2.10","ip":"192.0.2.10","port":"80","vulnerabilities":'
                       b'[{"id":"1","method":"GET","url":"/","msg":"Header\x00missing"}]}]')
    with pytest.raises(ValueError, match="^Invalid Nikto JSON: Invalid control character at"):
        NiktoParser().parse(str(source))


@pytest.mark.parametrize(("suffix", "content"), [
    (".json", b'{"vulnerabilities":[{"id":"1","host":"192.0.2.5","msg":"Caf\xe9 header missing"}]}'),
    (".csv", b'"Nikto - v2.5.0/"\n"web.test","192.0.2.5","80","1","GET","/","Caf\xe9 header missing"\n'),
], ids=["json", "csv"])
def test_nikto_reads_invalid_utf8_as_latin1(tmp_path, suffix, content):
    # Even length: the old fallback decoded such bytes as UTF-16 and made up a "Nikto finding".
    content += b" " * (len(content) % 2)
    source = tmp_path / f"nikto{suffix}"
    source.write_bytes(content)
    (finding,) = NiktoParser().parse(str(source))
    assert finding.title == "Café header missing"
    assert finding.hosts[0].ip == "192.0.2.5"


def test_nikto_headerless_csv_with_bracketed_ipv6_is_still_csv(tmp_path):
    source = tmp_path / "nikto.csv"
    source.write_text("[2001:db8::1],443,1,High,Weak TLS\n", encoding="utf-8")
    (finding,) = NiktoParser().parse(str(source))
    assert finding.title == "Weak TLS"
    assert finding.severity == "High"


def _write(tmp_path, text, name="scan.txt"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _json(tmp_path, data):
    return NiktoParser().parse(_write(tmp_path, json.dumps(data), "scan.json"))


@pytest.mark.parametrize(("raw", "severity"), [
    ("critical", "Critical"), ("HIGH", "High"), ("Medium", "Medium"), ("low", "Low"),
    ("info", "Info"), (None, "Info"), ("bogus", "Info"),
])
def test_nikto_severity_mapping(tmp_path, raw, severity):
    item = {"id": "1", "ip": "192.0.2.5", "msg": "m"}
    if raw is not None:
        item["severity"] = raw
    assert [f.severity for f in _json(tmp_path, {"vulnerabilities": [item]})] == [severity]


def test_nikto_json_field_mapping(tmp_path):
    finding, = _json(tmp_path, {"vulnerabilities": [{
        "id": "000123", "ip": "192.0.2.5", "host": "www.test", "port": "8080", "msg": "Short",
        "description": "Long text", "url": "http://www.test:8080/a?b=1", "method": " get ",
    }]})
    assert (finding.title, finding.description, finding.source_tool) == ("Short", "Long text", "nikto")
    assert (finding.hosts[0].ip, finding.hosts[0].hostname, finding.hosts[0].port) == ("192.0.2.5", "www.test", 8080)
    assert finding.port == "8080/tcp"
    assert finding.identifiers == ["000123"]
    assert finding.references == ["http://www.test:8080/a?b=1"]
    assert [e.type for e in finding.evidence] == ["nikto"]
    assert "Long text" in finding.evidence[0].data
    obs, = finding.observations
    assert (obs.method, obs.location, obs.source_tool) == ("GET", "/a?b=1", "nikto")
    assert obs.host == "192.0.2.5"


def test_nikto_json_target_keys(tmp_path):
    finding, = _json(tmp_path, {"vulnerabilities": [{
        "id": "1", "targetip": "192.0.2.6", "targethostname": "t.test", "targetport": 443, "msg": "m",
    }]})
    assert (finding.hosts[0].ip, finding.hosts[0].hostname, finding.port) == ("192.0.2.6", "t.test", "443/tcp")


def test_nikto_json_host_without_ip_is_the_address(tmp_path):
    finding, = _json(tmp_path, {"vulnerabilities": [{"id": "1", "host": "192.0.2.7", "msg": "m"}]})
    assert (finding.hosts[0].ip, finding.hosts[0].hostname, finding.port) == ("192.0.2.7", None, None)


def test_nikto_json_without_host_is_unknown(tmp_path):
    finding, = _json(tmp_path, {"vulnerabilities": [{"id": "1", "msg": "m", "port": "x"}]})
    assert (finding.hosts[0].ip, finding.hosts[0].port, finding.port) == ("unknown", None, None)


@pytest.mark.parametrize(("item", "title", "description"), [
    ({"description": "only description"}, "only description", "only description"),
    ({"id": "000042"}, "000042", "000042"),
    ({"severity": "low"}, "Nikto finding", "Nikto finding"),
])
def test_nikto_title_fallbacks(tmp_path, item, title, description):
    finding, = _json(tmp_path, {"vulnerabilities": [{"ip": "192.0.2.5", **item}]})
    assert (finding.title, finding.description) == (title, description)


@pytest.mark.parametrize(("item", "location", "references"), [
    ({"uri": "/admin/"}, "/admin/", []),
    ({"namelink": "https://www.test/x"}, "/x", ["https://www.test/x"]),
    ({"url": "https://www.test"}, "/", ["https://www.test"]),
    ({"url": "HTTP://www.test/up"}, "HTTP://www.test/up", ["HTTP://www.test/up"]),
    ({}, None, []),
])
def test_nikto_url_keys(tmp_path, item, location, references):
    finding, = _json(tmp_path, {"vulnerabilities": [{"id": "1", "ip": "192.0.2.5", "msg": "m", **item}]})
    assert finding.observations[0].location == location
    assert finding.references == references
    assert finding.observations[0].method is None


def test_nikto_json_inherits_target_from_parents(tmp_path):
    findings = _json(tmp_path, [{"targetip": "192.0.2.8", "targethostname": "p.test", "targetport": "8443",
                                 "items": [{"id": "1", "msg": "a"}]},
                                {"scanDetails": {"host": "192.0.2.9", "vulnerabilities": [{"id": "2", "msg": "b"}]}}])
    assert [(f.title, f.hosts[0].ip, f.hosts[0].hostname, f.port) for f in findings] == [
        ("a", "192.0.2.8", "p.test", "8443/tcp"), ("b", "192.0.2.9", None, None)]


@pytest.mark.parametrize("key", ["vulnerabilities", "items"])
def test_nikto_json_list_containers_must_be_lists(tmp_path, key):
    with pytest.raises(ValueError) as exc:
        _json(tmp_path, {key: {"id": "1"}})
    assert str(exc.value) == f"Nikto '{key}' must be a list"


def test_nikto_json_entry_errors(tmp_path):
    with pytest.raises(PartialImportError) as exc:
        _json(tmp_path, {"vulnerabilities": [{}, "bad", {"id": "1", "msg": "kept"}, {}]})
    assert str(exc.value) == "Nikto entry must not be empty; Nikto entry must be an object"
    assert [f.title for f in exc.value.findings] == ["kept"]


@pytest.mark.parametrize("data", [{"other": []}, "text"])
def test_nikto_json_rejects_unknown_documents(tmp_path, data):
    with pytest.raises(ValueError) as exc:
        _json(tmp_path, data)
    assert str(exc.value) == "Not a valid Nikto JSON report"


def test_nikto_json_nesting_limit(tmp_path):
    def nested(levels):
        value: object = {"id": "1", "ip": "192.0.2.5", "msg": "deep"}
        for _ in range(levels):
            value = [value]
        return value

    assert [f.title for f in _json(tmp_path, nested(128))] == ["deep"]
    with pytest.raises(ValueError) as exc:
        _json(tmp_path, nested(129))
    assert str(exc.value) == "Nikto JSON nesting is too deep"


def test_nikto_csv_preamble_rows(tmp_path):
    path = _write(tmp_path, '\n\n  \n"Nikto - v2.1.6/2.1.5"\n'
                            '"www.test","192.0.2.1","80","OSVDB-3092","get","/admin/","First"\n'
                            '\n'
                            '"Nikto - v2.1.6/2.1.5"\n'
                            '"","192.0.2.1","80","","","","Apache banner"\n'
                            '"www.test","","80","","","","Apache banner"\n'
                            '"www.test","192.0.2.1","443","000002","","","Second"\n')
    findings = NiktoParser().parse(path)
    assert [(f.title, f.hosts[0].ip, f.hosts[0].hostname, f.port, f.identifiers) for f in findings] == [
        ("First", "192.0.2.1", "www.test", "80/tcp", ["OSVDB-3092"]),
        ("Second", "192.0.2.1", "www.test", "443/tcp", ["000002"]),
    ]
    assert (findings[0].observations[0].method, findings[0].observations[0].location) == ("GET", "/admin/")


def test_nikto_csv_preamble_row_errors(tmp_path):
    path = _write(tmp_path, '"Nikto - v2.1.6"\n'
                            '"www.test","192.0.2.1","80","1","GET","/","Kept"\n'
                            '"www.test","192.0.2.1","80","2","GET","/",""\n'
                            '"a","b"\n')
    with pytest.raises(PartialImportError) as exc:
        NiktoParser().parse(path)
    assert str(exc.value) == "Invalid Nikto CSV row 3; Invalid Nikto CSV row 4: expected 7 columns, got 2"
    assert [f.title for f in exc.value.findings] == ["Kept"]


def test_nikto_csv_without_header(tmp_path):
    path = _write(tmp_path, "192.0.2.1,8080,000003,high,Short,Long text\n192.0.2.2,80,000004,low,Two,\n")
    findings = NiktoParser().parse(path)
    assert [(f.hosts[0].ip, f.port, f.identifiers, f.severity, f.title, f.description) for f in findings] == [
        ("192.0.2.1", "8080/tcp", ["000003"], "High", "Short", "Long text"),
        ("192.0.2.2", "80/tcp", ["000004"], "Low", "Two", "Two"),
    ]


@pytest.mark.parametrize("header", ["Host,Port,ID,Severity,Description", "IP,Port,ID,Severity,Description",
                                    "Target,Port,ID,Severity,Msg"])
def test_nikto_csv_with_header(tmp_path, header):
    path = _write(tmp_path, f"{header}\n192.0.2.1,443,000005,medium,Header row\n")
    finding, = NiktoParser().parse(path)
    assert (finding.port, finding.identifiers, finding.severity, finding.title) == (
        "443/tcp", ["000005"], "Medium", "Header row")


def test_nikto_csv_with_header_row_errors(tmp_path):
    path = _write(tmp_path, "host,port,msg\n192.0.2.1,80,ok\n,,\n192.0.2.1,80\n192.0.2.1,80,a,b\n")
    with pytest.raises(PartialImportError) as exc:
        NiktoParser().parse(path)
    assert str(exc.value) == "Invalid Nikto CSV row 4; Invalid Nikto CSV row 5"
    assert [f.title for f in exc.value.findings] == ["ok"]


def test_nikto_csv_without_header_row_errors(tmp_path):
    path = _write(tmp_path, "192.0.2.1,80,1,low,ok,d\n192.0.2.1,80,1,low,ok,d,extra\n")
    with pytest.raises(PartialImportError) as exc:
        NiktoParser().parse(path)
    assert str(exc.value) == "Invalid Nikto CSV row 2"


def test_nikto_xml_field_mapping(tmp_path):
    path = _write(tmp_path, '<niktoscan><scandetails targetip="192.0.2.10" targethostname="web.test" '
                            'targetport="8080"><item id="999986" method="POST"><description>Desc</description>'
                            '<uri>/login</uri><namelink>http://web.test:8080/login</namelink>'
                            '<references>https://ref.test/1</references></item></scandetails></niktoscan>',
                  "scan.xml")
    finding, = NiktoParser().parse(path)
    assert (finding.title, finding.identifiers, finding.port) == ("Desc", ["999986"], "8080/tcp")
    assert (finding.hosts[0].ip, finding.hosts[0].hostname) == ("192.0.2.10", "web.test")
    assert (finding.observations[0].method, finding.observations[0].location) == ("POST", "/login")
    assert sorted(finding.references) == ["http://web.test:8080/login", "https://ref.test/1"]


def test_nikto_xml_scandetails_root_and_fallbacks(tmp_path):
    path = _write(tmp_path, '<scandetails targetport="x"><host>192.0.2.11</host>'
                            '<item id="1">Text only</item><item id="2"/></scandetails>', "scan.xml")
    findings = NiktoParser().parse(path)
    assert [(f.title, f.hosts[0].ip, f.port) for f in findings] == [
        ("Text only", "192.0.2.11", None), ("Nikto finding", "192.0.2.11", None)]


def test_nikto_xml_namespaced_root(tmp_path):
    path = _write(tmp_path, '<n:niktoscan xmlns:n="urn:x"><scandetails targetip="192.0.2.12">'
                            '<item id="1"><description>D</description></item></scandetails></n:niktoscan>',
                  "scan.xml")
    assert [(f.title, f.hosts[0].ip) for f in NiktoParser().parse(path)] == [("D", "192.0.2.12")]


def test_nikto_xml_items_outside_scandetails(tmp_path):
    path = _write(tmp_path, '<niktoscan host="192.0.2.13"><item id="7"><description>Loose</description></item>'
                            '<item id="8">Plain</item></niktoscan>', "scan.xml")
    findings = NiktoParser().parse(path)
    assert [(f.title, f.identifiers, f.hosts[0].ip) for f in findings] == [
        ("Loose", ["7"], "192.0.2.13"), ("Plain", ["8"], "192.0.2.13")]


def test_nikto_xml_loose_items_without_host(tmp_path):
    path = _write(tmp_path, '<niktoscan><item id="7"><description>Loose</description></item></niktoscan>',
                  "scan.xml")
    assert [f.hosts[0].ip for f in NiktoParser().parse(path)] == ["unknown"]


def test_nikto_truncated_xml_keeps_complete_items(tmp_path):
    path = _write(tmp_path, '<niktoscan><scandetails targetip="192.0.2.14"><item id="1"><description>Done'
                            '</description></item><item id="2"><description>Cut', "scan.xml")
    with pytest.raises(PartialImportError) as exc:
        NiktoParser().parse(path)
    assert str(exc.value).startswith("Invalid Nikto XML: ")
    assert [f.title for f in exc.value.findings] == ["Done"]


def test_nikto_xml_unexpected_root(tmp_path):
    with pytest.raises(ValueError) as exc:
        NiktoParser().parse(_write(tmp_path, "<other/>", "scan.xml"))
    assert str(exc.value) == "Not a valid Nikto XML report: unexpected root 'other'"


def test_nikto_split_scalar_field_port_bounds():
    assert split_scalar_field('192.0.2.1SCALAR(0x1)1"') == ("192.0.2.1", "1")
    assert split_scalar_field('192.0.2.1SCALAR(0x1)65535"') == ("192.0.2.1", "65535")
    assert split_scalar_field('192.0.2.1SCALAR(0x1)0"') is None
    assert split_scalar_field('192.0.2.1SCALAR(0x1)65536"') is None
