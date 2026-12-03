"""ZAP field mapping. Expected values are literals from the XML written in each test."""
import pytest

from scanfuse.parsers.zap import ZapParser


def _parse(tmp_path, sites):
    path = tmp_path / "zap.xml"
    path.write_text(f'<OWASPZAPReport version="2.14.0">{sites}</OWASPZAPReport>', encoding="utf-8")
    return ZapParser().parse(str(path))


ALERT = (
    "<alertitem><pluginid>10021</pluginid><alert>Old name</alert><name>X-Content-Type-Options Missing</name>"
    "<riskcode>3</riskcode><desc>&lt;p&gt;The header is missing.&lt;/p&gt;</desc>"
    "<instances><instance><uri>https://web.test/a?b=1</uri><method>get</method><param>b</param>"
    "<attack>x</attack><evidence>e</evidence><otherinfo>inst info</otherinfo></instance></instances>"
    "<otherinfo>&lt;p&gt;Alert info&lt;/p&gt;</otherinfo>"
    "<solution>&lt;p&gt;Set the header.&lt;/p&gt;</solution>"
    "<reference>&lt;p&gt;https://ref.test/1 CVE-2024-0001&lt;/p&gt;</reference>"
    "<cweid>693</cweid><wascid>15</wascid></alertitem>"
)


def test_zap_field_mapping(tmp_path):
    finding, = _parse(tmp_path, f'<site host="192.0.2.5" port="8443"><alerts>{ALERT}</alerts></site>')
    assert (finding.title, finding.severity, finding.source_tool) == ("X-Content-Type-Options Missing", "High", "zap")
    assert finding.description == "The header is missing."
    assert finding.remediation == "Set the header."
    assert finding.port == "8443/tcp"
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("192.0.2.5", None)]
    assert finding.identifiers == ["zap-plugin:10021", "CWE-693", "WASC-15", "CVE-2024-0001"]
    assert finding.references == ["https://ref.test/1"]
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("http-request", "Request: get https://web.test/a?b=1\nParameter: b\nAttack: x\nEvidence: e\n"
                         "Other info: inst info"),
        ("other-info", "Alert info"),
    ]
    obs, = finding.observations
    assert (obs.host, obs.method, obs.location, obs.source_tool) == ("192.0.2.5", "GET", "/a?b=1 [b parameter]", "zap")


def test_zap_minimal_alert_defaults(tmp_path):
    finding, = _parse(tmp_path, '<site><alerts><alertitem><instances><instance/></instances></alertitem>'
                                "</alerts></site>")
    assert (finding.title, finding.severity, finding.description, finding.remediation) == (
        "Unknown Vulnerability", "Info", "", None)
    assert (finding.port, finding.identifiers, finding.references, finding.evidence) == (None, [], [], [])
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("unknown", None)]
    assert [(o.method, o.location) for o in finding.observations] == [(None, None)]


@pytest.mark.parametrize(("riskcode", "severity"), [
    ("0", "Info"), ("1", "Low"), ("2", "Medium"), ("3", "High"), ("4", "Info"),
])
def test_zap_risk_mapping(tmp_path, riskcode, severity):
    finding, = _parse(tmp_path, f'<site host="192.0.2.5"><alerts><alertitem><name>n</name>'
                                f"<riskcode>{riskcode}</riskcode></alertitem></alerts></site>")
    assert finding.severity == severity


@pytest.mark.parametrize(("attrs", "ip", "hostname", "port"), [
    ('host="web.test" port="80"', "unknown", "web.test", "80/tcp"),
    ('host="unknown" port="0"', "unknown", None, None),
    ('host="" port=""', "unknown", None, None),
    ('host="2001:db8::1"', "2001:db8::1", None, None),
])
def test_zap_site_host_and_port(tmp_path, attrs, ip, hostname, port):
    finding, = _parse(tmp_path, f"<site {attrs}><alerts><alertitem><name>n</name></alertitem></alerts></site>")
    assert ([(h.ip, h.hostname) for h in finding.hosts], finding.port) == ([(ip, hostname)], port)


def test_zap_legacy_alert_without_instances(tmp_path):
    finding, = _parse(tmp_path, '<site host="192.0.2.5"><alerts><alertitem><alert>Legacy</alert>'
                                "<uri>https://web.test</uri><param>q</param><otherinfo>info</otherinfo>"
                                "<wascid>0</wascid></alertitem></alerts></site>")
    assert finding.title == "Legacy"
    assert [(o.method, o.location) for o in finding.observations] == [(None, "/ [q parameter]")]
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("http-request", "Request: https://web.test\nParameter: q"), ("other-info", "info")]
    assert finding.identifiers == []


def test_zap_sites_without_alerts_are_skipped(tmp_path):
    findings = _parse(tmp_path, '<site host="192.0.2.4"/><site host="192.0.2.5"><alerts>'
                                "<alertitem><name>a</name></alertitem><alertitem><name>b</name></alertitem>"
                                "</alerts></site>")
    assert [(f.title, f.hosts[0].ip) for f in findings] == [("a", "192.0.2.5"), ("b", "192.0.2.5")]


def test_zap_errors(tmp_path):
    other = tmp_path / "other.xml"
    other.write_text("<other/>", encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        ZapParser().parse(str(other))
    assert str(exc.value) == "Not a valid ZAP XML file (missing <OWASPZAPReport> root tag)"
