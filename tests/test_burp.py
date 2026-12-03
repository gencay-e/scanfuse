"""Burp field mapping. Expected values are literals from the XML written in each test."""
import base64

import pytest

from scanfuse.parsers.burp import BurpParser


def _parse(tmp_path, issues):
    path = tmp_path / "burp.xml"
    path.write_text(f'<issues burpVersion="2023.1">{issues}</issues>', encoding="utf-8")
    return BurpParser().parse(str(path))


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def test_burp_field_mapping(tmp_path):
    finding, = _parse(tmp_path, (
        "<issue><type>1049088</type><name>SQL &lt;b&gt;injection&lt;/b&gt;</name>"
        '<host ip="192.0.2.5">https://web.test</host><path>/search</path><location>/search [q parameter]</location>'
        "<severity>High</severity><confidence>Firm</confidence>"
        "<issueBackground>&lt;p&gt;Background.&lt;/p&gt;</issueBackground><issueDetail>Detail.</issueDetail>"
        "<remediationBackground>Fix in general.</remediationBackground><remediationDetail>Fix here.</remediationDetail>"
        "<references>https://ref.test/1 CVE-2024-0001</references>"
        "<vulnerabilityClassifications>CWE-89: SQL https://cwe.test/89</vulnerabilityClassifications>"
        f'<requestresponse><request base64="true" method="post">{_b64("POST /search HTTP/1.1")}</request>'
        f'<response base64="true">{_b64("HTTP/1.1 500")}</response></requestresponse></issue>'
    ))
    assert (finding.title, finding.severity, finding.source_tool) == ("SQL injection", "High", "burp")
    assert (finding.description, finding.remediation) == ("Detail.\n\nBackground.", "Fix in general.\n\nFix here.")
    assert [(h.ip, h.hostname) for h in finding.hosts] == [("192.0.2.5", "web.test")]
    assert finding.port == "443/tcp"
    assert finding.identifiers == ["burp-type:1049088", "CWE-89", "CVE-2024-0001"]
    assert finding.references == ["https://ref.test/1", "https://cwe.test/89"]
    assert [(e.type, e.data) for e in finding.evidence] == [
        ("path", "/search"),
        ("burp-details", "Confidence: Firm\nLocation: /search [q parameter]"),
        ("http-request", "Request:\nPOST /search HTTP/1.1\n\nResponse:\nHTTP/1.1 500"),
    ]
    obs, = finding.observations
    assert (obs.host, obs.method, obs.location, obs.source_tool) == (
        "192.0.2.5", "POST", "/search [q parameter]", "burp")


@pytest.mark.parametrize(("raw", "severity"), [
    ("Critical", "Critical"), ("High", "High"), ("Medium", "Medium"), ("Low", "Low"), ("Information", "Info"),
    ("False positive", "Info"), ("odd", "Info"), (None, "Info"),
])
def test_burp_severity_mapping(tmp_path, raw, severity):
    tag = "" if raw is None else f"<severity>{raw}</severity>"
    finding, = _parse(tmp_path, f"<issue><name>n</name>{tag}</issue>")
    assert finding.severity == severity


def test_burp_minimal_issue_defaults(tmp_path):
    finding, = _parse(tmp_path, "<issue/>")
    assert (finding.title, finding.description, finding.remediation, finding.port) == (
        "Unknown Vulnerability", "", None, None)
    assert ([(h.ip, h.hostname) for h in finding.hosts], finding.evidence, finding.identifiers) == (
        [("unknown", None)], [], [])
    assert [(o.method, o.location) for o in finding.observations] == [(None, None)]


@pytest.mark.parametrize(("host", "ip", "hostname", "port"), [
    ('<host ip="192.0.2.5">http://web.test</host>', "192.0.2.5", "web.test", "80/tcp"),
    ('<host ip="192.0.2.5">https://web.test:8443</host>', "192.0.2.5", "web.test", "8443/tcp"),
    ('<host ip="">web.test</host>', "unknown", "web.test", None),
    ('<host ip="192.0.2.5">ftp://web.test</host>', "192.0.2.5", "ftp://web.test", None),
    ('<host ip="192.0.2.5"/>', "192.0.2.5", None, None),
])
def test_burp_host_and_port(tmp_path, host, ip, hostname, port):
    finding, = _parse(tmp_path, f"<issue><name>n</name>{host}</issue>")
    assert ([(h.ip, h.hostname) for h in finding.hosts], finding.port) == ([(ip, hostname)], port)


def test_burp_location_and_confidence_evidence(tmp_path):
    findings = _parse(tmp_path, "<issue><name>a</name><path>/p</path><location>/p</location></issue>"
                                "<issue><name>b</name><location>/l</location></issue>"
                                "<issue><name>c</name><confidence>Certain</confidence></issue>")
    assert [[(e.type, e.data) for e in f.evidence] for f in findings] == [
        [("path", "/p")], [("burp-details", "Location: /l")], [("burp-details", "Confidence: Certain")]]
    assert [f.observations[0].location for f in findings] == ["/p", "/l", None]


def test_burp_plain_and_invalid_base64_messages(tmp_path):
    finding, = _parse(tmp_path, (
        "<issue><name>n</name>"
        "<requestresponse><request>GET /a HTTP/1.1</request><response>HTTP/1.1 200</response></requestresponse>"
        '<requestresponse><request base64="true">get /b HTTP/1.1</request>'
        '<response base64="true">SGk=$</response></requestresponse>'
        f'<requestresponse><response base64="true">{_b64("only")}</response></requestresponse>'
        "<requestresponse><request/></requestresponse></issue>"
    ))
    assert [e.data for e in finding.evidence] == [
        "Request:\nGET /a HTTP/1.1\n\nResponse:\nHTTP/1.1 200",
        "Request:\nget /b HTTP/1.1\n\nResponse:\nSGk=$",
        "Response:\nonly",
    ]
    assert finding.observations[0].method == "GET"


def test_burp_mixed_methods_have_no_method(tmp_path):
    finding, = _parse(tmp_path, "<issue><name>n</name>"
                                "<requestresponse><request>GET /a HTTP/1.1</request></requestresponse>"
                                '<requestresponse><request method=" put ">x</request></requestresponse></issue>')
    assert finding.observations[0].method is None


def test_burp_errors(tmp_path):
    other = tmp_path / "other.xml"
    other.write_text("<other/>", encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        BurpParser().parse(str(other))
    assert str(exc.value) == "Not a valid Burp XML file (missing <issues> root tag)"
