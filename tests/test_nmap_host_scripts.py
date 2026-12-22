from scanfuse.parsers.nmap import NmapParser

SCAN = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports>
<hostscript>
<script id="smb-vuln-ms17-010" output="&#xa;  VULNERABLE:&#xa;  State: VULNERABLE"/>
<script id="smb2-time"><elem key="date">2026-12-01</elem></script>
<script id="smb-vuln-ms10-054" output=""/>
</hostscript></host></nmaprun>
"""


def test_host_scripts_become_findings(tmp_path):
    path = tmp_path / "scan.xml"
    path.write_text(SCAN, encoding="utf-8")

    findings = NmapParser().parse(str(path))

    assert [(f.title, f.severity, f.port, f.evidence[0].data) for f in findings[1:]] == [
        ("Host Script: smb-vuln-ms17-010", "Info", None, "VULNERABLE:\n  State: VULNERABLE"),
        ("Host Script: smb2-time", "Info", None, "date: 2026-12-01"),
    ]
    assert all(f.hosts[0].ip == "10.0.0.5" for f in findings)
