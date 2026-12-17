from __future__ import annotations

import pytest

from engine.ingest import nmap_xml
from engine.ingest.nmap_xml import NmapXmlError, parse_nmap_xml

VALID_XML = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95">
  <host starttime="1" endtime="2">
    <status state="up" />
    <address addr="192.0.2.10" addrtype="ipv4" />
    <hostnames><hostname name="lab.example" type="user" /></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" />
        <service name="https" product="Example Server" version="1.2" conf="10">
          <cpe>cpe:/a:example:server:1.2</cpe>
          <script id="ignored" output="untrusted script output" />
        </service>
      </port>
    </ports>
  </host>
</nmaprun>'''


def test_parse_nmap_xml_yields_bounded_host_port_service_and_cpe_observations():
    result = parse_nmap_xml(VALID_XML)
    assert result["scanner"] == "nmap"
    assert result["scanner_version"] == "7.95"
    assert result["host_count"] == 1
    assert result["port_count"] == 1
    host = result["hosts"][0]
    assert host["status"] == "up"
    assert host["addresses"] == [{"value": "192.0.2.10", "type": "ipv4"}]
    assert host["hostnames"] == ["lab.example"]
    assert host["ports"][0] == {
        "port": 443,
        "protocol": "tcp",
        "state": "open",
        "service": {
            "name": "https",
            "product": "Example Server",
            "version": "1.2",
            "confidence": 10,
            "cpes": ["cpe:/a:example:server:1.2"],
        },
        "vulnerability_applicability": "not_assessed",
    }
    assert "untrusted script output" not in str(result)
    assert "No scan was started" in result["interpretation"]


@pytest.mark.parametrize(
    "xml",
    [
        "<nmaprun scanner='nmap'><host>",
        "<root scanner='nmap'></root>",
        "<nmaprun scanner='other'></nmaprun>",
        "<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>"
        "<nmaprun scanner='nmap'><host><hostnames><hostname name='&xxe;'/></hostnames></host></nmaprun>",
        "<!DOCTYPE nmaprun SYSTEM 'http://127.0.0.1/never-fetch'>"
        "<nmaprun scanner='nmap'></nmaprun>",
    ],
)
def test_parse_nmap_xml_rejects_malformed_or_dangerous_documents(xml):
    with pytest.raises(NmapXmlError):
        parse_nmap_xml(xml)


def test_parse_nmap_xml_rejects_namespaced_documents_without_data_loss():
    xml = VALID_XML.replace(
        '<nmaprun scanner="nmap"',
        '<nmaprun xmlns="urn:example:nmap" scanner="nmap"',
    )
    with pytest.raises(NmapXmlError, match="namespace-qualified"):
        parse_nmap_xml(xml)


def test_parse_nmap_xml_rejects_invalid_addresses_and_port_values():
    invalid_ip = VALID_XML.replace("192.0.2.10", "999.0.2.10")
    invalid_port = VALID_XML.replace('portid="443"', 'portid="70000"')
    with pytest.raises(NmapXmlError, match="valid IP"):
        parse_nmap_xml(invalid_ip)
    with pytest.raises(NmapXmlError, match="1 through 65535"):
        parse_nmap_xml(invalid_port)


def test_parse_nmap_xml_enforces_host_and_port_count_limits(monkeypatch):
    monkeypatch.setattr(nmap_xml, "MAX_HOSTS", 1)
    two_hosts = (
        '<nmaprun scanner="nmap"><host><status state="up"/></host>'
        '<host><status state="up"/></host></nmaprun>'
    )
    with pytest.raises(NmapXmlError, match="limit of 1 hosts"):
        parse_nmap_xml(two_hosts)

    monkeypatch.setattr(nmap_xml, "MAX_HOSTS", 10_000)
    monkeypatch.setattr(nmap_xml, "MAX_PORTS", 1)
    two_ports = (
        '<nmaprun scanner="nmap"><host><status state="up"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/></port>'
        '<port protocol="tcp" portid="81"><state state="closed"/></port>'
        '</ports></host></nmaprun>'
    )
    with pytest.raises(NmapXmlError, match="limit of 1 ports"):
        parse_nmap_xml(two_ports)


def test_parse_nmap_xml_rejects_input_over_byte_limit(monkeypatch):
    monkeypatch.setattr(nmap_xml, "MAX_INPUT_BYTES", 32)
    with pytest.raises(NmapXmlError, match="20 MiB"):
        parse_nmap_xml(VALID_XML)


@pytest.mark.parametrize(
    "xml",
    [
        VALID_XML.replace('<status state="up" />', '<status state="up"/><status state="down"/>'),
        VALID_XML.replace('</ports>', '</ports><ports/>'),
        VALID_XML.replace('<state state="open" />', '<state state="open"/><state state="closed"/>'),
        VALID_XML.replace('<service name="https"', '<service name="first"/><service name="https"'),
    ],
)
def test_parse_nmap_xml_rejects_duplicate_structural_nodes(xml):
    with pytest.raises(NmapXmlError, match="duplicate"):
        parse_nmap_xml(xml)


def test_parse_nmap_xml_rejects_oversized_text_instead_of_truncating():
    xml = VALID_XML.replace('product="Example Server"', f'product="{"x" * (nmap_xml.MAX_TEXT_CHARS + 1)}"')
    with pytest.raises(NmapXmlError, match="character limit"):
        parse_nmap_xml(xml)


def test_parse_nmap_xml_rejects_oversized_blank_cpe_text():
    xml = VALID_XML.replace(
        "cpe:/a:example:server:1.2", " " * (nmap_xml.MAX_TEXT_CHARS + 1)
    )
    with pytest.raises(NmapXmlError, match="character limit"):
        parse_nmap_xml(xml)


def test_parse_nmap_xml_converts_invalid_unicode_to_typed_error():
    with pytest.raises(NmapXmlError, match="invalid Unicode"):
        parse_nmap_xml("<nmaprun scanner='nmap'>\ud800</nmaprun>")


def test_parse_nmap_xml_enforces_depth_and_total_element_quotas(monkeypatch):
    monkeypatch.setattr(nmap_xml, "MAX_XML_DEPTH", 5)
    with pytest.raises(NmapXmlError, match="depth limit"):
        parse_nmap_xml(VALID_XML)

    monkeypatch.setattr(nmap_xml, "MAX_XML_DEPTH", 64)
    monkeypatch.setattr(nmap_xml, "MAX_XML_ELEMENTS", 3)
    with pytest.raises(NmapXmlError, match="element limit"):
        parse_nmap_xml(VALID_XML)
