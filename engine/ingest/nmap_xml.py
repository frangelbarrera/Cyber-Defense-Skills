"""Bounded, offline parser for operator-supplied Nmap XML scan results.

This module never starts Nmap, opens sockets, follows instructions in imported
fields, executes NSE output, or declares vulnerability applicability. XML values
are untrusted observations and source authenticity is not established.
"""
from __future__ import annotations

import io
import ipaddress
import re
from typing import Any

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

MAX_HOSTS = 10_000
MAX_PORTS = 100_000
MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_TEXT_CHARS = 512
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 250_000
_ALLOWED_HOST_STATES = frozenset({"up", "down", "unknown"})
_ALLOWED_PORT_STATES = frozenset({
    "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"
})
_ALLOWED_PROTOCOLS = frozenset({"tcp", "udp", "sctp"})
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


class NmapXmlError(ValueError):
    """Raised when an imported Nmap XML document is malformed or over budget."""


class _ParseState:
    def __init__(self) -> None:
        self.root_seen = False
        self.root_version = ""
        self.hosts: list[dict[str, Any]] = []
        self.total_ports = 0
        self.total_elements = 0
        self.stack: list[Any] = []


def _bounded_text(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise NmapXmlError(f"{field} must be text")
    if len(value) > MAX_TEXT_CHARS:
        raise NmapXmlError(f"{field} exceeds the {MAX_TEXT_CHARS}-character limit")
    return "".join(char for char in value if char >= " " or char in "\t\n\r")


def _ensure_bounded_utf8_size(text: str) -> None:
    """Measure UTF-8 input incrementally, stopping without a full-size copy."""
    total = 0
    try:
        for start in range(0, len(text), 8192):
            total += len(text[start : start + 8192].encode("utf-8"))
            if total > MAX_INPUT_BYTES:
                raise NmapXmlError("Nmap XML input exceeds 20 MiB")
    except UnicodeEncodeError as exc:
        raise NmapXmlError("Nmap XML input contains invalid Unicode text") from exc


def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _single_child(element: Any, name: str, *, required: bool = False) -> Any | None:
    nodes = element.findall(name)
    if len(nodes) > 1:
        raise NmapXmlError(f"element contains duplicate {name} nodes")
    if required and not nodes:
        raise NmapXmlError(f"element is missing required {name} node")
    return nodes[0] if nodes else None


def _host_status(element: Any) -> str:
    node = _single_child(element, "status", required=True)
    if node is None:
        raise NmapXmlError("element is missing required status node")
    state = node.get("state", "unknown")
    if state not in _ALLOWED_HOST_STATES:
        raise NmapXmlError("host status contains an unsupported state")
    return state


def _validate_address(address: str, address_type: str) -> None:
    if address_type in ("ipv4", "ipv6"):
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise NmapXmlError("host address is not a valid IP address") from exc
        if parsed.version != (4 if address_type == "ipv4" else 6):
            raise NmapXmlError("host address type does not match its IP address")
    elif address_type == "mac":
        if _MAC.fullmatch(address) is None:
            raise NmapXmlError("host MAC address is invalid")
    else:
        raise NmapXmlError("host address type is not supported")


def _address_record(node: Any) -> dict[str, str] | None:
    address = node.get("addr")
    address_type = node.get("addrtype")
    if not isinstance(address, str) or not isinstance(address_type, str):
        raise NmapXmlError("host address is missing addr or addrtype")
    if address_type not in ("ipv4", "ipv6", "mac"):
        return None
    _validate_address(address, address_type)
    record = {"value": _bounded_text(address, "address"), "type": address_type}
    vendor = node.get("vendor")
    if vendor:
        record["vendor"] = _bounded_text(vendor, "address vendor")
    return record


def _host_addresses(element: Any) -> list[dict[str, str]]:
    addresses: list[dict[str, str]] = []
    for node in element.findall("address"):
        record = _address_record(node)
        if record is not None:
            addresses.append(record)
            if len(addresses) > 16:
                raise NmapXmlError("host contains too many addresses")
    return addresses


def _hostnames(element: Any) -> list[str]:
    values: list[str] = []
    container = _single_child(element, "hostnames")
    if container is None:
        return values
    for node in container.findall("hostname"):
        name = node.get("name")
        if name:
            values.append(_bounded_text(name, "hostname"))
            if len(values) > 32:
                raise NmapXmlError("host contains too many hostnames")
    return values


def _service_record(node: Any) -> dict[str, Any]:
    service: dict[str, Any] = {}
    for key in ("name", "product", "version", "extrainfo", "method"):
        value = node.get(key)
        if value:
            service[key] = _bounded_text(value, f"service {key}")
    confidence = node.get("conf")
    if confidence is not None:
        if not confidence.isdecimal() or len(confidence) > 2 or not 0 <= int(confidence) <= 10:
            raise NmapXmlError("service confidence must be an integer from 0 through 10")
        service["confidence"] = int(confidence)
    cpe_nodes = node.findall("cpe")
    if len(cpe_nodes) > 16:
        raise NmapXmlError("service contains too many CPE values")
    cpes = []
    for cpe in cpe_nodes:
        cpe_text = _bounded_text(cpe.text or "", "service CPE")
        if cpe_text.strip():
            cpes.append(cpe_text)
    if cpes:
        service["cpes"] = cpes
    return service


def _port_record(node: Any) -> dict[str, Any]:
    raw_id = node.get("portid")
    protocol = node.get("protocol")
    if not isinstance(raw_id, str) or not raw_id.isdecimal() or len(raw_id) > 5:
        raise NmapXmlError("port id must be a decimal integer")
    port_id = int(raw_id)
    if not 1 <= port_id <= 65535:
        raise NmapXmlError("port id must be from 1 through 65535")
    if protocol not in _ALLOWED_PROTOCOLS:
        raise NmapXmlError("port protocol is not supported")
    state_node = _single_child(node, "state", required=True)
    if state_node is None:
        raise NmapXmlError("element is missing required state node")
    state = state_node.get("state")
    if state not in _ALLOWED_PORT_STATES:
        raise NmapXmlError("port is missing a recognized state")
    service_node = _single_child(node, "service")
    service = _service_record(service_node) if service_node is not None else {}
    return {
        "port": port_id,
        "protocol": protocol,
        "state": state,
        "service": service,
        "vulnerability_applicability": "not_assessed",
    }


def _host_ports(element: Any, remaining_budget: int) -> list[dict[str, Any]]:
    ports_node = _single_child(element, "ports")
    if ports_node is None:
        return []
    nodes = ports_node.findall("port")
    if len(nodes) > remaining_budget:
        raise NmapXmlError(f"Nmap XML exceeds the limit of {MAX_PORTS} ports")
    return [_port_record(node) for node in nodes]


def _host_record(element: Any, remaining_port_budget: int) -> tuple[dict[str, Any], int]:
    ports = _host_ports(element, remaining_port_budget)
    host = {
        "status": _host_status(element),
        "addresses": _host_addresses(element),
        "hostnames": _hostnames(element),
        "start_time": _bounded_text(element.get("starttime", ""), "host start time"),
        "end_time": _bounded_text(element.get("endtime", ""), "host end time"),
    }
    if ports:
        host["ports"] = ports
    return host, len(ports)


def _begin_element(state: _ParseState, element: Any) -> None:
    stack = state.stack
    stack.append(element)
    state.total_elements += 1
    if len(stack) > MAX_XML_DEPTH:
        raise NmapXmlError(f"Nmap XML exceeds the {MAX_XML_DEPTH}-level depth limit")
    if state.total_elements > MAX_XML_ELEMENTS:
        raise NmapXmlError(f"Nmap XML exceeds the {MAX_XML_ELEMENTS}-element limit")
    if state.root_seen:
        return
    state.root_seen = True
    if _local_name(element.tag) != "nmaprun" or element.get("scanner") != "nmap":
        raise NmapXmlError("document root must be an Nmap nmaprun element")
    state.root_version = _bounded_text(element.get("version", ""), "Nmap version")


def _record_host(state: _ParseState, element: Any) -> None:
    if len(state.stack) != 2 or _local_name(state.stack[0].tag) != "nmaprun":
        raise NmapXmlError("host elements must be direct children of nmaprun")
    record, count = _host_record(element, MAX_PORTS - state.total_ports)
    state.hosts.append(record)
    state.total_ports += count
    if len(state.hosts) > MAX_HOSTS:
        raise NmapXmlError(f"Nmap XML exceeds the limit of {MAX_HOSTS} hosts")
    if state.total_ports > MAX_PORTS:
        raise NmapXmlError(f"Nmap XML exceeds the limit of {MAX_PORTS} ports")


def _inside_host(stack: list[Any]) -> bool:
    return any(_local_name(parent.tag) == "host" for parent in stack[:-1])


def _end_element(state: _ParseState, element: Any) -> None:
    stack = state.stack
    if not stack or stack[-1] is not element:
        raise NmapXmlError("Nmap XML structure is inconsistent")
    name = _local_name(element.tag)
    if name == "host":
        _record_host(state, element)
        element.clear()
        stack[-2].remove(element)
    elif not _inside_host(stack):
        element.clear()
        if len(stack) > 1:
            stack[-2].remove(element)
    stack.pop()


def _check_namespace(element: Any) -> None:
    if isinstance(element.tag, str) and "}" in element.tag:
        raise NmapXmlError("namespace-qualified Nmap XML elements are not supported")


def parse_nmap_xml(text: str) -> dict[str, Any]:
    """Parse a bounded Nmap XML document without interpreting script output."""
    if not isinstance(text, str):
        raise NmapXmlError("Nmap XML input must be text")
    _ensure_bounded_utf8_size(text)
    state = _ParseState()
    try:
        events = ElementTree.iterparse(
            io.StringIO(text), events=("start", "end"),
            forbid_dtd=True, forbid_entities=True, forbid_external=True,
        )
        for event, element in events:
            _check_namespace(element)
            if event == "start":
                _begin_element(state, element)
            else:
                _end_element(state, element)
    except NmapXmlError:
        raise
    except (DefusedXmlException, ElementTree.ParseError, ValueError, TypeError) as exc:
        raise NmapXmlError(f"Nmap XML is malformed or contains prohibited XML constructs: {exc}") from exc

    if not state.root_seen:
        raise NmapXmlError("Nmap XML document is empty")
    return {
        "scanner": "nmap",
        "scanner_version": state.root_version,
        "hosts": state.hosts,
        "host_count": len(state.hosts),
        "port_count": state.total_ports,
        "limits": {
            "max_bytes": MAX_INPUT_BYTES,
            "max_hosts": MAX_HOSTS,
            "max_ports": MAX_PORTS,
            "max_depth": MAX_XML_DEPTH,
            "max_elements": MAX_XML_ELEMENTS,
            "max_text_chars": MAX_TEXT_CHARS,
        },
        "interpretation": (
            "Imported scanner output only. No scan was started. Host, port, service, version and CPE values "
            "are untrusted observations from the file. This importer does not confirm vulnerability applicability."
        ),
    }
