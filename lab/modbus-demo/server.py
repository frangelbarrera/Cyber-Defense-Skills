#!/usr/bin/env python3
"""Minimal Modbus/TCP demo server for DETECTION VALIDATION ONLY.

CYBER-DEFENSE-SKILLS lab component. This container emulates a small Modbus/TCP
slave (like an OpenPLC runtime) so you can validate YOUR OWN sensors (IDS,
protocol loggers, flow monitors) against realistic OT traffic IN AN ISOLATED
LAB. It implements just enough of the protocol to be a detection target:
read holding registers (fc 3), write single register (fc 6), write multiple
registers (fc 16). Every request is logged as JSON to stdout so the lab also
serves as ground truth for what "should have been detected".

This is NOT part of the assessment engine. The engine never opens network
connections; this lab is a standalone, clearly-scoped validation aid.

Boundaries (do not remove):
  - Run it only inside an isolated lab network (docker compose does this).
  - Never expose it to production segments. It advertises itself as a
    decoy-like service; pointing it at real controllers is out of scope.
  - It stores no state of value and grants no access to anything else.
"""

from __future__ import annotations

import json
import socket
import socketserver
import sys
import threading
import time

LISTEN_HOST = "0.0.0.0"  # noqa: S104 - intentional lab demo binding; this server is only for local OT simulation, never deployed to production
LISTEN_PORT = 1502
REGISTER_COUNT = 128
MBAP_HEADER_LEN = 7

lock = threading.Lock()
holding_registers: list[int] = [0] * REGISTER_COUNT


def log(event: dict) -> None:
    event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sys.stdout.write(json.dumps(event) + "\n")
    sys.stdout.flush()


def log_connection(event: str, peer: str) -> None:
    """Emit a connect/disconnect record, tagging healthcheck-origin probes.

    The compose healthcheck opens a loopback (127.0.0.1) TCP connection every
    few seconds; without the ``healthcheck`` marker those records would be
    indistinguishable from analyst or test-client traffic and could push a
    client into the lab checker's connection-flood band (plan Phase 1).
    """
    record = {"event": event, "client": peer}
    if peer == "127.0.0.1":
        record["healthcheck"] = True
    log(record)


def read_u16(data: bytes, offset: int) -> int:
    return (data[offset] << 8) | data[offset + 1]


def handle_fc3(payload: bytes) -> bytes:
    """Read holding registers."""
    start = read_u16(payload, 0)
    count = read_u16(payload, 2)
    if count < 1 or count > 125 or start + count > REGISTER_COUNT:
        return bytes([0x83, 0x02])  # illegal data address
    with lock:
        values = holding_registers[start : start + count]
    body = bytes([0x03, count * 2]) + b"".join(v.to_bytes(2, "big") for v in values)
    return body


def handle_fc6(payload: bytes) -> bytes:
    """Write single register."""
    addr = read_u16(payload, 0)
    value = read_u16(payload, 2)
    if addr >= REGISTER_COUNT:
        return bytes([0x86, 0x02])
    with lock:
        holding_registers[addr] = value
    return bytes([0x06]) + payload[0:4]  # echo request as response


def handle_fc16(payload: bytes) -> bytes:
    """Write multiple registers."""
    addr = read_u16(payload, 0)
    count = read_u16(payload, 2)
    byte_count = payload[4]
    if count < 1 or count > 123 or byte_count != count * 2 or addr + count > REGISTER_COUNT:
        return bytes([0x90, 0x03])
    with lock:
        for i in range(count):
            holding_registers[addr + i] = read_u16(payload, 5 + i * 2)
    return bytes([0x10]) + payload[0:4]


HANDLERS = {3: handle_fc3, 6: handle_fc6, 16: handle_fc16}


class ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        peer = self.request.getpeername()[0]
        log_connection("connect", peer)
        self.request.settimeout(30)
        while True:
            try:
                header = self._recv_exact(MBAP_HEADER_LEN)
            except (socket.timeout, ConnectionError, OSError):
                break
            if header is None:
                break
            txn_id = header[0:2]
            proto_id = read_u16(header, 2)
            length = read_u16(header, 4)
            unit_id = header[6]
            if proto_id != 0 or length < 2 or length > 260:
                break
            pdu = self._recv_exact(length - 1)
            if pdu is None:
                break
            fc = pdu[0]
            handler = HANDLERS.get(fc)
            if handler is None:
                response = bytes([fc | 0x80, 0x01])  # illegal function
            else:
                try:
                    response = handler(pdu[1:])
                except Exception:  # noqa: BLE001 - lab server, keep serving
                    response = bytes([fc | 0x80, 0x04])
            log({
                "event": "request",
                "client": peer,
                "unit_id": unit_id,
                "function_code": fc,
                "pdu_hex": pdu.hex(),
                "is_write": fc in (5, 6, 15, 16),
            })
            pdu_out = bytes([unit_id]) + response
            mbap = txn_id + (0).to_bytes(2, "big") + len(pdu_out).to_bytes(2, "big")
            try:
                self.request.sendall(mbap + pdu_out)
            except OSError:
                break
        log_connection("disconnect", peer)

    def _recv_exact(self, n: int) -> bytes | None:
        data = b""
        while len(data) < n:
            try:
                chunk = self.request.recv(n - len(data))
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            data += chunk
        return data


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server((LISTEN_HOST, LISTEN_PORT), ModbusHandler) as server:
        log({"event": "listening", "host": LISTEN_HOST, "port": LISTEN_PORT,
             "purpose": "DETECTION VALIDATION LAB ONLY - never expose to production"})
        server.serve_forever()
