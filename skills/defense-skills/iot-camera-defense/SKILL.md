---
name: iot-camera-defense
description: Review defensive evidence for cameras and IoT devices without device access
domain: cybersecurity
subdomain: iot-security
tags:
- iot
- cameras
- firmware
- privacy
version: "1.0"
license: MIT
---

# IoT and camera defense

## Purpose
Assess operator-supplied camera/IoT inventories, firmware records, network-flow exports, privacy settings, and vendor advisories. The skill protects availability and privacy without contacting devices.

## Inputs
Require a bounded export, device/site labels, firmware and model evidence, network segment, collection time, and authorization context. Redact camera content, credentials, RTSP URLs with secrets, personal data, and precise locations when unnecessary.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Use `ingest_evidence_file` for supported inventory or flow exports.
3. Use `run_evidence_assessment` only with exact offline inventory and Suricata/Zeek inputs.
4. Use `lookup_cve` or `search_cves` for bounded metadata, only after exact product/version evidence is available.
5. Use `get_knowledge_record` for one named protocol or vendor record, labeled curated knowledge.

## Evidence and output
Record device identity, firmware evidence, segment, observed flows, encryption/privacy fields, source, and collection time. A model name or open-port observation does not prove a vulnerable firmware, accessible camera, compromised device, or privacy violation.

## Limits and escalation
There is no camera, ONVIF, RTSP, vendor-cloud, or firmware-update connector. Escalate suspected exposure, default credentials, safety or privacy impact, and firmware replacement to the IoT owner, privacy officer, and network owner. Humans approve isolation and updates.

## Non-exploitation
Never view or capture camera feeds, guess credentials, enumerate devices, probe ONVIF/RTSP, change settings, reboot, update firmware, or access vendor cloud accounts.

## Example without secrets
Input: redacted camera inventory with model `ExampleCam-A`, firmware `4.2.1`, and Zeek flow export. Output: observed outbound destinations and a firmware-version evidence gap; no device login or stream access occurs.
