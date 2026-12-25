#!/usr/bin/env python3
"""Generate ANDROMEDA_EVOLUTION_STRATEGIC_REPORT.docx (22 sections) from the
mission catalogue, evidence ledger and corroboration matrix.

Reads research/cti/{master_dataset_catalogue.yaml,
evidence_ledger.jsonl, corroboration_matrix.yaml}.
Writes $CYBER_DEFENSE_SKILLS_ROOT/download/ANDROMEDA_EVOLUTION_STRATEGIC_REPORT.docx.

Uses python-docx (sensible default; the docx skill prefers docx-js, but
python-docx is available and produces a valid professional report).
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path

import yaml
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

REPO = Path(__file__).resolve().parents[1]
EV = REPO / "research" / "cti"
OUT = Path(__file__).resolve().parents[1] / "download/ANDROMEDA_EVOLUTION_STRATEGIC_REPORT.docx"


def _coerce(obj):
    if isinstance(obj, datetime.date) and not isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: _coerce(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_coerce(v) for v in obj]
    return obj


cat = _coerce(yaml.safe_load((EV / "master_dataset_catalogue.yaml").read_text(encoding="utf-8")))
matrix = _coerce(yaml.safe_load((EV / "corroboration_matrix.yaml").read_text(encoding="utf-8")))
ledger = []
for line in (EV / "evidence_ledger.jsonl").read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line:
        ledger.append(json.loads(line))
sources = cat["sources"]

doc = Document()
# base style
normal = doc.styles["Normal"]
normal.font.name = "Calibri"
normal.font.size = Pt(11)
for lvl in (1, 2, 3):
    st = doc.styles[f"Heading {lvl}"]
    st.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)

doc.core_properties.author = "Cyber Defense Skills contributors"
doc.core_properties.title = "ANDROMEDA Evolution Strategic Research Report"


def H(text, level=1):
    doc.add_heading(text, level=level)


def P(text):
    doc.add_paragraph(text)


def bullet(text):
    doc.add_paragraph(text, style="List Bullet")


def table(headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    hdr = t.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = h
        for p in hdr[i].paragraphs:
            for r in p.runs:
                r.font.bold = True
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = str(v) if v is not None else ""
    if widths:
        for i, w in enumerate(widths):
            for row in t.rows:
                row.cells[i].width = Inches(w)
    return t


def vol_records(s):
    v = s.get("volume") or {}
    r = v.get("records")
    if r is None:
        rb = v.get("record_type_breakdown") or []
        if rb:
            return sum((x.get("count") or 0) for x in rb)
        return None
    return r


def vol_size(s):
    v = s.get("volume") or {}
    return v.get("size_compressed_bytes") or v.get("size_bytes")


def fmt_size(n):
    if n is None:
        return ""
    if n >= 1_000_000_000:
        return f"{n/1_000_000_000:.2f} GB"
    if n >= 1_000_000:
        return f"{n/1_000_000:.2f} MB"
    if n >= 1_000:
        return f"{n/1_000:.1f} KB"
    return f"{n} B"


def by_domain(*keys):
    out = []
    for s in sources:
        if set(s.get("domains") or []) & set(keys):
            out.append(s)
    return out


# ================= COVER =================
title = doc.add_paragraph()
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
run = title.add_run("ANDROMEDA EVOLUTION\nStrategic Research Report")
run.font.size = Pt(26)
run.font.bold = True
run.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
sub = doc.add_paragraph()
sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
sr = sub.add_run("CYBER-DEFENSE-SKILLS — cybersecurity intelligence data plane\nBranch: andromeda-evolution  |  Research cut: 2026-11-16")
sr.font.size = Pt(12)
sr.font.color.rgb = RGBColor(0x40, 0x40, 0x40)
doc.add_paragraph()
P("Defensive research and data acquisition only. No malware, weaponized PoCs, payloads, "
  "active scanning, credential attempts or device writes. Exploit/PoC repositories are "
  "indexed as metadata/reference only. A CVE, advisory, product-family match, port, "
  "protocol or public PoC does not prove an asset is vulnerable. Unknown or conflicting "
  "identity/version data remains UNKNOWN. No record here creates runtime assessment authority.")
doc.add_paragraph()
P("This report is generated from the mission's structured artefacts "
  "(master_dataset_catalogue.yaml, evidence_ledger.jsonl, corroboration_matrix.yaml) "
  "and is the strategic companion to ANDROMEDA_EVOLUTION_RESEARCH.xlsx. The structured "
  "Markdown/YAML records remain the source of truth; this Word document and the Excel "
  "workbook are derived views to avoid divergence.")
doc.add_page_break()

# ================= 1. Executive summary =================
H("1. Executive summary", 1)
P("ANDROMEDA is the data acquisition, normalization, correlation and distribution plane "
  "for public cybersecurity intelligence being built for the CYBER-DEFENSE-SKILLS OT/ICS "
  "assessment platform. This mission executed an autonomous, multi-agent, source-attributed "
  "research pass across global vulnerability, OT/ICS, software, operating-system, networking "
  "and exploit-reference domains, publishing three verified checkpoints on the "
  "andromeda-evolution branch. The work is strictly defensive: it discovers, measures and "
  "documents public intelligence sources with their licensing and provenance, and never "
  "performs active scanning, exploitation or device writes.")
P(f"As of this cut the catalogue holds {len(sources)} dataset/source entries, {len(ledger)} claim-level evidence "
  f"records and {len(matrix['records'])} corroboration matrix records. Eight global vulnerability sources were "
  "measured with reproducible methods (NVD CVE API 426,117 enriched CVEs; NVD CPE Dictionary "
  "1,874,321 names; CISA KEV 1,781 entries; GHSA 533,164 advisories across three record "
  "classes; MITRE CAPEC 559 attack patterns; plus measured download sizes for EPSS, OSV, CWE "
  "and the CVE List V5 delta feed). OT/ICS vendor CSAF feeds were measured directly from "
  "ROLIE feeds (Siemens 874, Phoenix Contact 115, WAGO 84, CODESYS 36, Beckhoff 18). "
  "Operating-system sources were measured (MSRC 217 CVRF documents; Ubuntu 11,637 USNs; "
  "Debian tracker 90 MB; Red Hat CSAF across 26 year-directories).")
P("Three findings reshape the integration plan. First, FIRST EPSS carries an 'All Rights "
  "Reserved' footer with no explicit redistribution grant, so it must be daily-fetched for "
  "local use but not mirrored without permission. Second, the Chainguard/Wolfi subset of OSV "
  "is CC-BY-NC-ND-4.0 (non-commercial, no-derivatives) and must be per-record filtered for "
  "any commercial redistribution. Third, Nuclei's 11,997 templates are active network probes "
  "that must never be executed during ingestion despite their MIT licence. These are recorded "
  "as blockers/downgrades, not hidden, and the highest-value redistributable baseline is Red "
  "Hat Security Data (CC-BY-4.0, 26 years of CSAF) plus CISA KEV (CC0) and the NIST/NVD feeds "
  "(U.S. Government public domain by statute).")

# ================= 2. Research methodology and scope =================
H("2. Research methodology and scope", 1)
P("The mission followed a mandatory research loop per source block: DISCOVER, INSPECT, "
  "ACQUIRE, MEASURE, NORMALIZE, DEDUPLICATE, CORROBORATE, ADVERSARIAL REVIEW, CORRECT, "
  "VALIDATE, COMMIT, PUSH, CHECKPOINT, CONTINUE. Real foreground subagents (Explore role) "
  "performed parallel research fan-out across domain clusters using anonymous public access "
  "only; no credentials were passed to subagents, satisfying the mandate that the GitHub token "
  "not be sent to agents that do not need repository access. The orchestrator alone "
  "consolidated, ran the adversarial, licensing and data-engineering review passes, and "
  "published.")
P("Scope spans twenty domains: global vulnerabilities and their histories; CPE/PURL/SWID and "
  "product identity; vendor advisories; OT/ICS/SCADA; networks and telecom; IoT and consumer; "
  "operating systems and lifecycle; software, packages and dependencies; firmware and "
  "embedded; robotics and drones; SBOM and component graphs; industrial telemetry; PCAP and "
  "protocol datasets; threat intelligence; ATT&CK, D3FEND, CWE and CAPEC; secure "
  "configuration; public technical standards; public incidents; and lesser-known government, "
  "academic and manufacturer sources. This cut completed measured coverage for global "
  "vulnerability, OT/ICS CSAF, software packages, operating systems, threat intelligence and "
  "exploit-reference metadata; IoT, robotics, industrial telemetry and PCAP remain candidate "
  "domains listed as DISCOVERED.")
P("Every numeric field is classified by value kind: measured (reproducible method, dated), "
  "publisher_reported (stated by the source, cited), calculated (derived from a dated "
  "snapshot), estimate (transparent method, labelled) or UNKNOWN (reason recorded). No value "
  "is invented to complete a field. Deduplication is identity-first: a CVE appearing in NVD, "
  "EUVD, OSV, GHSA and several vendor advisories remains one canonical entity with multiple "
  "source records and relationship edges, never summed into one generic vulnerability count.")

# ================= 3. Current supplied project baseline =================
H("3. Current supplied project baseline", 1)
P("The repository already carries two source registries that this mission deepens rather "
  "than duplicates. knowledge/intelligence/sources.yaml is the curated minimal registry "
  "(238 records: id, organization, type, url) consumed by the deterministic review gate. "
  "knowledge/intelligence/research-source-catalog.yaml is the starter source catalog (104 records "
  "with publisher, domains, data_types, priority, access_method, licensing, "
  "implementation_status and research fields). The mission's master_dataset_catalogue.yaml "
  "adds a deeper research layer: measured volume, access mechanics, quality, licence "
  "classification and integration notes per dataset, with source_ref pointers back to the "
  "existing registries where a source is already registered.")
P("The deterministic repository gate scripts/review_knowledge.py validates specific "
  "knowledge/ paths (sources.yaml, vulnerabilities/CVE-*.yaml, protocols.yaml, coverage.yaml, "
  "products.yaml, advisories.yaml, threats/, tools.yaml, os_lifecycle/, vulns/VUL-*.yaml, "
  "attack-techniques/) and scans ATT&CK Software citations across knowledge/**/*.yaml and .md. "
  "All mission artefacts are placed under research/cti/, deliberately outside "
  "knowledge/, so they cannot be mistaken for curated runtime knowledge and are not swept by "
  "the gate. The baseline gate passes 0 errors and 0 warnings on the clean branch head and "
  "remains unchanged after every checkpoint. The branch also carries a verified OpenPLC V3 "
  "lead (CISA ICSA-25-345-10, four CVEs) recorded in the research backlog as a candidate for "
  "a separately reviewed knowledge batch, not yet promoted.")

# ================= 4. Major dataset discoveries =================
H("4. Major dataset discoveries", 1)
P("The most consequential discovery is that the highest-value redistributable baseline is "
  "already licence-clear. Red Hat Security Data publishes CSAF v2 across 26 year-directories "
  "(2001-2026) with OVAL v2 deprecated, a whole-feed OSV all.json, SBOM (SPDX) and RSS, under "
  "CC-BY-4.0 confirmed on the page, downloadable anonymously. CISA KEV (1,781 entries, CC0-1.0, "
  "LICENSE fetched) and the NIST/NVD feeds (U.S. Government work, public domain per 17 USC "
  "section 105) complete a redistributable global-and-OS baseline with no licence blockers.")
P("The OT/ICS CSAF layer is more mature than expected. Siemens self-hosts 874 SSA advisories "
  "in a ROLIE feed spanning 2021-04 to 2026-11-16 and actively updated, the most mature vendor "
  "CSAF feed found. Phoenix Contact (115), WAGO (84), CODESYS (36) and Beckhoff (18) all "
  "delegate to the CERT@VDE CSAF trusted provider, whose provider-metadata is OpenPGP-signed. "
  "By contrast Schneider, Rockwell and ABB expose no CSAF in their security.txt and remain "
  "HTML-only portals, a concrete gap for future CSAF discovery rather than a measurement "
  "failure.")
P("deps.dev exposes the dependency graph as a public BigQuery dataset "
  "(bigquery-public-data.deps_dev_v1) with tables for Advisories, Dependencies, "
  "DependencyGraphEdges, Dependents, per-ecosystem Requirements, PackageVersions and Projects, "
  "under CC-BY-4.0 for generated data. Combined with OSV's per-ecosystem bulk buckets (48 "
  "ecosystems, all.zip measured at 2.97 GB) and the GitHub Advisory Database (533,164 records, "
  "CC-BY-4.0), the software-package intelligence lane is broad and machine-readable, though "
  "the Chainguard/Wolfi non-commercial subset must be filtered.")

# ================= 5. Massive data opportunities =================
H("5. Massive data opportunities", 1)
P("Three opportunities stand out for scale. First, the CVE List V5 repository is the canonical "
  "global vulnerability identifier source with full git history plus daily baseline and hourly "
  "delta release assets (the hourly delta measured at 1.01 MB); the only blocker to a precise "
  "published-record count is the GitHub REST API unauthenticated rate limit (60/hour), "
  "solvable with a token or a git clone. Second, OSV's per-ecosystem bulk buckets provide "
  "near-complete package vulnerability coverage with measured sizes (npm 221 MB, Ubuntu 816 "
  "MB, Debian 81 MB, Linux 59 MB, PyPI 38 MB) and a rolling modified_id.csv delta index. "
  "Third, Red Hat's 26-year CSAF history plus Microsoft's 217 CVRF documents back to 1999 "
  "give a deep OS/lifecycle historical archive.")
P("The EU Vulnerability Database exposes a REST API at /api/ with a totalResults/count schema "
  "and embeds EPSS scores, making it a European corroboration source; it was unavailable "
  "during measurement and is a retry candidate. The CISA ICS CSAF repository (cisagov/CSAF) "
  "is the bulk machine-readable channel for all CISA ICS advisories with full git history and "
  "TLP classification. The npm audit API (POST /-/npm/v1/security/advisories/bulk) provides a "
  "first-party npm advisory endpoint. Each of these is a measured or machine-readable "
  "opportunity with a clear acquisition path.")

# ================= 6. Global vulnerability intelligence =================
H("6. Global vulnerability intelligence", 1)
P("The global vulnerability baseline is anchored on the CVE Program (CVE List V5, primary) "
  "with NVD as a secondary aggregator that enriches CVE records with CVSS, CWE, CPE "
  "applicability and references. NVD CVE API 2.0 reports totalResults of 426,117 enriched "
  "CVEs (measured live); this is NVD's enriched count, not the CVE Program published-record "
  "count, and the two must not be conflated. The NVD CPE Dictionary holds 1,874,321 CPE names "
  "(measured via the CPE API), and CPE Match criteria are distributed as a bulk feed (the "
  "candidate feed URLs returned 403/404 from this egress and remain UNKNOWN).")
P("Exploitation and prioritization signals are separate observation types. CISA KEV holds "
  "1,781 catalogue entries (catalogVersion 2026.11.13, CC0-1.0, fully redistributable). FIRST "
  "EPSS publishes a daily CSV.gz measured at 2,849,542 bytes, but its page carries an 'All "
  "Rights Reserved' footer with no redistribution grant, so it is downgraded to REVIEW_REQUIRED "
  "and must not be mirrored without permission. MITRE CWE (CWE List 5.0, download measured at "
  "2.12 MB) and CAPEC (559 attack patterns, v3.9, sizes measured) provide the weakness and "
  "attack-pattern taxonomies under MITRE Terms with attribution. CERT/CC publishes over 3,500 "
  "vulnerability notes, but the portal is HTML-only with an Atom feed and the GitHub archive "
  "is frozen since 2024-05.")
table(["Source", "Count/Size", "License", "Verification"],
      [["CVE List V5", "delta 1.01 MB; repo count UNKNOWN", "ATTRIBUTION_REQUIRED", "TECHNICALLY_VERIFIED"],
       ["NVD CVE API", "426,117 enriched CVEs", "CONFIRMED (public domain)", "MEASURED"],
       ["NVD CPE Dictionary", "1,874,321 CPE names", "CONFIRMED (public domain)", "MEASURED"],
       ["CISA KEV", "1,781 entries", "CONFIRMED (CC0)", "MEASURED"],
       ["FIRST EPSS", "CSV.gz 2.85 MB", "REVIEW_REQUIRED (downgraded)", "TECHNICALLY_VERIFIED"],
       ["GHSA", "533,164 (3 classes)", "ATTRIBUTION_REQUIRED (CC-BY-4.0)", "MEASURED"],
       ["MITRE CWE", "zip 2.12 MB", "ATTRIBUTION_REQUIRED", "TECHNICALLY_VERIFIED"],
       ["MITRE CAPEC", "559 patterns", "ATTRIBUTION_REQUIRED", "MEASURED"],
       ["CERT/CC VU#", ">3,500 notes", "REVIEW_REQUIRED", "SOURCE_VERIFIED"]])

# ================= 7. OT/ICS and manufacturer coverage =================
H("7. OT/ICS and manufacturer coverage", 1)
P("OT/ICS coverage is strongest where vendors publish CSAF. Siemens self-hosts 874 SSA "
  "advisories (2021-04 to 2026-11-16, actively updated), the most mature vendor CSAF feed. "
  "Phoenix Contact (115), WAGO (84), CODESYS (36) and Beckhoff (18) are hosted via the "
  "CERT@VDE CSAF trusted provider, whose provider-metadata is OpenPGP-signed. The CISA ICS "
  "CSAF repository (cisagov/CSAF) provides the bulk machine-readable channel for all CISA ICS "
  "advisories with TLP white/grey/yellow classification by year and full git history; it is "
  "U.S. Government work (public domain by statute) despite carrying no in-repo LICENSE file.")
P("Three major vendors, Schneider Electric, Rockwell Automation and ABB, expose no CSAF in "
  "their security.txt and remain HTML-only portals, recorded as DISCOVERED rather than failed. "
  "Vendor CSAF redistribution terms require per-vendor review (REVIEW_REQUIRED) even where "
  "counts are measured. The existing curated baseline in knowledge/intelligence/products.yaml "
  "already holds 44 product families across 21 vendors (including the Moxa NPort and IA5000 "
  "families and the Omron Sysmac/FINS family documented in prior batches), and the OpenPLC V3 "
  "lead (CISA ICSA-25-345-10, four CVEs) is a candidate for a separately reviewed knowledge "
  "batch.")
table(["Vendor", "CSAF Count", "Host", "License"],
      [["Siemens", "874", "self-hosted", "REVIEW_REQUIRED"],
       ["Phoenix Contact", "115", "CERT@VDE", "REVIEW_REQUIRED"],
       ["WAGO", "84", "CERT@VDE", "REVIEW_REQUIRED"],
       ["CODESYS", "36", "CERT@VDE", "REVIEW_REQUIRED"],
       ["Beckhoff", "18", "CERT@VDE", "REVIEW_REQUIRED"],
       ["CERT@VDE (own)", "2", "self", "REVIEW_REQUIRED"],
       ["CISA ICS CSAF repo", "UNKNOWN", "GitHub", "CONFIRMED (public domain)"],
       ["Schneider/Rockwell/ABB", "no CSAF", "HTML-only", "REVIEW_REQUIRED"]])

# ================= 8. IoT/consumer electronics coverage =================
H("8. IoT/consumer electronics coverage", 1)
P("IoT and consumer electronics coverage is the next research priority and is currently "
  "DISCOVERED with candidate brands identified but not yet measured. Candidate brands span "
  "cameras and NVRs (Hikvision, Dahua, Hanwha Vision, Axis, Reolink), routers and mesh "
  "(TP-Link, Ubiquiti, NETGEAR), NAS (Synology, QNAP), smart-home ecosystems (Google Nest, "
  "Amazon Ring, Samsung SmartThings, Apple Home, TP-Link Kasa/Tapo, Aqara, Philips Hue, Sonos, "
  "Ecobee), TVs and streaming (LG, Samsung, Sony), and smartphones and wearables. For each, "
  "the research must find exact device models, SKU identifiers, hardware revisions, firmware "
  "versions, changelogs, advisories, lifecycle and embedded component metadata.")
P("Two public research directions are valuable here: passive device-fingerprint datasets and "
  "the manufacturer PSIRT/CSAF feeds where they exist. The separation between an observed "
  "device class and an exact confirmed product model must be preserved, and a port or banner "
  "must never be treated as identity evidence. This domain is recorded as a coverage gap with "
  "P2 priority; the candidate list is carried in the Excel workbook's IoT sheet so the next "
  "research block can measure each source directly.")

# ================= 9. Networking and telecom =================
H("9. Networking and telecom", 1)
P("Networking and telecom coverage is partial. Cisco PSIRT's openVuln API returns JSON, XML, "
  "CSAF and CVRF but requires OAuth2 client credentials (a Cisco developer app), so the API "
  "itself is not anonymously measurable; the CVRF and OVAL repositories linked from the portal "
  "are browsable anonymously, and the API terms require review before redistribution. The "
  "remaining major vendors, Juniper, Fortinet, Palo Alto Networks, Check Point, MikroTik, "
  "Ubiquiti, TP-Link, NETGEAR, HPE Aruba and F5, expose HTML-only PSIRT portals or returned "
  "403/404/JS-rendered pages to anonymous fetch; Fortinet additionally exposes RSS and CSV "
  "exports. No CSAF feed was confirmed for any of them.")
P("This is a concrete gap requiring authenticated or browser-rendered discovery of CSAF/OVAL "
  "feeds, recorded as DISCOVERED. The value is high because networking appliance advisories, "
  "firmware inventories, hardware model lists and lifecycle data are often not indexed by NVD "
  "or general CVE aggregators. A future block should re-fetch each vendor's security.txt for a "
  "CSAF field, check for OVAL/CSAF/CVRF endpoints, and measure advisory counts where a "
  "machine-readable feed exists.")

# ================= 10. Operating systems and lifecycle =================
H("10. Operating systems and lifecycle", 1)
P("Operating-system coverage is measured for the largest sources. Microsoft MSRC lists 217 "
  "CVRF update documents spanning 1999-Sep to 2026-Oct, counted from the /cvrf/v3.0/updates "
  "JSON, and anonymous GET works without the historically-required API key. Ubuntu Security "
  "Notices total 11,637 cumulative USNs (publisher-reported), but the bulk usn-feed.json has "
  "been removed (404), so OVAL and RSS/Atom are the remaining machine-readable paths. Debian "
  "Security Tracker publishes a 90 MB bulk JSON (data.json, measured) of all source-package "
  "advisory states. Red Hat Security Data is the highest-value OS source: CSAF v2 across 26 "
  "year-directories (2001-2026), OVAL v2 deprecated, a whole-feed OSV all.json, SBOM (SPDX) "
  "and RSS, under CC-BY-4.0 confirmed, downloadable anonymously.")
P("SUSE publishes OVAL, CVRF, CSAF and a CVE index but counts and licence are UNKNOWN. Alpine "
  "secdb is a YAML database (live at secdb.alpinelinux.org) with licence unverified (LICENSE "
  "404). Android Security Bulletins and Apple security updates are HTML-only portals with no "
  "machine-readable export. FreeBSD VuXML lives as vuln.xml in the ports tree with per-year "
  "counts and an RSS feed, under a BSD licence expected but not confirmed. Lifecycle inference "
  "from a broad family label is forbidden; per-edition, per-channel and per-version boundaries "
  "must come from the publisher.")

# ================= 11. Robotics, drones and embedded =================
H("11. Robotics, drones and embedded systems", 1)
P("Robotics, drones and embedded coverage is DISCOVERED with candidate projects and vendors "
  "identified but not yet measured. Candidate projects include ROS and ROS 2, PX4, ArduPilot, "
  "Betaflight, INAV, FreeRTOS, Zephyr, U-Boot and Embedded Linux. Candidate chip and platform "
  "vendors include Qualcomm, MediaTek, NXP, Broadcom, Espressif, Nordic Semiconductor, Texas "
  "Instruments, Microchip, STMicroelectronics and Renesas. Drone manufacturers include DJI, "
  "Parrot and Autel. For each, the research must find firmware inventories, release artifacts, "
  "security advisories, hardware/firmware compatibility matrices, chip and component "
  "vulnerability data, public SBOMs, bootloader advisories and product lifecycle datasets.")
P("No binaries are downloaded or executed as part of this research. DJI publishes security "
  "guidelines at security.dji.com, and the open-source flight stacks (PX4, ArduPilot) and "
  "RTOSes (FreeRTOS, Zephyr) live on GitHub where release history and CVE-tagged issues are "
  "metadata-reference candidates. This domain is recorded as a P2 coverage gap; the candidate "
  "list is carried in the Excel workbook's Robotics and Embedded sheet.")

# ================= 12. Industrial process/telemetry datasets =================
H("12. Industrial process and telemetry datasets", 1)
P("Industrial process datasets are DISCOVERED candidates for safe offline analysis and "
  "reproducible benchmarks. The canonical candidates are SWaT (secure water treatment), WADI "
  "(water distribution), BATADAL (water distribution attack-detection challenge), the HAI "
  "Security Dataset (HIL-based augmented ICS), and the Tennessee Eastman process simulation. "
  "Additional candidates include power grid and substation datasets, gas pipeline datasets, "
  "manufacturing, chemical process control and building automation. For each dataset the next "
  "block must record publisher, download size, number of samples, duration, sample interval, "
  "sensor and variable count, process domain, labels and ground truth, attack and anomaly "
  "categories, collection methodology, licence and current availability.")
P("These datasets serve safe offline analysis and reproducible detection benchmarks; benchmark "
  "performance is not proof of real-world detection effectiveness, and the synthetic "
  "multi-generation water-plant fixture already in the repository is fictional. Normal "
  "operation, fault injection, synthetic attack, real incident-derived data and unlabeled "
  "telemetry must be separated. This domain is recorded as a P2 coverage gap; the candidate "
  "list is carried in the Excel workbook's Industrial Process Datasets sheet.")

# ================= 13. Network traffic datasets =================
H("13. Network traffic datasets", 1)
P("Network traffic and protocol datasets are DISCOVERED candidates for passive offline "
  "analysis. Candidate corpora cover Modbus/TCP, Siemens S7, OPC UA, EtherNet/IP, DNP3, IEC "
  "61850, BACnet, MQTT, industrial wireless, industrial Ethernet, smart-home networks, IoT "
  "devices, and router and firewall traffic. Tooling-side candidates include Zeek JSON exports "
  "and Suricata EVE JSON for offline IDS event analysis. For each dataset the next block must "
  "establish packet versus flow versus log, number and size of files, record counts, protocol "
  "coverage, asset count, labelling quality, normal/abnormal split, capture environment, "
  "ground truth, licence and download method.")
P("The existing repository already supports offline Suricata EVE and Zeek JSON ingestion "
  "through bounded evidence parsers and a deterministic detection correlation engine that "
  "matches only exact analyst-authored signatures to declared twin assets. The platform's "
  "correlation states (confirmed, partial, not_observed, inconclusive) are evidence states, "
  "not proof of malicious activity. New PCAP and flow datasets would extend the benchmark "
  "fixtures, not the live collection surface, which remains absent by design.")

# ================= 14. Threat and exploit-reference metadata =================
H("14. Threat and exploit-reference metadata", 1)
P("Threat intelligence and exploit-reference metadata are measured where machine-readable. "
  "MITRE ATT&CK STIX data provides STIX 2.1 bundles per domain (enterprise, mobile, ICS) with "
  "an index.json catalogue, under Apache-2.0 plus ATT&CK Terms of Use. MITRE D3FEND provides "
  "the defensive ontology as OWL, TTL, JSON and CSV exports, under an MIT licence. Exploit-DB "
  "(GitLab, GPL-2.0-or-later) and the Metasploit Framework (BSD-3-Clause with third-party gem "
  "exceptions) are recorded as metadata-only reference sources; their executable content is "
  "never fetched or described. Nuclei templates are measured at 11,997 files across 873 "
  "directories with 1,496 KEV-tagged templates, but they are active network probes and must "
  "never be executed during ingestion despite the MIT licence.")
P("The safety classification is enforced in the catalogue: exploit and PoC sources carry "
  "safety_class metadata_only or reference_only. Public PoC availability is not proof of "
  "exploitation in the wild, and a KEV catalogue membership is a time-sensitive exploitation "
  "signal, not a confirmation that a specific asset was exploited. The upstream Nuclei README "
  "lacks an explicit no-execution warning, which is recorded as a risk; the ingestion adapter "
  "must enforce no-execution regardless of the upstream documentation.")

# ================= 15. Product identity and SBOM =================
H("15. Product identity and SBOM", 1)
P("Product identity is the connective tissue between vulnerabilities and real products. The "
  "NVD CPE Dictionary (1,874,321 CPE names) and CPE Match criteria provide canonical product "
  "naming, but CPE granularity varies and not every exact model or catalog number is "
  "represented; vendor-native identifiers must be preserved and not replaced. PURL, SWID, "
  "CycloneDX and SPDX provide package-level and component-level identity, and deps.dev exposes "
  "the dependency graph as a BigQuery dataset linking package versions to projects and "
  "dependencies. CSAF product trees (from the vendor CSAF feeds measured here) carry exact "
  "vendor, product, version-range and affected-status assertions.")
P("A component match does not prove the appliance is vulnerable in deployment context, and a "
  "family label is not an exact model. The architecture requires a product identity graph "
  "with vendor_of, family_of, model_of, component_of, firmware_for, runs_on, contains_package, "
  "derived_from and affected_by edges, each with evidence and confidence. The existing curated "
  "products.yaml already enforces an identity policy requiring vendor, product family, exact "
  "model or catalog number, and firmware or software version for vulnerability matching; the "
  "ANDROMEDA data plane extends this with bulk CPE/PURL/SBOM relationships without turning "
  "them into asset facts.")

# ================= 16. Licensing and legal restrictions =================
H("16. Licensing and legal restrictions", 1)
P("Licence classification separates data/content licence from software-client licence and from "
  "API access permission. CONFIRMED (redistribution permitted on stated terms) applies to the "
  "NIST/NVD feeds and CISA ICS CSAF (U.S. Government public domain per 17 USC section 105), "
  "CISA KEV (CC0-1.0), Nuclei templates (MIT) and MITRE D3FEND (MIT). ATTRIBUTION_REQUIRED "
  "applies to the GitHub Advisory Database (CC-BY-4.0), MITRE CWE and CAPEC (MITRE Terms), the "
  "CVE Program (CVE Terms of Use), Red Hat Security Data (CC-BY-4.0), the Go vulnerability "
  "database (CC-BY-4.0), deps.dev generated data (CC-BY-4.0), Exploit-DB (GPL-2.0+), "
  "Metasploit (BSD-3) and ATT&CK STIX (Apache-2.0 plus Terms).")
P("PER_RECORD applies to OSV (48 ecosystems with different licences; the Chainguard/Wolfi "
  "subset is CC-BY-NC-ND-4.0 and must be filtered for commercial use) and RustSec (CC0 with a "
  "GHSA-imported CC-BY-4.0 subset). REVIEW_REQUIRED applies to FIRST EPSS (downgraded: 'All "
  "Rights Reserved' footer, no redistribution grant), EUVD (licence not stated), CERT/CC (CMU "
  "terms not captured), the vendor CSAF feeds (Siemens, WAGO, Beckhoff, Phoenix Contact, "
  "CODESYS, CERT@VDE), MSRC advisory text, Ubuntu, Debian, SUSE, Alpine, Android, Apple, "
  "FreeBSD, RubySec, Cisco openVuln and the HTML-only networking vendors. Public availability "
  "or a free API is never assumed to be redistribution permission.")
P("Two licences reshape the integration plan. FIRST EPSS must be daily-fetched for local use "
  "but not mirrored without explicit FIRST permission. The OSV Chainguard/Wolfi subset must be "
  "excluded or per-record filtered for any commercial redistribution. Both are recorded as "
  "blockers in the evidence ledger and the corroboration matrix, and the catalogue's "
  "integration limitations field carries the filtering requirement.")

# ================= 17. Storage and ingestion architecture =================
H("17. Storage and ingestion architecture", 1)
P("Git stores code, schemas, manifests, documentation, small fixtures and indexes; large raw "
  "snapshots, historical datasets and voluminous normalized records live in a separate "
  "immutable artifact store outside application Git. The architecture recommends benchmarking "
  "compressed JSONL, Parquet, SQLite and DuckDB for import speed, incremental updates, "
  "footprint, query latency, history retention, cross-platform support, offline packs and "
  "reproducibility before choosing. A data release carries schema versions, source snapshot "
  "IDs and timestamps, a licensing report, accepted/rejected/review-needed counts, indexes, "
  "checksums, build commit and tool versions, and no secrets or forbidden payloads.")
P("The acquisition adapter accepts a registered source ID (not an arbitrary URL), enforces an "
  "origin allow-list, TLS, timeout, response-size limit, content-type validation and bounded "
  "retries, respects source-specific rate limits and service terms, supports conditional HTTP, "
  "API date windows, Git deltas, release assets or full snapshots, records exact artifact "
  "hashes and retrieval metadata, and never runs scripts, binaries, macros, templates or code "
  "contained in downloaded sources. The normalizer validates upstream schema and version, "
  "preserves source-native fields and unknown fields as structured warnings, keeps "
  "source-specific scores and affected-version syntax, quarantines malformed, unsupported, "
  "oversized or licence-blocked records, and reports accepted, duplicate, rejected, skipped "
  "and updated counts. Small core and optional domain packs let offline assessment work after "
  "pack installation without downloading everything.")

# ================= 18. Quantitative scale projections =================
H("18. Quantitative scale projections", 1)
P("Three scenarios bound the realistic scale. The conservative scenario is the redistributable "
  "licence-clear baseline: CVE List V5, NVD CVE/CPE, CISA KEV, Red Hat Security Data, GHSA and "
  "MITRE CWE/CAPEC, on the order of hundreds of thousands of unique CVE entities, roughly 1.9 "
  "million CPE names, 1,781 KEV entries and 26 years of Red Hat CSAF, manageable on a single "
  "machine with compressed JSONL or DuckDB. The ambitious scenario adds the OSV per-ecosystem "
  "bulk buckets (all.zip measured at 2.97 GB, with Ubuntu 816 MB and Chainguard 1.18 GB), "
  "Microsoft MSRC (217 CVRF documents), Debian (90 MB) and Ubuntu (11,637 USNs), plus the "
  "OT/ICS CSAF feeds (Siemens 874 and the CERT@VDE cluster), reaching into the low gigabytes "
  "and requiring incremental delta sync.")
P("The maximum viable scenario adds the deps.dev BigQuery dependency graph, the EUVD API, the "
  "CISA ICS CSAF repository, the package-ecosystem advisory feeds (npm 231,760, Debian 73,771, "
  "Ubuntu 70,626 records) and the candidate IoT, robotics, telemetry and PCAP domains, "
  "reaching tens of gigabytes and requiring Parquet or DuckDB with versioned offline packs. "
  "Across all scenarios, projected numbers are labelled as projections, publisher-reported "
  "figures are cited, and measured figures carry their method and date. No exact value is "
  "invented to make the foundation appear larger, and overlapping ecosystem counts are never "
  "summed into one vulnerability count.")

# ================= 19. Top 30 integration priorities =================
H("19. Top 30 integration priorities", 1)
P("The Top 30 priorities are ranked by mission priority (P0 first) and ANDROMEDA value "
  "(critical first), with licence and verification state shown so the integration sequence can "
  "front-load redistributable, measured sources. The full ranked table is in the Excel "
  "workbook's Top 30 Priorities sheet; the leading entries are the CVE Program, NVD CVE API, "
  "NVD CPE Dictionary, CISA KEV, FIRST EPSS (local-fetch only), EUVD, OSV, GHSA, MITRE CWE, "
  "the CISA ICS CSAF repository, Siemens CSAF, Microsoft MSRC, Red Hat Security Data, the "
  "GitHub Advisory Database and MITRE CAPEC.")
P("The sequence front-loads sources that are both measured and licence-clear: CISA KEV "
  "(CC0), the NIST/NVD feeds (public domain), Red Hat Security Data (CC-BY-4.0) and GHSA "
  "(CC-BY-4.0). Sources that are measured but REVIEW_REQUIRED (FIRST EPSS, the vendor CSAF "
  "feeds, MSRC advisory text) are scheduled after a licence clearance step. Discovery-only "
  "sources (the HTML-only networking and OT vendors, the IoT and robotics candidates) are "
  "scheduled after the bulk baseline is reproducible. No huge low-value data is collected while "
  "core import, deduplication and licensing gates are incomplete.")

# ================= 20. Gaps, risks and unresolved issues =================
H("20. Gaps, risks and unresolved issues", 1)
P("Measured gaps: the CVE List V5 repo record count, the GHSA repo file count and size, the "
  "NVD CPE Match count and size, the EUVD count, the EPSS row count, the OSV exact record "
  "count, the CWE weakness count and the CERT/CC exact current count are all UNKNOWN-with-reason, "
  "blocked by the GitHub REST API unauthenticated rate limit, Akamai edge blocks, JS-rendered "
  "pages or an application outage. Domain gaps: IoT and consumer, robotics and embedded, "
  "industrial process telemetry and PCAP datasets are DISCOVERED candidates not yet measured. "
  "Vendor gaps: Schneider, Rockwell and ABB have no CSAF, and the networking vendors are "
  "mostly HTML-only or unverified.")
P("Risks: FIRST EPSS redistribution is not granted (All Rights Reserved); the OSV "
  "Chainguard/Wolfi subset is non-commercial; Nuclei templates are active probes with no "
  "upstream no-execution warning; vendor CSAF redistribution terms vary per vendor; the Ubuntu "
  "usn-feed.json has been removed (OVAL is the path); and the EUVD app was unavailable during "
  "measurement. Each risk is recorded in the evidence ledger and the corroboration matrix with "
  "its state (REVIEW_REQUIRED or downgraded) and never hidden to maintain a positive "
  "conclusion. The deterministic repository gate remains the final authority for any promotion "
  "into curated runtime knowledge.")

# ================= 21. Implementation roadmap =================
H("21. Implementation roadmap", 1)
P("The roadmap follows the architecture's first implementation sequence with the measured "
  "licence findings applied. Stage 1 is the CVE List V5 baseline with git-backed updates, "
  "daily baseline and hourly delta ingestion, hash and count reconciliation, and a token or "
  "git clone to bypass the API rate limit for the precise published-record count. Stage 2 adds "
  "NVD as separate publisher assertions (CVSS, CWE, references, CPE configurations) and CPE "
  "relationships, preserving publisher attribution and never averaging CVSS scores. Stage 3 "
  "adds CISA KEV and FIRST EPSS as dated observations, with EPSS as a local daily-fetch under "
  "REVIEW_REQUIRED and no mirroring.")
P("Stage 4 adds CSAF ingestion preserving full source revisions and product trees, "
  "prioritizing the CISA ICS CSAF repository, the Siemens feed and the CERT@VDE cluster. "
  "Stage 5 adds OSV and GHSA with per-record licence filtering (excluding the Chainguard/Wolfi "
  "subset for commercial use) and the package-ecosystem advisory feeds. Stage 6 builds the "
  "product identity graph from CPE, PURL, SWID, public SBOMs and CSAF product trees. Stage 7 "
  "adds lifecycle data from Red Hat, Microsoft, Ubuntu, Debian and the Linux distributions. "
  "Stage 8 extends into consumer IoT and embedded. Stage 9 establishes reproducible offline "
  "telemetry and PCAP benchmarks. Stage 10 distributes signed, versioned domain packs. Each "
  "stage publishes separate counts for source-native records, unique canonical entities, "
  "advisory documents and revisions, affected-product assertions, exact product models, "
  "version assertions, firmware releases, KEV memberships, EPSS observations, exploit "
  "reference metadata, reviewed claims and rejected records.")

# ================= 22. Bibliography =================
H("22. Complete source bibliography", 1)
P("The bibliography lists every catalogue source with its canonical URL, publisher, "
  "verification state and licence state. Hyperlinks are clickable in the Excel workbook's "
  "Master Datasets and Source Evidence sheets; this section reproduces the canonical URLs for "
  "offline reference.")
bib_rows = []
for s in sources:
    bib_rows.append([s["id"], s.get("publisher", ""), s.get("verification_state", ""),
                     (s.get("licensing") or {}).get("state", ""), s.get("canonical_url", "")])
table(["ID", "Publisher", "Verification", "License", "Canonical URL"], bib_rows,
      widths=[1.6, 1.4, 1.3, 1.3, 2.6])

# closing note (no unrequested concluding remarks beyond the bibliography)
P("")
P("Generated 2026-11-16 from research/cti/master_dataset_catalogue.yaml, "
  "evidence_ledger.jsonl and corroboration_matrix.yaml. Structured records remain the source "
  "of truth; this report and ANDROMEDA_EVOLUTION_RESEARCH.xlsx are derived views.")

OUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUT)
print(f"WROTE {OUT} ({OUT.stat().st_size} bytes)")
print(f"Sections: 22 | Catalogue sources in bibliography: {len(bib_rows)}")
