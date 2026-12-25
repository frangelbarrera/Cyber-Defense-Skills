#!/usr/bin/env python3
"""Generate ANDROMEDA_EVOLUTION_RESEARCH.xlsx (17 sheets) from the mission
catalogue, evidence ledger and corroboration matrix.

Reads:
  research/cti/master_dataset_catalogue.yaml
  research/cti/evidence_ledger.jsonl
  research/cti/corroboration_matrix.yaml
Writes:
  $CYBER_DEFENSE_SKILLS_ROOT/download/ANDROMEDA_EVOLUTION_RESEARCH.xlsx
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

REPO = Path(__file__).resolve().parents[1]
EV = REPO / "research" / "cti"
OUT = Path(__file__).resolve().parents[1] / "download/ANDROMEDA_EVOLUTION_RESEARCH.xlsx"

# ---- load data ----
def _coerce(obj):
    import datetime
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
by_id = {s["id"]: s for s in sources}

# ---- styles ----
TITLE = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
HEADER = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
BODY = Font(name="Calibri", size=10)
LINK = Font(name="Calibri", size=10, color="0563C1", underline="single")
TITLE_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FILL = PatternFill("solid", fgColor="2E5496")
ZEBRA = PatternFill("solid", fgColor="EEF2F8")
WRAP = Alignment(wrap_text=True, vertical="top")
TOP = Alignment(vertical="top")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

LICENSE_COLORS = {
    "CONFIRMED": "C6EFCE", "ATTRIBUTION_REQUIRED": "DDEBF7",
    "PER_RECORD": "FFF2CC", "REVIEW_REQUIRED": "FCE4D6",
    "METADATA_ONLY": "EDEDED", "PROHIBITED": "FFC7CE",
}
VERIFY_COLORS = {
    "MEASURED": "C6EFCE", "ACCEPTED_FOR_INGESTION": "C6EFCE",
    "TECHNICALLY_VERIFIED": "DDEBF7", "SOURCE_VERIFIED": "DDEBF7",
    "DISCOVERED": "FFF2CC", "REVIEW_REQUIRED": "FCE4D6",
    "QUARANTINED": "FFC7CE", "REJECTED": "FFC7CE",
}


def write_sheet(wb, name, title, headers, rows, col_widths, url_cols=None, freeze="A4", wrap_cols=None):
    """Create a styled sheet: title row 2, headers row 3 (wait, design says row4).
    We use: row1 margin, row2 title, row3 spacer, row4 headers, row5+ data."""
    ws = wb.create_sheet(name)
    url_cols = url_cols or set()
    wrap_cols = wrap_cols or set()
    # title
    ws.cell(row=2, column=2, value=title).font = TITLE
    ws.cell(row=2, column=2).fill = TITLE_FILL
    ws.cell(row=2, column=2).alignment = Alignment(vertical="center", indent=1)
    ws.merge_cells(start_row=2, start_column=2, end_row=2, end_column=2 + len(headers) - 1)
    ws.row_dimensions[2].height = 24
    # headers at row 4
    for i, h in enumerate(headers, start=2):
        c = ws.cell(row=4, column=i, value=h)
        c.font = HEADER
        c.fill = HEADER_FILL
        c.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        c.border = BORDER
    ws.row_dimensions[4].height = 30
    # data
    for r, row in enumerate(rows, start=5):
        zebra = ZEBRA if (r % 2 == 1) else None
        for i, val in enumerate(row, start=2):
            c = ws.cell(row=r, column=i)
            col_idx = i - 2  # 0-based column index in headers
            hdr = headers[col_idx] if col_idx < len(headers) else ""
            if col_idx in url_cols and isinstance(val, str) and val.startswith("https://"):
                c.value = val
                c.hyperlink = val
                c.font = LINK
            else:
                c.value = val
                c.font = BODY
            c.alignment = WRAP if col_idx in wrap_cols else TOP
            c.border = BORDER
            if zebra:
                c.fill = zebra
            # color license/verification cells
            if hdr in ("License State", "Verification State") and isinstance(val, str):
                color = LICENSE_COLORS.get(val) or VERIFY_COLORS.get(val)
                if color:
                    c.fill = PatternFill("solid", fgColor=color)
    # widths
    for i, w in enumerate(col_widths, start=2):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.column_dimensions["A"].width = 2  # left margin
    # freeze + autofilter
    ws.freeze_panes = freeze if freeze else "B5"
    if rows:
        last_col = get_column_letter(1 + len(headers))
        ws.auto_filter.ref = f"B4:{last_col}{4 + len(rows)}"
    return ws


def sget(s, *path, default=""):
    cur = s
    for p in path:
        if isinstance(cur, dict):
            cur = cur.get(p)
        else:
            return default
        if cur is None:
            return default
    return cur


def vol_records(s):
    v = s.get("volume") or {}
    r = v.get("records")
    if r is None:
        # try record_type_breakdown total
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


def domains_str(s):
    return ", ".join(s.get("domains") or [])


wb = Workbook()
wb.remove(wb.active)
wb.properties.creator = "Cyber Defense Skills contributors"

# ============ Sheet 1: Executive Dashboard ============
lic_counts: dict[str, int] = {}
ver_counts: dict[str, int] = {}
for s in sources:
    ls = (s.get("licensing") or {}).get("state", "REVIEW_REQUIRED")
    vs = s.get("verification_state", "DISCOVERED")
    lic_counts[ls] = lic_counts.get(ls, 0) + 1
    ver_counts[vs] = ver_counts.get(vs, 0) + 1
measured = [s for s in sources if s.get("verification_state") in ("MEASURED",)]
dash_rows = [
    ["Catalogue entries", len(sources)],
    ["Evidence claims", len(ledger)],
    ["Corroboration matrix records", len(matrix.get("records", []))],
    ["Verification: MEASURED", ver_counts.get("MEASURED", 0)],
    ["Verification: TECHNICALLY_VERIFIED", ver_counts.get("TECHNICALLY_VERIFIED", 0)],
    ["Verification: SOURCE_VERIFIED", ver_counts.get("SOURCE_VERIFIED", 0)],
    ["Verification: DISCOVERED", ver_counts.get("DISCOVERED", 0)],
    ["License: CONFIRMED", lic_counts.get("CONFIRMED", 0)],
    ["License: ATTRIBUTION_REQUIRED", lic_counts.get("ATTRIBUTION_REQUIRED", 0)],
    ["License: PER_RECORD", lic_counts.get("PER_RECORD", 0)],
    ["License: REVIEW_REQUIRED", lic_counts.get("REVIEW_REQUIRED", 0)],
    ["Domains with measured data", "global_vuln, OT/CSAF, software, OS/lifecycle, threat-intel, exploit-ref"],
    ["Domains pending", "IoT/consumer, robotics/embedded, industrial telemetry, PCAP, deeper networking"],
    ["Key finding: EPSS", "Redistribution DOWNGRADED (All Rights Reserved) - do not mirror without FIRST permission"],
    ["Key finding: OSV", "Chainguard/Wolfi subset CC-BY-NC-ND-4.0 - per-record filter for commercial use"],
    ["Key finding: Nuclei", "11,997 templates are ACTIVE PROBES - metadata_only, never execute"],
    ["Key finding: NVD vs CVE", "NVD 426117 is enriched-CVE count, not CVE Program published-record count"],
    ["Key finding: Red Hat", "CSAF v2 26 years, CC-BY-4.0 confirmed - highest-value OS source"],
]
write_sheet(wb, "1. Executive Dashboard", "ANDROMEDA Evolution — Executive Dashboard",
            ["Metric", "Value"], dash_rows, [40, 70], wrap_cols={1})

# ============ Sheet 2: Master Datasets ============
rows = []
for s in sources:
    rows.append([
        s["id"], s["name"], s.get("publisher", ""), domains_str(s), s.get("priority", ""),
        s.get("verification_state", ""), (s.get("licensing") or {}).get("state", ""),
        vol_records(s) or "", fmt_size(vol_size(s)),
        ", ".join(s.get("format") or []), s.get("access_method", ""), s.get("cadence", ""),
        s.get("canonical_url", ""), s.get("source_ref", ""),
    ])
write_sheet(wb, "2. Master Datasets", "Master Dataset Catalogue (41 sources)",
            ["ID", "Name", "Publisher", "Domains", "Priority", "Verification State", "License State",
             "Records", "Size", "Format", "Access", "Cadence", "Canonical URL", "Source Ref"],
            rows, [22, 30, 22, 22, 8, 22, 22, 14, 12, 22, 16, 16, 50, 14],
            url_cols={12}, wrap_cols={3, 9})

# ============ helper to filter by domain ============
def by_domain(*keys):
    out = []
    for s in sources:
        ds = set(s.get("domains") or [])
        if ds & set(keys):
            out.append(s)
    return out

def common_row(s):
    return [s["id"], s["name"], s.get("publisher", ""), s.get("verification_state", ""),
            (s.get("licensing") or {}).get("state", ""), vol_records(s) or "", fmt_size(vol_size(s)),
            ", ".join(s.get("format") or []), s.get("access_method", ""), s.get("canonical_url", "")]

common_hdr = ["ID", "Name", "Publisher", "Verification", "License", "Records", "Size", "Format", "Access", "Canonical URL"]
common_w = [22, 30, 22, 18, 22, 12, 12, 20, 16, 50]

# ============ Sheet 3: Vulnerability Sources ============
vs = by_domain("global_vulnerability")
rows = [common_row(s) for s in vs]
write_sheet(wb, "3. Vulnerability Sources", "Global Vulnerability Intelligence Sources",
            common_hdr, rows, common_w, url_cols={9}, wrap_cols={7})

# ============ Sheet 4: Vendor PSIRTs ============
vs = by_domain("ot_ics", "advisories")
# filter to vendor/coordinator CSAF (exclude CISA-ICS-CSAF which is gov, keep it too actually)
rows = [common_row(s) for s in vs]
write_sheet(wb, "4. Vendor PSIRTs", "OT/ICS Vendor PSIRT and CSAF Sources",
            common_hdr, rows, common_w, url_cols={9}, wrap_cols={7})

# ============ Sheet 5: Industrial Products ============
ip_rows = [
    ["MOXA-NPORT (existing baseline)", "Moxa Inc.", "knowledge/intelligence/products.yaml", "44 product families across 21 vendors exist in the curated baseline (andromeda branch)", "NPort 5000/IA5000 series cataloged"],
    ["MOXA-IA5000 (existing baseline)", "Moxa Inc.", "knowledge/intelligence/products.yaml", "Exact model strings + firmware/lifecycle from PSIRT advisories", "64 IA5000-G2 models"],
    ["OMRON-SYSMAC (existing baseline)", "Omron", "knowledge/intelligence/products.yaml", "FINS protocol + Sysmac family", "10 source records"],
    ["Siemens SIMATIC/WinCC", "Siemens", "SIEMENS-CSAF feed (874 advisories)", "Product-tree scope per CSAF advisory", "REVIEW_REQUIRED license"],
    ["Rockwell Logix/PanelView", "Rockwell Automation", "HTML-only PSIRT (no CSAF)", "IPSA portal HTML", "DISCOVERED - needs CSAF discovery"],
    ["Schneider Modicon", "Schneider Electric", "HTML-only PSIRT (no CSAF)", "Security notifications HTML", "DISCOVERED"],
    ["ABB Ability", "ABB", "HTML-only PSIRT (no CSAF)", "security.txt empty", "DISCOVERED"],
    ["Beckhoff TwinCAT", "Beckhoff", "BECKHOFF-CSAF (18 advisories)", "CERT@VDE host", "REVIEW_REQUIRED"],
    ["WAGO PFC/I-O", "WAGO", "WAGO-CSAF (84 advisories)", "CERT@VDE host", "REVIEW_REQUIRED"],
    ["Phoenix Contact PLCnext", "Phoenix Contact", "PHOENIX-CONTACT-CSAF (115)", "CERT@VDE host", "REVIEW_REQUIRED"],
    ["CODESYS", "CODESYS", "CODESYS-CSAF (36 advisories)", "CERT@VDE host", "REVIEW_REQUIRED"],
    ["OpenPLC V3", "OpenPLC", "CISA ICSA-25-345-10 (verified lead, 4 CVEs)", "See research backlog; candidate for a reviewed knowledge batch", "EOL; upgrade to v4"],
]
write_sheet(wb, "5. Industrial Products", "Industrial Product Intelligence (baseline + CSAF-linked)",
            ["Product Family", "Vendor", "Source", "Coverage Note", "Status / License"],
            ip_rows, [30, 22, 38, 50, 30], wrap_cols={3, 4})

# ============ Sheet 6: IoT and Consumer ============
iot_candidates = [
    ["Google Nest", "Google", "DISCOVERED", "P2", "https://support.google.com/googlenest/answer/9262506"],
    ["Amazon Ring", "Amazon", "DISCOVERED", "P2", "https://support.ring.com/hc/en-us/articles/360034196171-Security-Updates"],
    ["TP-Link Kasa/Tapo", "TP-Link", "DISCOVERED", "P2", "https://www.tp-link.com/us/security-advisory/"],
    ["Hikvision", "Hikvision", "DISCOVERED", "P2", "https://www.hikvision.com/en/support/cybersecurity/"],
    ["Dahua", "Dahua", "DISCOVERED", "P2", "https://www.dahuasecurity.com/support/cybersecurity"],
    ["Synology", "Synology", "DISCOVERED", "P2", "https://www.synology.com/en-global/security"],
    ["QNAP", "QNAP", "DISCOVERED", "P2", "https://www.qnap.com/en/security-advisory"],
    ["Ubiquiti", "Ubiquiti", "DISCOVERED", "P2", "https://help.ui.com/hc/en-us/articles/360046219753"],
    ["Reolink", "Reolink", "DISCOVERED", "P2", "https://reolink.com/security-advisory/"],
    ["Axis", "Axis Communications", "DISCOVERED", "P2", "https://www.axis.com/en-us/support/advisories"],
]
write_sheet(wb, "6. IoT and Consumer", "IoT / Consumer / Smart Home (candidates pending research)",
            ["Brand", "Vendor", "Verification", "Priority", "PSIRT URL"], iot_candidates,
            [20, 22, 16, 8, 55], url_cols={4})

# ============ Sheet 7: Operating Systems ============
vs = by_domain("os_lifecycle")
rows = [common_row(s) for s in vs]
write_sheet(wb, "7. Operating Systems", "Operating Systems and Lifecycle Sources",
            common_hdr, rows, common_w, url_cols={9}, wrap_cols={7})

# ============ Sheet 8: Networking and Telecom ============
vs = by_domain("networking_telecom")
rows = [common_row(s) for s in vs]
# add a few candidate HTML-only vendors from the grouped entry notes
write_sheet(wb, "8. Networking and Telecom", "Networking / Telecom PSIRT Sources",
            common_hdr, rows, common_w, url_cols={9}, wrap_cols={7})

# ============ Sheet 9: Robotics and Embedded ============
rob_candidates = [
    ["ROS 2", "Open Robotics", "DISCOVERED", "P2", "https://github.com/ros2", "metadata/reference"],
    ["PX4", "PX4 community", "DISCOVERED", "P2", "https://github.com/PX4/PX4-Autopilot", "metadata/reference"],
    ["ArduPilot", "ArduPilot community", "DISCOVERED", "P2", "https://github.com/ArduPilot/ardupilot", "metadata/reference"],
    ["FreeRTOS", "AWS/FreeRTOS", "DISCOVERED", "P2", "https://github.com/FreeRTOS/FreeRTOS", "metadata/reference"],
    ["Zephyr", "Zephyr Project", "DISCOVERED", "P2", "https://github.com/zephyrproject-rtos/zephyr", "metadata/reference"],
    ["U-Boot", "U-Boot community", "DISCOVERED", "P2", "https://github.com/u-boot/u-boot", "metadata/reference"],
    ["Espressif ESP-IDF", "Espressif", "DISCOVERED", "P2", "https://github.com/espressif/esp-idf", "metadata/reference"],
    ["DJI", "DJI", "DISCOVERED", "P2", "https://security.dji.com/en/guidelines", "metadata/reference"],
]
write_sheet(wb, "9. Robotics and Embedded", "Robotics / Drones / Embedded (candidates pending)",
            ["Project", "Vendor", "Verification", "Priority", "URL", "Safety Class"], rob_candidates,
            [20, 22, 16, 8, 50, 16], url_cols={4})

# ============ Sheet 10: Industrial Process Datasets ============
proc_candidates = [
    ["SWaT", "iTrust, SUTD", "DISCOVERED", "P2", "Water treatment testbed; secure water treatment"],
    ["WADI", "iTrust, SUTD", "DISCOVERED", "P2", "Water distribution testbed"],
    ["BATADAL", "BATADAL challenge", "DISCOVERED", "P2", "Water distribution attack-detection"],
    ["HAI Security Dataset", "Hyungshin Han et al.", "DISCOVERED", "P2", "HIL-based Augmented ICS"],
    ["Tennessee Eastman", "TE process sim", "DISCOVERED", "P2", "Chemical process simulation"],
    ["TON_IoT", "TON_IoT project", "DISCOVERED", "P2", "IoT/OT telemetry + network datasets"],
]
write_sheet(wb, "10. Industrial Process Datasets", "Industrial Process / Telemetry Datasets (candidates pending)",
            ["Dataset", "Publisher", "Verification", "Priority", "Note"], proc_candidates,
            [20, 24, 16, 8, 55], wrap_cols={4})

# ============ Sheet 11: Network Traffic Datasets ============
pcap_candidates = [
    ["Modbus PCAP corpora", "various research", "DISCOVERED", "P2", "Modbus/TCP traffic captures"],
    ["S7 PCAP corpora", "various research", "DISCOVERED", "P2", "Siens S7comm captures"],
    ["OPC UA PCAP", "various research", "DISCOVERED", "P2", "OPC UA captures"],
    ["DNP3 / IEC 104 PCAP", "various research", "DISCOVERED", "P2", "Power protocol captures"],
    ["Zeek JSON exports", "Zeek project", "DISCOVERED", "P2", "Offline flow/log analysis"],
    ["Suricata EVE JSON", "Suricata project", "DISCOVERED", "P2", "Offline IDS event analysis"],
]
write_sheet(wb, "11. Network Traffic Datasets", "Network Traffic / PCAP / Protocol Datasets (candidates pending)",
            ["Dataset", "Publisher", "Verification", "Priority", "Note"], pcap_candidates,
            [24, 24, 16, 8, 55], wrap_cols={4})

# ============ Sheet 12: Exploit Reference Metadata ============
vs = by_domain("exploit_reference", "threat_intelligence")
rows = []
for s in vs:
    rows.append([s["id"], s["name"], s.get("publisher", ""), s.get("verification_state", ""),
                 (s.get("licensing") or {}).get("state", ""), vol_records(s) or "",
                 s.get("safety_class", "data_only"), s.get("canonical_url", "")])
write_sheet(wb, "12. Exploit Reference Metadata", "Exploit / PoC Reference Metadata (METADATA ONLY - never execute)",
            ["ID", "Name", "Publisher", "Verification", "License", "Records", "Safety Class", "Canonical URL"],
            rows, [22, 30, 22, 18, 22, 12, 16, 50], url_cols={7}, wrap_cols={})

# ============ Sheet 13: Vulnerability Records ============
vr_rows = [
    ["CVE List V5 (published records)", "CVE Program", "UNKNOWN (repo count blocked by GitHub API)", "publisher_reported", "https://github.com/CVEProject/cvelistV5"],
    ["NVD CVE (enriched)", "NIST", 426117, "measured (API totalResults)", "https://services.nvd.nist.gov/rest/json/cves/2.0"],
    ["EUVD", "ENISA", "UNKNOWN (app unavailable)", "UNKNOWN", "https://euvd.enisa.europa.eu/"],
    ["CISA KEV (exploitation signals)", "CISA", 1781, "publisher_reported (count field)", "https://github.com/cisagov/kev-data"],
    ["FIRST EPSS (exploitation probability)", "FIRST", "UNKNOWN (row count)", "UNKNOWN", "https://www.first.org/epss/data"],
    ["OSV (aggregated)", "Google/OpenSSF", "UNKNOWN (no published count)", "UNKNOWN", "https://osv.dev/"],
    ["GHSA (reviewed)", "GitHub", 37860, "publisher_reported", "https://github.com/advisories"],
    ["GHSA (unreviewed)", "GitHub", 368290, "publisher_reported", "https://github.com/advisories"],
    ["GHSA (malware)", "GitHub", 127014, "publisher_reported", "https://github.com/advisories"],
    ["CERT/CC VU# notes", "CERT/CC", ">3500 (approx)", "publisher_reported", "https://www.kb.cert.org/vuls/"],
    ["NOTE", "", "NVD 426117 is NVD's enriched-CVE count, NOT the CVE Program published-record count; the two must not be conflated or summed.", "", ""],
    ["NOTE", "", "GHSA reviewed/unreviewed/malware are distinct record classes; never summed into one vulnerability count.", "", ""],
]
write_sheet(wb, "13. Vulnerability Records", "Vulnerability Record Counts (separated by record class)",
            ["Source", "Publisher", "Count", "Value Kind", "URL"], vr_rows,
            [30, 22, 30, 28, 50], url_cols={4}, wrap_cols={2, 3})

# ============ Sheet 14: Licensing and Restrictions ============
lic_rows = []
for s in sources:
    lic = s.get("licensing") or {}
    lic_rows.append([s["id"], s["name"], lic.get("state", ""), lic.get("license", ""),
                     lic.get("redistribution", ""), lic.get("commercial_use", ""),
                     lic.get("evidence_url", "")])
write_sheet(wb, "14. Licensing and Restrictions", "Licensing and Redistribution Classification",
            ["ID", "Name", "License State", "License", "Redistribution", "Commercial Use", "Evidence URL"],
            lic_rows, [22, 30, 22, 40, 22, 16, 50], url_cols={6}, wrap_cols={3})

# ============ Sheet 15: Coverage Gaps ============
gap_rows = [
    ["IoT / consumer / smart home", "PENDING", "Candidate brands identified (Nest, Ring, TP-Link, Hikvision, Dahua, Synology, QNAP, etc.); not yet measured."],
    ["Robotics / drones / embedded", "PENDING", "Candidate projects (ROS2, PX4, ArduPilot, FreeRTOS, Zephyr, U-Boot, Espressif, DJI); not yet measured."],
    ["Industrial process / telemetry", "PENDING", "SWaT/WADI/BATADAL/HAI/Tennessee Eastman; sizes/labels/licenses to measure."],
    ["Network traffic / PCAP", "PENDING", "Protocol PCAP corpora + Zeek/Suricata exports; offline benchmarks."],
    ["Networking vendor feeds (deep)", "PARTIAL", "Cisco openVuln needs OAuth; Juniper/Fortinet/Palo Alto/Check Point/MikroTik/Ubiquiti/TP-Link/NETGEAR/HPE Aruba/F5 HTML-only or 403/404/JS-rendered."],
    ["EUVD count", "BLOCKED", "App unavailable during measurement; retry from browser-like fetch path."],
    ["NVD CPE Match count/size", "BLOCKED", "Feeds 403 (Akamai) / 404 from this egress; no paginated API with totalResults."],
    ["CVE List V5 repo record count", "BLOCKED", "GitHub REST API 403 (unauth 60/hr rate-limited); releases page JS-rendered."],
    ["EPSS row count", "BLOCKED", "Would require decompressing the CSV.gz (not downloaded)."],
    ["OSV exact record count", "BLOCKED", "Publisher publishes no count; bucket too large to enumerate anonymously."],
    ["CWE weakness count", "BLOCKED", "Needs XML parse; publisher shows no count on downloads page."],
    ["CERT/CC exact current count", "PARTIAL", "Publisher-reported 'over 3,500'; archive frozen 2024-05."],
    ["GHSA repo file count / size", "BLOCKED", "GitHub REST API 403 rate-limited."],
]
write_sheet(wb, "15. Coverage Gaps", "Coverage Gaps and Blocked Measurements",
            ["Domain / Metric", "Status", "Note"], gap_rows, [34, 14, 70], wrap_cols={2})

# ============ Sheet 16: Top 30 Priorities ============
# rank by priority then andromeda_value
VAL = {"critical": 4, "high": 3, "medium": 2, "low": 1}
PRIO = {"P0": 4, "P1": 3, "P2": 2, "P3": 1}
ranked = sorted(sources, key=lambda s: (PRIO.get(s.get("priority", "P3"), 1), VAL.get((s.get("integration") or {}).get("andromeda_value", "low"), 1)), reverse=True)
top_rows = []
for i, s in enumerate(ranked[:30], 1):
    top_rows.append([i, s["id"], s["name"], s.get("priority", ""),
                     (s.get("integration") or {}).get("andromeda_value", ""),
                     (s.get("licensing") or {}).get("state", ""),
                     s.get("verification_state", ""), s.get("canonical_url", "")])
write_sheet(wb, "16. Top 30 Priorities", "Top 30 Integration Priorities (ranked by priority + ANDROMEDA value)",
            ["Rank", "ID", "Name", "Priority", "Value", "License", "Verification", "Canonical URL"],
            top_rows, [6, 22, 30, 8, 12, 22, 22, 50], url_cols={7})

# ============ Sheet 17: Source Evidence ============
ev_rows = []
for c in ledger:
    ps = c.get("primary_source") or {}
    ev_rows.append([c.get("claim_id", ""), c.get("claim_type", ""), c.get("entity", ""),
                    c.get("state", ""), c.get("value_kind", ""), c.get("retrieval_date", ""),
                    ps.get("url", ""), ps.get("publisher", ""),
                    (c.get("reasoning", "") or "")[:200]])
write_sheet(wb, "17. Source Evidence", "Evidence Ledger (claim-level, primary-source URLs)",
            ["Claim ID", "Type", "Entity", "State", "Value Kind", "Retrieval Date", "Primary URL", "Publisher", "Reasoning"],
            ev_rows, [28, 18, 22, 22, 18, 14, 55, 22, 60], url_cols={6}, wrap_cols={8})

wb.save(OUT)
print(f"WROTE {OUT} ({OUT.stat().st_size} bytes)")
print(f"Sheets: {len(wb.sheetnames)}")
for n in wb.sheetnames:
    print(f"  - {n}")
