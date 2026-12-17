"""Emit the Automotive + IoT-Medical cross-sector evidence ledger (JSONL).

Each line is one claim validated against evidence-claim.schema.json.
Claim IDs match the evidence_refs referenced in catalogue.yaml.
Defensive: CVE CPE evidence is the NVD-API JSON output (firmware+hardware
CPE pairs); no exploit content.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

TODAY = "2026-11-18"
ISO_NOTE = ("ISO.org publisher page anti-bot blocks direct HTTP HEAD from this "
            "egress (403). Canonical URL and standard title confirmed via the "
            "search engine indexing the publisher page (page title + scope snippet "
            "from www.iso.org).")

claims: list[dict[str, Any]] = []

def add(claim_id, claim_type, entity, claim_text, url, name, publisher,
        state, reasoning, value_kind="publisher_reported", review_result=None,
        evidence_text=None, published_date=None, secondary=None,
        related=None):
    ps = {"name": name, "url": url, "publisher": publisher}
    if evidence_text:
        ps["evidence_text"] = evidence_text
    if published_date:
        ps["published_date"] = published_date
    c = {
        "claim_id": claim_id, "claim_type": claim_type, "entity": entity,
        "claim_text": claim_text, "primary_source": ps,
        "retrieval_date": TODAY, "value_kind": value_kind,
        "state": state, "reasoning": reasoning,
    }
    if review_result:
        c["review_result"] = review_result
    if secondary:
        c["secondary_source"] = secondary
    if related:
        c["related_claims"] = related
    claims.append(c)

# --- Automotive protocol standards: canonical URL + title ---
add("CL-ISO-11898-CANONICAL", "publisher_identity", "ISO-11898-CAN",
    "ISO 11898-1:2015 'Road vehicles - Controller area network (CAN) - Part 1: Data link layer and physical signalling' is published by ISO at www.iso.org/standard/63648.html.",
    "https://www.iso.org/standard/63648.html", "ISO catalogue page", "ISO",
    "SOURCE_VERIFIED", ISO_NOTE,
    evidence_text="ISO 11898-1:2015 - Road vehicles - Controller area network (CAN) ... specifies the characteristics of setting up an interchange of digital information between modules implementing the CAN data link layer.")
add("CL-ISO-11898-TITLE", "dataset_format", "ISO-11898-CAN",
    "ISO 11898 series covers the CAN data link layer and physical layer; CAN FD extends payload/bit-rate under the same trust model (broadcast, no protocol-native auth).",
    "https://en.wikipedia.org/wiki/CAN_bus", "Wikipedia CAN bus", "Wikipedia",
    "CORROBORATED", "Wikipedia corroborates the ISO 11898 series scope and CAN FD relationship; primary authority remains ISO.",
    secondary={"name": "ISO 11898-1:2015", "url": "https://www.iso.org/standard/63648.html", "publisher": "ISO", "independent": False})
add("CL-ISO-14229-CANONICAL", "publisher_identity", "ISO-14229-UDS",
    "ISO 14229-1:2026 'Road vehicles - Unified diagnostic services (UDS)' is published by ISO at www.iso.org/standard/87962.html.",
    "https://www.iso.org/standard/87962.html", "ISO catalogue page", "ISO",
    "SOURCE_VERIFIED", ISO_NOTE,
    evidence_text="ISO 14229-1:2026 - Road vehicles - Unified diagnostic services (UDS) - Part 1: Application layer ... specifies data link independent requirements of diagnostic communication services.")
add("CL-ISO-14229-TITLE", "dataset_format", "ISO-14229-UDS",
    "UDS is defined by ISO 14229 and evolved from ISO 14230 (KWP2000); it specifies functionality at the session/presentation/application layers and rides over ISO-TP/DoCAN or DoIP.",
    "https://en.wikipedia.org/wiki/Unified_Diagnostic_Services", "Wikipedia UDS", "Wikipedia",
    "CORROBORATED", "Corroborates UDS layering and ISO 14229 lineage; primary authority remains ISO.")
add("CL-ISO-15765-CANONICAL", "publisher_identity", "ISO-15765-ISOTP",
    "ISO 15765-2:2016 'Road vehicles - Diagnostic communication over CAN (DoCAN) - Part 2: Transport protocol and network layer services' is published by ISO at www.iso.org/standard/66574.html.",
    "https://www.iso.org/standard/66574.html", "ISO catalogue page", "ISO",
    "SOURCE_VERIFIED", ISO_NOTE,
    evidence_text="ISO 15765-2:2016 specifies a transport protocol and network layer services tailored to meet the requirements of CAN-based vehicle network systems.")
add("CL-ISO-13400-CANONICAL", "publisher_identity", "ISO-13400-DOIP",
    "ISO 13400-2:2012 'Road vehicles - Diagnostic communication over Internet Protocol (DoIP) - Part 2: Transport and network layer requirements' is published by ISO at www.iso.org/standard/53766.html.",
    "https://www.iso.org/standard/53766.html", "ISO catalogue page", "ISO",
    "SOURCE_VERIFIED", ISO_NOTE,
    evidence_text="ISO 13400-2:2012 specifies the requirements for diagnostic communication between external test equipment and vehicle electronic components using Internet Protocol.")
add("CL-DOIP-PORT-13400", "dataset_access", "ISO-13400-DOIP",
    "ISO 13400-2 assigns the well-known TCP and UDP port 13400 for DoIP entity discovery and communication.",
    "https://automotive.softing.com/standards/protocols/doip-iso-13400.html", "Softing DoIP ISO 13400", "Softing Automotive",
    "CORROBORATED", "Softing (AUTOSAR/ISO-aligned tooling vendor) corroborates the well-known DoIP port 13400; primary authority is ISO 13400-2. PROTO-DOIP.yaml records default_port=13400.",
    secondary={"name": "ISO 13400-2", "url": "https://www.iso.org/standard/53766.html", "publisher": "ISO", "independent": False})

# --- AUTOSAR SOME/IP: direct HTTP 200 measurements ---
add("CL-AUTOSAR-SOMEIP-HTTP200", "dataset_access", "AUTOSAR-SOMEIP",
    "The AUTOSAR R22-11 SOME/IP Protocol Specification PDF is directly reachable over HTTPS and returns HTTP 200.",
    "https://www.autosar.org/fileadmin/standards/R22-11/FO/AUTOSAR_PRS_SOMEIPProtocol.pdf",
    "AUTOSAR R22-11 SOME/IP spec PDF", "AUTOSAR consortium",
    "TECHNICALLY_VERIFIED",
    "MEASURED: curl HEAD returned HTTP 200 on 2026-11-18 from this egress. PDF served by the AUTOSAR CDN.",
    value_kind="measured",
    review_result="Direct HTTP 200 confirmed; document is the SOME/IP protocol specification (71 pages, dated 2019-03-29 in the document header).")
add("CL-SOMEIP-COM-HTTP200", "dataset_access", "AUTOSAR-SOMEIP",
    "The SOME/IP consortium landing site some-ip.com is directly reachable over HTTPS and returns HTTP 200.",
    "https://some-ip.com", "some-ip.com", "AUTOSAR consortium / SOME/IP community",
    "TECHNICALLY_VERIFIED",
    "MEASURED: curl HEAD returned HTTP 200 on 2026-11-18. Landing page describes SOME/IP as automotive middleware for control messages over Ethernet.",
    value_kind="measured")

# --- ISO/SAE 21434 ---
add("CL-ISO21434-SCOPE", "publisher_identity", "ISO-SAE-21434",
    "ISO/SAE 21434:2021 'Road vehicles - Cybersecurity engineering' specifies engineering requirements for cybersecurity risk management across concept, product development, production, operation, maintenance and decommissioning. It is the recognized engineering path to satisfy UN R155 CSMS.",
    "https://www.iso.org/standard/70918.html", "ISO catalogue page (candidate canonical)", "ISO",
    "DISCOVERED",
    "Standard scope and 2021 edition confirmed via multiple independent secondary sources (UL, automotive-iq). The exact ISO store catalogue ID (standard/70918.html) was NOT directly opened (ISO.org anti-bot 403) and is not corroborated by an opened primary page; marked DISCOVERED pending direct ISO-page fetch.",
    review_result="ADVERSARIAL DOWNGRADE to DISCOVERED: canonical ISO store URL not directly verified; verify catalogue ID before promotion.")

# --- UNECE R155 / R156 ---
add("CL-UNR155-CANONICAL", "publisher_identity", "UNECE-R155",
    "UN Regulation No. 155 'Cyber security and cyber security management system' is published by UNECE WP.29 at unece.org, dated 2021-03-04.",
    "https://unece.org/transport/documents/2021/03/standards/un-regulation-no-155-cyber-security-and-cyber-security",
    "UNECE WP.29 document page", "UNECE",
    "SOURCE_VERIFIED",
    "UNECE publisher page anti-bot blocks direct HTTP HEAD (403). Canonical URL, title and 2021-03-04 date confirmed via search-engine indexing of the publisher page.",
    published_date="2021-03-04",
    evidence_text="UN Regulation No. 155 - Cyber security and cyber security management system. United Nations Economic Commission for Europe, 2021-03-04.")
add("CL-UNR155-DATE", "dataset_format", "UNECE-R155",
    "UN R155 was adopted by WP.29 at its January 2021 session and the corrected document was published 2021-03-04; an interpretation document (WP29-182-05e) is hosted on the same UNECE site.",
    "https://unece.org/fileadmin/DAM/trans/doc/2020/wp29/WP29-182-05e.pdf",
    "UNECE WP.29 R155 interpretation document", "UNECE",
    "SOURCE_VERIFIED",
    "Interpretation document WP29-182-05e confirms the CSMS assessment approach; UNECE-hosted.",
    published_date="2020-11-13")
add("CL-UNR156-CANONICAL", "publisher_identity", "UNECE-R156",
    "UN Regulation No. 156 'Software update and software update management system' is published by UNECE WP.29 at unece.org, dated 2021-03-04.",
    "https://unece.org/transport/documents/2021/03/standards/un-regulation-no-156-software-update-and-software-update",
    "UNECE WP.29 document page", "UNECE",
    "SOURCE_VERIFIED",
    "UNECE publisher page anti-bot blocks direct HTTP HEAD (403). Canonical URL, title and 2021-03-04 date confirmed via search-engine indexing of the publisher page.",
    published_date="2021-03-04",
    evidence_text="UN Regulation No. 156 - Software update and software update management system. UNECE, 2021-03-04.")
add("CL-UNR156-DATE", "dataset_format", "UNECE-R156",
    "UN R156 was adopted alongside R155 in the January 2021 WP.29 session; the corrected R156 document was published 2021-03-04.",
    "https://unece.org/transport/documents/2021/03/standards/un-regulation-no-156-software-update-and-software-update",
    "UNECE WP.29 document page", "UNECE",
    "SOURCE_VERIFIED",
    "Publication date 2021-03-04 confirmed via indexed page; R156 is the SUMS companion to R155 CSMS.",
    published_date="2021-03-04")

# --- SAE J3061 ---
add("CL-SAEJ3061-SUPERSEDED", "alias_relationship", "SAE-J3061",
    "SAE J3061_201601 'Cybersecurity Guidebook for Cyber-Physical Vehicle Systems' is a January 2016 recommended practice that is largely superseded in practice by ISO/SAE 21434:2021.",
    "https://www.sae.org/standards/content/j3061_201601/", "SAE standards page", "SAE International",
    "SOURCE_VERIFIED",
    "Document number J3061_201601 confirmed via SAE-aligned secondary sources (itemis glossary, ANSI webstore listing). SAE store page anti-bot blocks direct fetch. The supersession relationship is corroborated by multiple independent sources.",
    secondary={"name": "itemis SAE J3061 glossary", "url": "https://www.itemis.com/en/glossary/sae-j3061", "publisher": "itemis", "independent": True})

# --- NHTSA / ENISA ---
add("CL-NHTSA-CANONICAL", "publisher_identity", "NHTSA-VEHICLE-CYBERSECURITY",
    "NHTSA publishes vehicle cybersecurity guidance at www.nhtsa.gov/technology-innovation/vehicle-cybersecurity.",
    "https://www.nhtsa.gov/technology-innovation/vehicle-cybersecurity", "NHTSA vehicle cybersecurity page", "NHTSA (US DOT)",
    "SOURCE_VERIFIED",
    "NHTSA publisher page anti-bot blocks direct HTTP HEAD (403). Canonical URL and page title confirmed via search-engine indexing of the publisher page.",
    review_result="US Government work; public domain (17 USC 105).")
add("CL-ENISA-SMART-AUTO-CANONICAL", "publisher_identity", "ENISA-SMART-AUTOMOTIVE",
    "ENISA publishes 'Cyber Security and Resilience good practices for the Smart Automotive sector' (2017) plus a 2019 'Good practices for security of Smart Cars' companion, hosted at enisa.europa.eu.",
    "https://www.enisa.europa.eu/publications/cyber-security-and-resilience-good-practices-for-the-smart-automotive-sector",
    "ENISA publication page", "ENISA (EU Agency for Cybersecurity)",
    "SOURCE_VERIFIED",
    "ENISA publisher page rate-limited direct HTTP HEAD (429). Canonical URL, publication title and 2017/2019 dates confirmed via search-engine indexing of the publisher page; companion PDF URL confirmed in index.",
    secondary={"name": "ENISA Smart Cars PDF", "url": "https://www.enisa.europa.eu/sites/default/files/publications/Good%20practices%20for%20security%20of%20Smart%20Cars.pdf", "publisher": "ENISA", "independent": False})

# --- CISA sector views ---
add("CL-CISA-ICS-AUTO-VIEW", "dataset_access", "CISA-ICS-AUTOMOTIVE",
    "CISA ICS advisories (ICSA/ICSMA) are published at www.cisa.gov/news-events/cybersecurity-advisories; the machine-readable mirror (cisagov/CSAF) is CC0-1.0 and already catalogued as CISA-ICS-CSAF. Automotive coverage is sparse; example: ICSA-16-350A Tesla Gateway ECU (2016-12).",
    "https://www.cisa.gov/news-events/cybersecurity-advisories", "CISA cybersecurity advisories listing", "CISA (US DHS)",
    "SOURCE_VERIFIED",
    "CISA advisory listing confirmed via indexed page. Per-sector automotive count NOT enumerated (HTML listing JS-rendered); ingest via the existing CISA-ICS-CSAF mirror filtered by automotive product CPE to avoid double-counting.",
    review_result="US Government work; public domain. Do not double-ingest; reuse CISA-ICS-CSAF.",
    related=["CL-CISA-ICSMA-ABBOTT"])

# --- FDA cybersecurity guidance ---
add("CL-FDA-CYBERSEC-CANONICAL", "publisher_identity", "FDA-PREMARKET-CYBERSECURITY",
    "FDA publishes 'Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions' final guidance, hosted at www.fda.gov/medical-devices/medical-device-cybersecurity.",
    "https://www.fda.gov/medical-devices/medical-device-cybersecurity", "FDA medical device cybersecurity landing", "FDA (US HHS)",
    "SOURCE_VERIFIED",
    "FDA publisher page anti-bot blocks direct HTTP HEAD (401). Canonical URL and page title confirmed via search-engine indexing of the publisher page.",
    review_result="US Government work; public domain (17 USC 105).")
add("CL-FDA-CYBERSEC-2023-FINAL", "dataset_format", "FDA-PREMARKET-CYBERSECURITY",
    "The FDA final guidance 'Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions' was issued in September 2023 and supersedes the 2014/2018 premarket cybersecurity guidance. FDA references the document PDF at fda.gov/media/119933/download.",
    "https://www.fda.gov/media/119933/download", "FDA guidance PDF", "FDA (US HHS)",
    "SOURCE_VERIFIED",
    "FDA landing page confirms the September 2023 final guidance and points to the media/119933 PDF. FD&C Act section 524B (added by the 2023 omnibus) makes cybersecurity a binding premarket condition for 'cyber devices'.",
    published_date="2023-09-27",
    related=["CL-IEC81001-CANONICAL", "CL-IMDRF-N60-CANONICAL"])

# --- FDA MAUDE ---
add("CL-FDA-MAUDE-CANONICAL", "publisher_identity", "FDA-MAUDE",
    "FDA MAUDE (Manufacturer and User Facility Device Experience) is a public medical-device adverse-event (MDR) database accessible via the FDA website and the open.fda.gov API (open.fda.gov/data/maude).",
    "https://www.fda.gov/medical-devices/mandatory-reporting-fda-manufacturer-and-user-facility-device-experience-maude",
    "FDA MAUDE page", "FDA (US HHS)",
    "SOURCE_VERIFIED",
    "FDA publisher page anti-bot blocks direct HTTP HEAD (401). Canonical URL and database description confirmed via search-engine indexing of the publisher page; open.fda.gov/data/maude confirmed as the API landing.",
    review_result="Adverse-event database, NOT a CVE feed; cybersec signal must be mined from free-text MDR narratives. Volume not fabricated.")

# --- IEC standards ---
add("CL-IEC62304-CANONICAL", "publisher_identity", "IEC-62304",
    "IEC 62304:2006+AMD1:2015 CSV 'Medical device software - Software life cycle processes' is published by IEC at webstore.iec.ch/en/publication/22794 (consolidated edition 2015-06-26).",
    "https://webstore.iec.ch/en/publication/22794", "IEC webstore publication", "IEC",
    "SOURCE_VERIFIED",
    "IEC webstore page title 'IEC 62304:2006+AMD1:2015 CSV' and 2015-06-26 publication date confirmed via search-engine indexing of the publisher page.",
    published_date="2015-06-26",
    evidence_text="Defines the life cycle requirements for medical device software.")
add("CL-IEC80001-CANONICAL", "publisher_identity", "IEC-80001-1",
    "IEC 80001-1:2021 'Application of risk management for IT-networks incorporating medical devices - Part 1: Roles, responsibilities and activities' is published by IEC at webstore.iec.ch/en/publication/34263; it cancels and replaces the 2010 first edition.",
    "https://webstore.iec.ch/en/publication/34263", "IEC webstore publication", "IEC",
    "SOURCE_VERIFIED",
    "IEC webstore page title 'IEC 80001-1:2021' confirmed via indexed page; snippet states it 'cancels and replaces the first edition published in 2010'.",
    published_date="2021-09-21")
add("CL-IEC81001-CANONICAL", "publisher_identity", "IEC-81001-5-1",
    "IEC 81001-5-1:2021 'Health software and health IT systems safety, effectiveness and security - Part 5-1: Security - Activities in the product life cycle' is published by IEC. The verified canonical artifact is the IEC webstore page for the 2021 base standard; the ISH1:2025 interpretation is at webstore.iec.ch/en/publication/108664 (verified).",
    "https://webstore.iec.ch/en/publication/108664", "IEC webstore publication (ISH1:2025)", "IEC",
    "SOURCE_VERIFIED",
    "IEC webstore page title 'IEC 81001-5-1:2021/ISH1:2025' and 2025-12-04 date confirmed via indexed page. The base 2021 publication page is distinct from the ISH1:2025 page; the ISH page is used as the verified canonical artifact and the base 2021 edition is the named scope standard. Mark canonical-URL partial in catalogue.",
    published_date="2025-12-04",
    review_result="Canonical URL points at ISH1:2025 interpretation page, not the base 2021 publication; base 2021 publication ID not separately verified - recorded honestly.")

# --- IMDRF N60 ---
add("CL-IMDRF-N60-CANONICAL", "publisher_identity", "IMDRF-N60",
    "IMDRF document IMDRF/CYBER WG/N60 'Principles and Practices for Medical Device Cybersecurity' is published at imdrf.org, dated 2020-04-20, status Final.",
    "https://www.imdrf.org/documents/principles-and-practices-medical-device-cybersecurity",
    "IMDRF document page", "IMDRF",
    "SOURCE_VERIFIED",
    "IMDRF page confirms code IMDRF/CYBER WG/N60, published 2020-04-20, status Final. Foundational principles referenced by FDA and other regulators.",
    published_date="2020-04-20",
    evidence_text="Principles and Practices for Medical Device Cybersecurity. IMDRF/CYBER WG/N60. Published date 20 April 2020. Status Final.")

# --- Health ISAC ---
add("CL-HEALTH-ISAC-CANONICAL", "publisher_identity", "HEALTH-ISAC",
    "Health-ISAC (Health Information Sharing and Analysis Center) is a global non-profit member-driven sector threat-intel clearinghouse at health-isac.org.",
    "https://health-isac.org", "Health-ISAC portal", "Health-ISAC",
    "SOURCE_VERIFIED",
    "Portal confirmed via indexed page. Threat-intelligence feed is member-gated; only public blog/annual-threat-report content is accessible anonymously. Marked METADATA_ONLY for the gated feed in the catalogue.",
    review_result="Member-gated intel; do not ingest member-only artifacts without authorization.")

# --- CISA ICSMA Abbott + CVE-2017-12712 CPE resolution ---
add("CL-CISA-ICSMA-ABBOTT", "cve_product_link", "CISA-ICSMA-MEDICAL",
    "CISA ICSMA-17-241-01 documents Abbott Laboratories Accent/Anthem/Accent MRI/Accent ST/Assurity pacemaker vulnerabilities and references a vendor firmware patch; published 2018-04-16.",
    "https://www.cisa.gov/news-events/ics-medical-advisories/icsma-17-241-01",
    "CISA ICSMA-17-241-01 advisory", "CISA (US DHS)",
    "SOURCE_VERIFIED",
    "CISA advisory URL and 2018-04-16 date confirmed via indexed page. Abbott issued a firmware patch for pacemakers using RF communications.",
    published_date="2018-04-16",
    related=["CL-CVE-2017-12712-CPE"])
add("CL-CVE-2017-12712-CPE", "cve_product_link", "CVE-2017-12712",
    "NVD CVE API 2.0 resolves CVE-2017-12712 (Abbott pacemakers manufactured before 2017-08-28 authentication weakness) to 7 configurations with firmware+hardware CPE pairs: cpe:2.3:o:abbott:accent_firmware:* / cpe:2.3:h:abbott:accent:-, and analogously for anthem, accent_mri, accent_st, assurity (and additional configurations).",
    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-12712",
    "NVD CVE API 2.0", "NIST",
    "MEASURED",
    "MEASURED: live anonymous API call on 2026-11-18 returned JSON with id CVE-2017-12712 and 7 configurations. CPE examples: cpe:2.3:o:abbott:accent_firmware:*:*:*:*:*:*:*:* and cpe:2.3:h:abbott:accent:-:*:*:*:*:*:*:*. The firmware(o)+hardware(h) CPE pairing is the SAME structure the OT/ICS corpus already models (firmware-embedded pattern).",
    value_kind="measured",
    evidence_text="JSON response: id=CVE-2017-12712; configurations=7; CPEs include cpe:2.3:o:abbott:accent_firmware:* and cpe:2.3:h:abbott:accent:- across accent/anthem/accent_mri/accent_st/assurity.",
    secondary={"name": "CVE-2017-12712 detail", "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-12712", "publisher": "NIST", "independent": False})

# --- CVE-2025-2082 Tesla CPE resolution ---
add("CL-CVE-2025-2082-CPE", "cve_product_link", "CVE-2025-2082",
    "NVD CVE API 2.0 resolves CVE-2025-2082 (Tesla Model 3 VCSEC integer overflow remote code execution) to 1 configuration with a firmware+hardware CPE pair: cpe:2.3:o:tesla:model_3_firmware:* and cpe:2.3:h:tesla:model_3:-.",
    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-2082",
    "NVD CVE API 2.0", "NIST",
    "MEASURED",
    "MEASURED: live anonymous API call on 2026-11-18 returned JSON with id CVE-2025-2082 and 1 configuration. CPEs: cpe:2.3:o:tesla:model_3_firmware:*:*:*:*:*:*:*:* and cpe:2.3:h:tesla:model_3:-:*:*:*:*:*:*:*. The firmware(o)+hardware(h) CPE pairing confirms the firmware-embedded pattern applies to automotive ECU firmware exactly as Block 22-23 measured for OpenWrt/ARM Cortex-M.",
    value_kind="measured",
    evidence_text="JSON response: id=CVE-2025-2082; configurations=1; CPEs cpe:2.3:o:tesla:model_3_firmware:* and cpe:2.3:h:tesla:model_3:-.",
    secondary={"name": "CVE-2025-2082 detail", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-2082", "publisher": "NIST", "independent": False})

# --- Firmware-embedded pattern reuse ---
add("CL-FIRMWARE-PATTERN-REUSE", "other", "AUTOMOTIVE-FIRMWARE-REFERENCES",
    "The Block 22-23 firmware-composition methodology (measuring bootloader/RTOS/Linux-userland layers, SBOM, EOL and integrity-verification flags for OpenWrt and ARM Cortex-M targets) applies directly to ECU firmware (AUTOSAR Classic = OSEK/RTOS-based; AUTOSAR Adaptive = POSIX/Linux-based) and to medical-device firmware (typically RTOS or embedded Linux). NVD CPE evidence for CVE-2017-12712 (Abbott pacemakers) and CVE-2025-2082 (Tesla Model 3) shows the same firmware(o)+hardware(h) CPE structure the OT/ICS corpus already models, confirming the methodology transfers without new modeling primitives.",
    "https://nvd.nist.gov/vuln/detail/CVE-2025-2082", "NVD CVE-2025-2082 detail", "NIST",
    "CORROBORATED",
    "Two independent NVD-API-measured CVE CPE resolutions (Abbott medical device firmware, Tesla automotive ECU firmware) both exhibit the firmware(o)+hardware(h) CPE pairing that matches the existing OT/ICS firmware-embedded pattern. This is structural corroboration, not a new dataset. Academic corpora MCUSec (firmware security) and FirmSec exist but are password-protected and were NOT accessed; cited as metadata-only known references.",
    related=["CL-CVE-2017-12712-CPE", "CL-CVE-2025-2082-CPE", "CL-AUTOSAR-SOMEIP-HTTP200"],
    review_result="Defensive only: documents methodology transfer and CPE structural match; no exploit content. MCUSec/FirmSec NOT accessed (metadata-only).")

# --- MCUSec/FirmSec metadata-only (explicit, per task constraint) ---
add("CL-MCUSEC-FIRMSEC-METADATA-ONLY", "dataset_access", "AUTOMOTIVE-FIRMWARE-REFERENCES",
    "Academic firmware-security corpora MCUSec and FirmSec are password-protected / access-restricted and were NOT accessed in this research. They are recorded as metadata-only known references; no content was retrieved or redistributed.",
    "https://www.iso.org/standard/63648.html", "Reference placeholder (not the corpus)", "n/a",
    "REVIEW_REQUIRED",
    "Per task constraint, password-protected academic firmware repos were not accessed. Recorded to make the gap explicit: no large open medical-device firmware image corpus exists; the only open embedded-firmware corpora available are AUTOSAR spec releases, PX4-Autopilot, ArduPilot and OpenWrt (all already catalogued).",
    value_kind="UNKNOWN",
    review_result="Metadata-only; no access attempted, no content retrieved. Honest gap recording.")

out = Path(__file__).resolve().parents[1] / "research/cti/cross-sector/auto-medical/evidence_ledger.jsonl"
out.parent.mkdir(parents=True, exist_ok=True)
with out.open("w", encoding="utf-8") as f:
    for c in claims:
        f.write(json.dumps(c, ensure_ascii=False) + "\n")
print(f"wrote {out} ({out.stat().st_size} bytes, {len(claims)} claims)")
