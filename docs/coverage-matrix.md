# Coverage Matrix

This document is a repository snapshot, not a compatibility promise or a claim of field effectiveness. Counts use explicit local denominators: matching files in the named directory, entries in the named YAML/JSON list, or configured CI matrix entries. Those denominators describe this repository only; they are not the universe of technologies, devices, services, vulnerabilities, techniques or deployments.

Use the four evidence tiers below consistently. A record can be cataloged without being loaded, loaded without being consumed by a runtime path, and consumed without its behavior being tested across every record or environment.

## 1. Coverage summary

| Dimension | Counted inventory (denominator) | Runtime and test evidence | Limit of the claim |
|---|---|---|---|
| ATT&CK for ICS | **49 declarative technique YAML records** (49/49 `*.yaml` files in `knowledge/attack-techniques/`) | All are parsed by `KnowledgeBase.load()`. The assessment planner uses technique references and preconditions; the simulator interprets typed state effects. `tests/test_kb.py` checks the loaded technique set and record invariants. | A curated subset, not full ATT&CK for ICS coverage. Focused behavior tests do not demonstrate every technique against every modeled asset. |
| Protocol intelligence index | **29 entries in `knowledge/intelligence/protocols.yaml`** (29/29 list entries) | Catalog structure and source attribution are checked by `scripts/review_knowledge.py` and `tests/test_intelligence_catalog.py`. | Cataloged reference data; this index is not itself loaded by `KnowledgeBase.load()` and is not a protocol driver. |
| Detailed protocol profiles | **35 dedicated YAML files in `knowledge/protocols/`** (35/35 `*.yaml` files) | All are loaded into `KnowledgeBase.protocols`. The planner evaluates declared posture warnings; lab-check code consults declared `lab_event_map` entries. Tests exercise selected lookups and behaviors. | Declarative posture knowledge is not live protocol parsing, device connectivity, or proof that a product implements the protocol securely. |
| Product intelligence | **76 product-family records** (76/76 entries in `knowledge/intelligence/products.yaml`); **51 represented vendor/publisher values** across those 76 records | Catalog schema and identity policy are checked by the knowledge review and `tests/test_intelligence_catalog.py`. Runtime reads family IDs only to validate taxonomy links; CVE assessment separately consumes `affected_products` rows embedded in loaded CVE advisories. | The product-family registry is not loaded as a runtime matching table. A family record or taxonomy link is not tested product support, SKU coverage, or confirmed applicability to an installed asset. |
| Technology-domain taxonomy | **31 hierarchical domain records** and **77 product-family links** to 76 distinct families in `knowledge/intelligence/technology-domains.yaml` | Loaded into `KnowledgeBase.technology_domains`; source IDs, family links, parent references, cycles, and non-authorizing policy are checked by the loader and reviewer. Optional LLM context is built only from explicit twin labels and known taxonomy entries. | A taxonomy label is descriptive context, not asset identity, product presence, vulnerability or technique applicability, or authorization. The catalog does not match products or run tests. |
| Vendors / publishers | 51 represented distinct `vendor` values across the 76 product-family records | Recomputed from the `families` list in `knowledge/intelligence/products.yaml`; count reconciliation is included in `tests/test_coverage_matrix.py`. | Representation in the registry is not a vendor integration, compatibility statement, or evidence of testing with vendor equipment. |
| Example digital twins | 9 manifests (9/9 `*.yaml` files in `twin/labs/`) | All packaged lab manifests are loaded and have adjacency built by `test_packaged_lab_twins_load_within_default_budgets` in `tests/test_twin_model.py`. Selected twins are used in focused planner and assessment tests. | Fictional/synthetic simulation models, not vendor-certified configurations or representative site deployments. |
| Offline telemetry | 2 sensor-export formats (Suricata EVE JSON and Zeek JSON) plus the normalized lab JSONL format; 3/3 values are accepted by the read-only assessment CLI | The normalizers, adapter, and exact-rule correlator are exercised by `tests/test_agent_telemetry.py`, `tests/test_agent_adapters.py`, and `tests/test_detection_correlation.py`. | Offline file import only. Normalization and excerpts retain selected fields; this is not packet-capture, engineering-project, universal OT inventory, or live sensor coverage. |
| Nmap XML evidence | One offline XML importer; bounded at 10,000 hosts and 100,000 ports | `engine/ingest/nmap_xml.py` uses `defusedxml`; parser, dispatcher and MCP tests cover host/address/port/service/CPE observations, malformed and DTD/XXE input, resource limits, and explicit `not_assessed` vulnerability applicability. | Imports a previously generated report only. Does not run Nmap, verify current host state, execute NSE output, or confirm CVE applicability. |
| Active network assessment | Bounded TCP connect collector plus one separately authorized HTTP(S) HEAD request. One registered assessment plugin: `network.tcp-exposure`. | TCP workflow requires policy, exact scope, explicit target approval and single-use signed authorization. HEAD binds policy/scope digest, exact host, port and method to one Ed25519 authorization and audits before the request. Tests mock collectors and HTTP transport; no external network is contacted. | TCP reachability and HTTP/TLS responses are observations, not vulnerability findings. HEAD does not read bodies or follow redirects. No service/version fingerprinting, broad protocol checks or CVE applicability; incomplete/unreachable results remain inconclusive. |
| Detection benchmark | 12 synthetic cases (12/12 cases in `benchmarks/fixtures/expectations.json`) | `benchmarks/run.py` executes the expectations registry against the public detection engine API. `tests/test_detection_benchmarks.py` contains 20 test functions and collects 22 pytest items (one 3-value parameterized test). | Conformance on fixed synthetic fixtures only; not field detection accuracy, precision, recall, F1, or production IDS/SIEM performance. |
| Vulnerability intelligence | **10 curated CVE records** (10/10 `CVE-*.yaml` files in `knowledge/intelligence/vulnerabilities/`) plus **25 vulnerability knowledge records** (25/25 `*.yaml` files in `knowledge/vulns/`) | CVEs load into a separate `KnowledgeBase.cve_intelligence` collection and are evaluated by the CVE-to-twin assessment path. Posture vulnerability records load into `KnowledgeBase.vulns` and feed planner predicates. | These are separate record classes and must not be added together as a count of unique vulnerabilities or as exhaustive CVE coverage. Applicability and promotion remain gated by identity, version, review, and source evidence. |
| Legal and regulatory knowledge | **8 source records, 5 instrument records, 8 obligation records and 6 mapping records** in `knowledge/legal/` | `knowledge.legal.load()` validates schema versions, unique IDs, official HTTPS source links and cross-references offline; focused tests cover valid loading and fail-closed unknown references. | Bounded MVP, not global legal coverage. It is research/compliance support only: it does not determine legal applicability, compliance, deadlines or legal advice. Directives, treaties, guidance and domestic implementation remain distinct. |
| Malware pathology | **10 profiles** (10/10 `*.yaml` files in `knowledge/malware-pathology/`) | Profiles load into `KnowledgeBase.malware_profiles`; the planner schedules model comparison and the simulator evaluates declared behavior predicates. `tests/test_kb.py` exercises representative BlackEnergy and Stuxnet mappings. | Declarative behavioral comparison; not malware execution, sample analysis, detection deployment, or a test of every behavior in every profile. |
| Python | Package metadata requires Python `>=3.10`; the configured CI matrix contains 3/3 entries: 3.10, 3.11, and 3.12 | GitHub Actions runs the matrix on Ubuntu 24.04. | Does not establish runtime compatibility on every operating system or Python version beyond the declared/tested matrix. |
| Host OS intelligence | 64 bounded product/lifecycle records across 12 families: Windows 10/11 IoT Enterprise LTSC, Windows Server, Windows 10/11 Home/Pro desktop, Ubuntu LTS, Debian Stable/Oldstable, macOS (Sequoia, Sonoma, Ventura, Monterey), iOS (27, 26, 18), Android 16, BlackBerry QNX, FreeRTOS, VxWorks, and Zephyr | Catalog data is reviewed as knowledge. | These records describe industrial and corporate host-product intelligence; they do not prove that the application itself was tested on each operating system. |
| macOS | macOS has bounded lifecycle records (4 generations); Apple does not publish fixed end-of-support dates, so EOL remains UNKNOWN. macOS is not in the configured CI matrix. | No macOS CI validation is declared. | Do not advertise macOS as a supported or CI-validated runtime platform. |
| Auto-medical research domain | **21 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `auto-medical/catalogue.yaml`) (21/21 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Device-level automotive and medical research; not hospital-network or fleet-wide coverage, not exhaustive, and not curated knowledge. |
| Aviation avionics research domain | **5 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `aviation-avionics/catalogue.yaml`) (5/5 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded avionics and aviation-system research; not exhaustive and not curated knowledge. |
| Cloud-edge OT research domain | **16 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `cloud-edge-ot/catalogue.yaml`) (16/16 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded cloud/edge/OT research; not exhaustive and not curated knowledge. |
| Consumer IoT research domain | **7 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `consumer-iot/catalogue.yaml`) (7/7 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded consumer-IoT research; not exhaustive and not curated knowledge. |
| Corporate IT research domain | **14 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `corporate-it/catalogue.yaml`) (14/14 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded enterprise identity, endpoint and network-protocol research; not exhaustive and not curated knowledge. |
| Drones/UAV research domain | **7 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `drones-uav/catalogue.yaml`) (7/7 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded drone/UAV research; not exhaustive and not curated knowledge. |
| Energy/buildings research domain | **6 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `energy-buildings/catalogue.yaml`) (6/6 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded energy and building-automation research; not exhaustive and not curated knowledge. |
| Enterprise cloud research domain | **6 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `enterprise-cloud/catalogue.yaml`) (6/6 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded enterprise-cloud research; not exhaustive and not curated knowledge. |
| EV charging research domain | **8 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `ev-charging/catalogue.yaml`) (8/8 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded OCPP and connected-EV-charging research; not exhaustive and not curated knowledge. |
| Healthcare IT research domain | **8 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `healthcare-it/catalogue.yaml`) (8/8 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded HL7/FHIR, DICOM and clinical-network research; excludes individual medical-device scope, and is not exhaustive or curated knowledge. |
| Maritime research domain | **7 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `maritime/catalogue.yaml`) (7/7 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded maritime research; not exhaustive and not curated knowledge. |
| Mobile OS research domain | **8 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `mobile-os/catalogue.yaml`) (8/8 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded Android/iOS security-model and lifecycle research; not exhaustive and not curated knowledge. |
| Physical security research domain | **8 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `physical-security/catalogue.yaml`) (8/8 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded badge, access-control, CCTV and NVR network-security research; not exhaustive and not curated knowledge. |
| Rail transport research domain | **6 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `rail-transport/catalogue.yaml`) (6/6 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded ERTMS/ETCS and railway-signalling research; not exhaustive and not curated knowledge. |
| Retail/payments research domain | **8 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `retail-payments/catalogue.yaml`) (8/8 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded PCI DSS and POS research; not exhaustive and not curated knowledge. |
| Robotics research domain | **5 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `robotics/catalogue.yaml`) (5/5 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded robotics research; not exhaustive and not curated knowledge. |
| SBOM research domain | **21 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `sbom/catalogue.yaml`) (21/21 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded software-bill-of-materials research; not exhaustive and not curated knowledge. |
| Telecom/5G research domain | **4 source entries** (historical research-archive data investigated from cited sources; removed from the public source tree and never loaded through any engine runtime path; historical source list: `telecom-5g/catalogue.yaml`) (4/4 entries in the `sources` list) | Research-archive data only: not loaded by any runtime path. | Initial baseline, expanding. Bounded SS7, Diameter, GTP and 5G-core research; not exhaustive and not curated knowledge. |

## 2. Industrial protocol index and runtime profiles

The source-attributed protocol index currently has 29/29 entries in `knowledge/intelligence/protocols.yaml`:

| Domain | Protocols / profiles |
|---|---|
| Industrial Ethernet and PLC communications | Modbus/TCP, Modbus Security, Siemens S7 communication, EtherNet/IP, CIP Safety, CIP Security, PROFINET RT/DCP, EtherCAT, Omron FINS |
| Serial and fieldbus | Modbus RTU, IEC 60870-5-101, PROFIBUS DP, HART, FOUNDATION Fieldbus |
| Utility telecontrol and substations | IEC 60870-5-104, DNP3, IEC 61850 MMS, IEC 61850 GOOSE, IEC 61850 Sampled Values |
| Industrial messaging | OPC UA Client/Server, OPC UA PubSub, MQTT, Sparkplug, DDS |
| Building automation | BACnet, BACnet Secure Connect, KNX |
| Industrial wireless / instrumentation | WirelessHART, ISA100 Wireless / IEC 62734 |

The detailed profile directory separately contains 35/35 `*.yaml` files in `knowledge/protocols/`. The index and profile directories are different record sets with different purposes. Their matching current counts do not make them additive, prove a one-to-one semantic mapping, or show that each protocol has a tested runtime implementation.

### 2.1 Cataloged, loaded, and behaviorally consumed — with testing shown separately

The tier labels are **Cataloged and catalog-review validated only**, **Loaded into the runtime KnowledgeBase**, and **Behaviorally consumed**. The separate Tested column records which automated checks exercise the path; it does not promote a catalog or loaded record to a tested behavior.

| Record set | Cataloged | Loaded | Consumed by an engine path | Tested evidence and boundary |
|---|---|---|---|---|
| `knowledge/intelligence/protocols.yaml` (29 index entries) | Yes; validated for internal structure, source references, layer/domain fields, and non-authorizing policy | No; not one of the directories read by `KnowledgeBase.load()` | No direct runtime lookup of this index is established by the current loader/planner path | `tests/test_intelligence_catalog.py` and `tests/test_coverage_matrix.py` validate catalog data and counts; they do not test protocol traffic or devices. |
| `knowledge/protocols/*.yaml` (35 profiles) | Yes | Yes; `KnowledgeBase.load()` parses the profile directory and cross-validates technique references | `engine/orchestrator/planner.py` evaluates each declared `posture_warnings` condition; `engine/labcheck.py` looks up declared `lab_event_map` entries | `tests/test_protocols.py`, `tests/test_protocol_expansion.py`, `tests/test_kb.py`, and `tests/test_labcheck.py` exercise selected lookup, warning, and lab-map behavior. This is not exhaustive behavior testing of all profiles. |
| `knowledge/intelligence/products.yaml` (76 families / 51 known vendor values) | Yes; catalog and identity-policy data | Product records are not loaded into `KnowledgeBase`; family IDs are read only to validate taxonomy links | No separate runtime product-family catalog lookup is claimed. CVE matching instead consumes `affected_products` rows embedded in the loaded CVE records. | `tests/test_intelligence_catalog.py` checks catalog structure and exact-identity policy; `tests/test_applicability.py` and `tests/test_cve_intelligence.py` test selected matching paths. They do not establish that every registry family is supported. |
| `knowledge/intelligence/technology-domains.yaml` (31 domains / 77 links to 76 families) | Yes; version, sources, hierarchy, family links, and non-authorizing policy are reviewed | Yes; loaded as `KnowledgeBase.technology_domains`; product IDs are read only to validate cross-references | `engine/orchestrator/technology_context.py` resolves explicit twin labels and parents into bounded, read-only prompt context for assessment prioritization. No product match or technique-applicability path consumes the taxonomy. | `tests/test_kb.py`, `tests/test_intelligence_catalog.py`, `tests/test_review_knowledge.py`, `tests/test_twin_model.py`, and `tests/test_llm_output.py` cover loading, references, non-authorizing policy, explicit labels, privacy minimization, and candidate-set preservation. |
| `knowledge/attack-techniques/*.yaml` (49 records) | Yes | Yes; loaded as `KnowledgeBase.techniques` | `engine/orchestrator/planner.py` considers referenced techniques and checks their preconditions; `engine/orchestrator/simulate.py` applies permitted typed effects to the in-memory twin state. | `tests/test_kb.py` checks the loaded inventory and common record invariants; focused tests exercise selected predicates/effects. There is no claim that all 49 techniques have independent end-to-end behavior tests. |
| `knowledge/playbooks/*.yaml` (11 records, including `PB-OT-MANAGEMENT-PROTOCOL` added after the defensive coverage review below) | Yes | Yes; loaded as `KnowledgeBase.playbooks` | The planner evaluates each trigger against the selected twin and adds its recommended technique IDs as candidates; technique preconditions must still match before simulation is planned. | `tests/test_kb.py` evaluates playbook triggers against the water-treatment twin and asserts selected matches; `tests/test_playbook_phase6.py` covers the management-protocol playbook. This does not prove every playbook fires correctly across every environment. |
| `knowledge/vulns/*.yaml` (25 posture records) | Yes | Yes; loaded as `KnowledgeBase.vulns` | The planner evaluates each record's `applicability` predicates and uses linked techniques as candidates when they match the twin. | `tests/test_kb.py`, `tests/test_predicates.py`, and related planner/applicability tests exercise selected predicate and cross-reference behavior; not every posture in every twin is field validated. |
| `knowledge/malware-pathology/*.yaml` (10 profiles) | Yes | Yes; loaded as `KnowledgeBase.malware_profiles` | The planner schedules `MATCH_MALWARE_PROFILE` comparison; behavior `requires` predicates are compared against the twin. | `tests/test_kb.py` checks all profiles have behaviors and uses representative BlackEnergy/Stuxnet mappings. This does not execute malware or establish detection effectiveness. |
| `knowledge/intelligence/vulnerabilities/CVE-*.yaml` (10 advisories) | Yes; source and product-row evidence is reviewed separately from posture vulnerability records | Yes; loaded into `KnowledgeBase.cve_intelligence`, with the source registry when present | `engine/cve_intelligence.py` evaluates embedded `affected_products` against explicit asset identity/version fields; the orchestrator includes the results in reports. | `tests/test_cve_intelligence.py`, `tests/test_applicability.py`, `tests/test_cve_source_reconciliation.py`, and `tests/test_intelligence_catalog.py` exercise loader, identity/version, review, and selected source-reconciliation behavior. Loaded/evaluated does not mean automatically promoted to a finding. |

**Important loader boundary.** `KnowledgeBase.load()` reads the `attack-techniques`, `playbooks`, `malware-pathology`, `vulns`, and `protocols` directories, plus the separate CVE advisory directory, source registry, and technology-domain taxonomy. It reads product-family IDs only to validate taxonomy links; it does not load family records for runtime product matching. The protocol index, coverage index, tools catalog, advisory index, and threat-advisory directory are not loaded into the runtime `KnowledgeBase`. `scripts/review_knowledge.py` checks repository-internal structure and references; passing that review is not proof that a record is used by the runtime.

### 2.2 Defensive playbook scenario coverage

The 2026-11-02 playbook review compared the records loaded at that time with defensive outcomes. It produced `PB-OT-MANAGEMENT-PROTOCOL`, bringing the loaded set to eleven. Other outcomes are handled by existing engine paths or are not expressible as static playbook triggers.

| Defensive outcome | Covered by | Notes |
|---|---|---|
| Unknown/ambiguous asset identity | Applicability engine (fail-closed: unknown version stays POTENTIALLY_AFFECTED/UNKNOWN) and the evidence-and-confidence policy in `docs/knowledge-review-process.md` ("Unknown version is not vulnerable and not fixed") | Not expressible as a playbook trigger: the predicate language has no negative/missing-field matching and the risk-attribute vocabulary is closed. Requires engine changes; intentionally not worked around in knowledge |
| Stale firmware evidence | `PB-EOL-EXPOSURE`, `VUL-FIRMWARE-EOL` (merged with probe `P-CONF-004`), `VUL-LEGACY-OS-EXPOSED`, `VUL-EWS-LEGACY-OS` | Covered |
| Unexpected protocol/flow | `PB-OT-MANAGEMENT-PROTOCOL` covers modeled RDP, SSH or SQL services on control assets in OT/SAFETY zones that are reachable from IT; simulation is gated by the existing `T0886` IT-reachability precondition. OPC-DA is excluded because the example process twin uses it as a normal process-data interface; other management protocols remain outside this curated trigger until their technique preconditions are reviewed. | The flow variant (observed traffic vs baseline) is not a static playbook predicate: twins declare services and topology, while offline EVE/Zeek telemetry is handled by the separate detection-correlation path. Direction-only triggers would embed ungrounded protocol-norm assumptions (e.g. IEC 60870-5-104 controlled stations legitimately originate connections) |
| Missing monitoring/telemetry | Probe `P-MON-001` (per-zone detection coverage) plus per-technique `detection_sensors` vs zone `monitoring` | A zone property, not an asset posture; playbook triggers cannot query zone monitoring by design |
| Vendor advisory match | `PB-KEV-ROCKWELL-LOGIX-2021`, `PB-ROCKWELL-LOGIX-DOS-2026`, `PB-ROCKWELL-PANELVIEW-XXE-2025`, `PB-SIEMENS-S7-TRACE-2025`, CVE records and `advisories.yaml` | Strongest covered area |
| Suspected compromise | No new static playbook added | A management-protocol declaration is an exposure-review posture, not evidence of compromise. Sound compromise indicators need observed-flow-vs-baseline or incident evidence; offline telemetry correlation is a separate evidence path, not a static twin trigger |
| Failed/inconclusive collection | Scenario runner semantics (a run without a terminal node is inconclusive), planner fail-closed behavior | A runtime outcome, not a static twin posture; not a playbook trigger |

Protocol names, ports, EtherTypes, and product families do not prove that a particular asset uses a protocol or is vulnerable. Security extensions describe declared capabilities; actual support, enablement, certificates, and policy must be verified for the exact product and deployment. CIP Safety is a functional-safety protocol and must not be described as a cybersecurity control.

## 3. Vendor and product-family intelligence

The `families` list in `knowledge/intelligence/products.yaml` contains 76/76 product-family records across 51/51 known vendor values (plus 1 family with `vendor: UNKNOWN` for a generic consumer-IoT device class, which is not counted as a vendor). The 51 known vendor/publisher labels and the 76 family IDs represented are:

| Vendor / publisher | Family IDs in the registry |
|---|---|
| Siemens (6) | `SIEMENS-SIMATIC`; `SIEMENS-SIMATIC-S7-1500`; `SIEMENS-SIMATIC-S7-1200-G2`; `SIEMENS-SIMATIC-IPC-OS`; `SIEMENS-SIMATIC-WINCC`; `SIEMENS-INDUSTRIAL-EDGE-DEVICE-KIT` |
| Rockwell Automation (9) | `ROCKWELL-LOGIX`; `ROCKWELL-LOGIX-PLATFORM-2026`; `ROCKWELL-CONTROLLOGIX-5590`; `ROCKWELL-PANELVIEW`; `ROCKWELL-FACTORYTALK-LOGIXAI`; `ROCKWELL-RSLINX-CLASSIC`; `ROCKWELL-REDUNDANCY-CONFIGURATION`; `ROCKWELL-FACTORYTALK-ACTIVATION`; `ROCKWELL-HISTORIAN-ME` |
| Schneider Electric (2) | `SCHNEIDER-MODICON-M340`; `SCHNEIDER-MODICON-M580` |
| Mitsubishi Electric (2) | `MITSUBISHI-GX-WORKS3`; `MITSUBISHI-MELSEC-PLC` |
| ABB (3) | `ABB-EDGENIUS`; `ABB-AC-800M`; `ABB-AC500-V3-PLC` |
| Emerson (2) | `EMERSON-DELTAV`; `EMERSON-OVATION` |
| OpenPLC (2) | `OPENPLC-RUNTIME`; `OPENPLC-EDITOR` |
| WAGO (2) | `WAGO-PFC`; `WAGO-PFC200-G2` |
| Microsoft (2) | `MICROSOFT-WINDOWS-OT`; `MICROSOFT-AZURE` |
| Amazon Web Services (1) | `AMAZON-WEB-SERVICES` |
| Google (1) | `GOOGLE-CLOUD` |
| Docker (1) | `DOCKER-ENGINE` |
| Canonical (1) | `UBUNTU-OT-HOST` |
| Debian (1) | `DEBIAN-OT-HOST` |
| FreeRTOS (1) | `FREERTOS-RTOS` |
| Honeywell (1) | `HONEYWELL-CONTROLEDGE-RTU` |
| Hitachi Energy (1) | `HITACHI-ENERGY-FACTS` |
| Yokogawa (1) | `YOKOGAWA-CENTUM` |
| Beckhoff Automation (1) | `BECKHOFF-TWINCAT` |
| Phoenix Contact (1) | `PHOENIX-PLCnext` |
| OMRON (1) | `OMRON-SYSMAC` |
| B&R Industrial Automation (1) | `BR-AUTOMATION-X20-PLC` |
| Bosch Rexroth (1) | `BOSCH-REXROTH-CTRLX-CORE` |
| Moxa Inc. (4) | `MOXA-NPORT`, `MOXA-IA5000`, `MOXA-IA5000A-IAW5000A-IO, MOXA-MGATE-MB3170-MB3270` |
| F5 / NGINX (1) | `F5-NGINX` |
| The Apache Software Foundation (1) | `APACHE-HTTPD` |
| OpenSSL Software Foundation (1) | `OPENSSL` |
| PostgreSQL Global Development Group (1) | `POSTGRESQL` |
| MariaDB Foundation (1) | `MARIADB` |
| Redis Ltd. (1) | `REDIS` |
| Red Hat / CNCF (1) | `KEYCLOAK` |
| CNCF (1) | `KUBERNETES-API` |
| Fortinet (1) | `FORTINET-FORTIGATE` |
| Palo Alto Networks (1) | `PALOALTO-PANOS` |
| Internet Systems Consortium (1) | `ISC-BIND` |
| Ubiquiti (1) | `UBIQUITI-UNIFI` |
| Philips (1) | `PHILIPS-MEDICAL` |
| Medtronic (1) | `MEDTRONIC` |
| Siemens Healthineers (1) | `SIEMENS-HEALTHINEERS` |
| Robert Bosch GmbH (1) | `BOSCH-VEHICLE` |
| Kia (1) | `KIA-VEHICLE` |
| Mitel (1) | `MITEL-TELECOM` |
| Ericsson (1) | `ERICSSON-TELECOM` |
| FANUC (1) | `FANUC-ROBOTICS` |
| VMware by Broadcom (1) | `VMWARE-VSPHERE-ESXI` |
| Cisco Systems (1) | `CISCO-CATALYST-IOS-XE` |
| Okta (1) | `OKTA-WORKFORCE-IDENTITY` |
| CrowdStrike (1) | `CROWDSTRIKE-FALCON-ENDPOINT` |
| GitLab Inc. (1) | `GITLAB-SELF-MANAGED` |
| NetApp (1) | `NETAPP-ONTAP` |
| DJI Enterprise (1) | `DJI-ENTERPRISE-UAS` |
| UNKNOWN (1, not counted as a vendor) | `GENERIC-CONSUMER-SMART-TV` (generic consumer-IoT device class; `vendor: UNKNOWN` is an explicit absence-of-identity marker, not a real vendor) |

The registry's identity policy requires exact fields where relevant (vendor, product family, model/catalog number, hardware revision, and firmware/software version). A family-level match, hostname, port, or protocol banner is insufficient to confirm CVE applicability. Missing or conflicting evidence remains unknown or potentially affected. Registry presence does not mean that the product-family file is consumed by a runtime catalog lookup or that the product has been lab-tested.

## 4. Operating systems and development runtime

- **Runtime declaration:** Python `>=3.10` in package metadata.
- **Automated CI matrix:** 3/3 configured Python versions — 3.10, 3.11, and 3.12 — on Ubuntu 24.04.
- **Host product intelligence:** Windows 10/11 IoT Enterprise LTSC, Windows Server, Windows 10/11 Home/Pro desktop, Ubuntu LTS, Debian Stable/Oldstable, and macOS (Sequoia, Sonoma, Ventura, Monterey).
- **Mobile platform intelligence (new, bounded):** iOS (27, 26, 18) and Android 16 lifecycle records, registered in the os-lifecycle gate alongside the existing batches.
- **Research domains (new, initial baseline):** `historical research archive removed from the public source tree;corporate-it/` (14 catalogue sources) and `historical research archive removed from the public source tree;mobile-os/` (8 catalogue sources) are research-archive directories, not runtime knowledge; see their READMEs for scope and the initial/expanding status.
- **macOS:** has bounded lifecycle records (4 generations); Apple does not publish fixed end-of-support dates, so EOL remains UNKNOWN. Not in the current CI matrix; no macOS compatibility claim is made.
- **Container/VM isolation:** recommended as an external safety boundary for disposable labs; the process socket guard is best-effort and is not a sandbox.

The host OS records are intelligence data for assessing industrial engineering/host environments. They are not an assertion that the application itself has been tested on every listed operating system.

## 5. Example simulation environments

| Manifest | Modeled environment |
|---|---|
| `twin/labs/minimal_lab.yaml` | Minimal IT workstation and OpenPLC Runtime v3 Modbus/TCP test cell |
| `twin/labs/modbus_docker_lab.yaml` | Isolated Modbus Docker demonstration twin |
| `twin/labs/water_treatment_lab.yaml` | Fictional water-treatment process with enterprise, DMZ, OT, and SIS zones |
| `twin/labs/power_substation_lab.yaml` | Fictional power substation with control center, IEC 60870-5-104 gateway, and protection-relay assets |
| `twin/labs/multi_vendor_utility_lab.yaml` | Multi-vendor utility simulation with mixed protocol and vendor coverage |
| `twin/labs/multi_generation_water_plant_lab.yaml` | Fictional legacy/modern water-process cohorts with explicit process roles, modeled limits and UNKNOWN product/version identity |
| `twin/labs/oil_gas_pipeline_lab.yaml` | Fictional oil & gas pipeline SCADA with IT/DMZ/OT/SIS zones, DNP3/Modbus/OPC UA, and a safety-instrumented overpressure trip |
| `twin/labs/smart_building_lab.yaml` | Fictional smart building with BACnet/KNX/LonWorks/OPC UA building automation, IT/DMZ/OT/SAFETY zones, and a fire-panel SIS |
| `twin/labs/wind_farm_lab.yaml` | Fictional wind farm with IEC 61400-25 (MMS) turbine controllers, OPC UA upstream, and a pitch-control SIS |

All 9/9 manifests declare `simulation: true`. The packaged-lab test loads each manifest and builds its adjacency graph; that is a loader/graph-construction check, not a semantic test of every scenario. Focused fixture tests use selected twins. Vendor/model strings such as SimVendor and fictional process assets are illustrative model data, not real manufacturer integrations. The multi-generation water-plant fixture's legacy/modern labels are modeled site cohorts; its numeric process limits and loss consequences are synthetic examples, not engineering setpoints or validated safety limits. Manufacturer/product identity and version fields without evidence remain `UNKNOWN`.

**Model-quality diagnostics:** `DigitalTwin.quality_issues()` exposes non-fatal, model-derived completeness warnings on the loaded twin object. They are API-only and are not automatically promoted into assessment findings/reports or MCP twin-inspection responses. These warnings describe model completeness (for example, an unknown role, incomplete process context or missing version evidence), not observed plant conditions or validated safety conclusions. Exposing them in consumer outputs requires a separately reviewed design for provenance, rendering, severity and stable report/MCP schemas.

## 6. Detection, evidence, and intelligence workflows

- **Telemetry import:** the read-only assessment CLI accepts 3/3 declared format values: `suricata-eve`, `zeek-json`, and `normalized-jsonl`. The first 2 are sensor-export schemas; normalized JSONL is the lab-event format. All are read from files; the importer does not connect to sensors, SIEMs, or devices.
- **Normalization:** Suricata EVE and Zeek parsers recognize selected event types and project selected fields into normalized events. The adapter and report excerpts may omit fields; this is not full-fidelity retention of every source record.
- **Correlation:** exact user-authored signature/signature-ID matching; optional exact protocol matching; endpoint linkage only to IP addresses declared in the loaded twin. Ports, ordinary flows, and text similarity do not establish a detection.
- **Benchmark:** the 12/12 synthetic expectation cases exercise exact matching, asset linkage, ordinary traffic not becoming a detection, missing telemetry/rules, partial outcomes, and malformed-input rejection. `tests/test_detection_benchmarks.py` has 20 test functions and 22 collected pytest items; refresh the collected count with the command in Section 10.
- **Assessment evidence:** JSON/Markdown reports, report diffs, input manifests, SHA-256 digests, and offline verification. File hashes and hash chains are integrity checks, not signatures or source authentication.
- **Vulnerability intelligence:** 10/10 curated CVE advisories, a source registry, exact product/version applicability gates, and a separate posture-vulnerability catalog of 25/25 records. The CVE advisory set and posture records are different datasets.
- **CSAF:** a separate offline CSAF 2.0 import and revision-inspection workflow. It does not fetch vendor advisories or establish publisher authenticity.
- **LLM:** optional and off by default; bounded selection among prevalidated choices, minimized/sanitized outbound context, metadata-only transfer audit, and deterministic fallback.
- **MCP:** optional stdio connector with bounded read-only tools for twin listing/inspection, scenario validation, and baseline assessment.

## 7. Documentation and technical guides

- [Installation and first assessment](getting-started.md)
- [Product scope and safety boundaries](product-charter.md)
- [Optional-integration test inventory](test-inventory.md)
- [Modbus Docker lab operator guide](../lab/README.md)
- [Benchmark harness](../benchmarks/README.md)
- [Architecture](architecture.md)
- [Release process](release-process.md)
- [Standards mapping (MITRE ATT&CK for ICS / IEC 62443)](standards-mapping.md)
- [Detection correlation](detection-correlation.md)
- [Assessment manifest and offline verification](assessment-manifest.md)
- [CVE evidence provenance](cve-evidence-provenance.md)
- [CVE intelligence assessment policy](cve-intelligence-assessment.md)
- [OT intelligence sources](intelligence-sources.md)
- [CSAF import and revision store](csaf-import.md)
- [LLM data governance](llm-data-governance.md)
- [Supply-chain security policy](supply-chain-security.md)
- [Threat model](threat-model.md)
- [Knowledge review process](knowledge-review-process.md)
- [Full repository audit (2026-11)](audit/2026-11-full-repo-audit.md)

## 8. How to interpret coverage

| Tier | Definition | What it does not establish |
|---|---|---|
| **Cataloged** | A source-attributed record or index entry exists at the named repository path and passes any stated catalog-review checks. | That the runtime loads it, an engine path uses it, or the represented technology exists in the assessed twin. |
| **Loaded** | The relevant runtime loader parses and accepts the record into a runtime object, with its loader-level schema and cross-reference checks. | That a plan, rule, or report actually reads the record for a particular assessment. |
| **Consumed** | A named engine path reads the record fields and uses them in a computation, candidate selection, comparison, or report. | That every record matches every twin, that every declared behavior is executable, or that the same result is observed in the field. |
| **Tested** | An automated test or synthetic benchmark executes the named path and asserts a stated result under its fixtures and configuration. | Exhaustive tests for every record/version/environment, field effectiveness, physical safety, or production detection performance. |

Other evidence labels remain distinct: **Modeled** means declared in a simulation twin; **Observed** means present in supplied evidence; **Inferred** means an analyst conclusion beyond the directly retained fields; **Validated in simulation** means a bounded test produced its expected result in the named model/lab. None of these states is interchangeable with catalog presence or a test passing.

Coverage counts must always retain their denominator and tier. If the denominator, loader, consumer, or test is unknown, qualify or omit the count instead of implying support. A catalog entry is not an integration; a loaded record is not necessarily consumed; a predicted sensor gap is not a real IDS alert; and a synthetic benchmark is not a field-performance metric.

## 9. Known coverage gaps

- The protocol and product intelligence indexes are curated and reviewed, but are not loaded as independent runtime catalogs by `KnowledgeBase.load()`. Product matching uses advisory-specific `affected_products` rows, not a claim that every family registry entry is supported.
- Detailed protocol profiles are declarative posture records. The presence of 35 profiles does not provide 35 traffic parsers or drivers. Lab-event mapping and tests cover specific mappings (the documented Modbus path), not all protocols.
- Technique, playbook, posture-vulnerability, and malware records are loaded and consumed only through their declared predicates, references, and model actions. The tests cover selected triggers, predicates, examples, and effect contracts; they do not establish one end-to-end behavior test per record.
- The 9 simulation twins are synthetic models. Successful loading and adjacency construction do not validate vendor hardware, plant configuration, safety functions, or real topology.
- Offline telemetry support is limited to the declared JSON formats and normalized event subset. Packet captures, engineering projects, arbitrary vendor exports, live SIEM/sensor collection, and a universal OT inventory importer are outside this coverage statement.
- The 12-case detection benchmark is synthetic and exact-rule based. It does not measure true-positive/false-positive rates, coverage of deployed signatures, or the effectiveness of an installed IDS/SIEM.
- The curated CVE set is a finite repository selection. Applicability results depend on exact asset identity, version scope, source/review evidence, and per-record policy; load success alone does not imply automatic finding promotion.
- The corporate IT and mobile OS research domains are initial, expanding baselines. Their catalogues cite a bounded, source-verified entry set; cloud identity, Linux endpoint stacks, per-OEM Android patch commitments, mobile CVE curation, and security-model depth (permissions, sandboxing) are explicitly not yet covered, and several catalogue sources are recorded as location-confirmed only (page not fetched). See the READMEs in each directory.
- The new Windows desktop, iOS, and Android lifecycle batches are scoped by design: Windows desktop records cover only the Pro edition of three versions; Android covers only platform version 16 with no device-independent end date (UNKNOWN by vendor design); iOS covers three generations with no published end dates. Conflicting one-day end-date statements between Microsoft page families are preserved as NEEDS_REVIEW, not reconciled.
- The web, API, and identity expansion (F5-NGINX, APACHE-HTTPD, OPENSSL, POSTGRESQL, MARIADB, REDIS, KEYCLOAK, KUBERNETES-API) is a documented registry, not runtime proof that `KnowledgeBase.load()` matches every web product: the product-family registry is not a runtime lookup table, the five VUL web-domain posture records carry empty technique lists because the ATT&CK for ICS registry is OT-scoped, and VUL-VERSION-BANNER-EXPOSED and VUL-SOFTWARE-EOL are documentation-only (empty applicability) because the closed twin risk-attribute vocabulary has no banner-disclosure or software-EOL attribute.
- The enterprise network expansion (FORTINET-FORTIGATE, PALOALTO-PANOS, ISC-BIND, UBIQUITI-UNIFI) is a documented registry, not runtime proof that `KnowledgeBase.load()` matches firewall, VPN, DNS, or Wi-Fi products.
- The public cloud expansion (AMAZON-WEB-SERVICES, MICROSOFT-AZURE, GOOGLE-CLOUD, DOCKER-ENGINE) is a documented registry, not runtime proof that `KnowledgeBase.load()` assesses AWS, Azure, Google Cloud, or Docker Engine.
- The medical device expansion (PHILIPS-MEDICAL, MEDTRONIC, SIEMENS-HEALTHINEERS) is a documented registry, not runtime proof that `KnowledgeBase.load()` assesses medical devices, and not a statement of clinical safety.
- The automotive expansion (BOSCH-VEHICLE, KIA-VEHICLE) is a documented registry, not runtime proof that `KnowledgeBase.load()` assesses vehicles, and the existing CAN, UDS, DoIP, and SOME/IP profiles are not vehicle coverage.
- The telecom expansion (MITEL-TELECOM, ERICSSON-TELECOM) is a documented registry, not runtime proof that `KnowledgeBase.load()` assesses operator networks, carrier routers, RAN, or PBX systems.
- The robotics expansion (FANUC-ROBOTICS) is a documented registry, not runtime proof that `KnowledgeBase.load()` assesses robot fleets, and the existing DDS protocol profile is not robotics coverage.

## 10. Reproducing and refreshing the counts

Run the following from the repository root to recompute the inventory counts and the runtime-loaded `KnowledgeBase` counts from the current checkout. The glob counts intentionally mirror `tests/test_coverage_matrix.py` (`*.yaml` files); `KnowledgeBase.load()` itself also accepts `*.yml` files.

```bash
python - <<'PY'
import json
from pathlib import Path
import yaml
from engine.kb import KnowledgeBase

root = Path('.')
def file_count(pattern):
    return len(list(root.glob(pattern)))

protocol_index = yaml.safe_load((root / 'knowledge/intelligence/protocols.yaml').read_text())
products = yaml.safe_load((root / 'knowledge/intelligence/products.yaml').read_text())
expectations = json.loads((root / 'benchmarks/fixtures/expectations.json').read_text())

print('technique_yaml_files:', file_count('knowledge/attack-techniques/*.yaml'))
print('protocol_profile_yaml_files:', file_count('knowledge/protocols/*.yaml'))
print('playbook_yaml_files:', file_count('knowledge/playbooks/*.yaml'))
print('posture_vulnerability_yaml_files:', file_count('knowledge/vulns/*.yaml'))
print('malware_profile_yaml_files:', file_count('knowledge/malware-pathology/*.yaml'))
print('cve_advisory_yaml_files:', file_count('knowledge/intelligence/vulnerabilities/CVE-*.yaml'))
print('twin_manifest_yaml_files:', file_count('twin/labs/*.yaml'))
print('protocol_index_entries:', len(protocol_index['protocols']))
print('product_family_records:', len(products['families']))
print('distinct_known_vendor_values:', len({item['vendor'] for item in products['families'] if item['vendor'] != 'UNKNOWN'}))
print('detection_expectation_cases:', len(expectations['cases']))
print('runtime_loaded_knowledge_base:', KnowledgeBase.load(root / 'knowledge').stats())
PY
```

Then run the existing reconciliation and behavior checks:

```bash
pytest -q tests/test_coverage_matrix.py
pytest --collect-only -q tests/test_detection_benchmarks.py
python -m scripts.review_knowledge --format text
python benchmarks/run.py
```

`tests/test_coverage_matrix.py` checks the documented technique, protocol-index, protocol-profile, product-family, twin, CVE, and posture-vulnerability counts; the vendor-value and benchmark-case counts; and that every `twin/labs/*.yaml` manifest is listed. It does not prove runtime use or behavioral support. `KnowledgeBase.stats()` reports what the runtime loader accepted. The benchmark runner validates only its synthetic expectation set. If `.yml` files are introduced, update the documented denominator and its count test deliberately rather than silently mixing the `.yaml` and `.yml` globs.
