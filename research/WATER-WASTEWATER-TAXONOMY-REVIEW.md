# Water and wastewater OT taxonomy — source and schema review

- Review date: 2026-11-09
- Source record: `CISA-OT-ASSET-INVENTORY-2025`
- Decision: **source verified; no new runtime knowledge records added**
- Scope: research/schema assessment only. No live site, device or network was accessed.

## 1. Primary-source findings

Reviewed the CISA multi-agency *Foundations for OT Cybersecurity: Asset Inventory Guidance for Owners and Operators*, including Appendix D, “Water and Wastewater”, Tables 10–13.

Primary source:
- Guide landing page: https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators
- Direct PDF checked in-session: https://www.cisa.gov/sites/default/files/2025-08/joint-guide-foundations-for-OT-cybersecurity-asset-inventory-guidance_508c.pdf

Appendix D describes seven functional process areas: Collection; Water Treatment; Water Distribution; Re-Use Water; Data Management / Enterprise Integration Support; Wastewater Treatment; and Communications Infrastructure. Table 10 gives examples including sewer metering and pump stations, pH/quality monitoring, PLCs/RTUs, pressure sensors and remote valve systems, chemical dosing, biological treatment, databases/data lakes, and communications media such as fiber, industrial Ethernet, cellular, industrial wireless, radio and microwave.

Tables 11–13 group examples into high-, medium- and low-criticality categories. The source does not establish that these labels are universal risk ratings or that a given plant should inherit them unchanged.

## 2. Mandatory evidence limitations

CISA explicitly states that Appendix D came from a virtual exercise. The agency did not perform a physical inspection or obtain direct knowledge of physical sites, component details, asset attributes, dependencies or data flows. The resulting list is notional and non-exhaustive.

CISA also says that communication-pathway organization, relationships and dependencies were not completed because those steps require identified assets and knowledge of deployed communications pathways and process dependencies.

Consequences for this repository:

- These tables are useful as a **planning taxonomy**, not as evidence that a named pump, PLC, sensor, gateway or network exists at a particular site.
- A sector example does not establish a specific vendor, model, firmware, configuration, service, zone or protocol on an asset.
- The mention of OPC UA, MQTT or Modbus under data communication/polling software is not evidence that a particular water facility uses any of them.
- CISA's criticality grouping must not be copied to a site asset as an observed or assessed criticality without site-specific evidence and an explicit rationale.
- No vulnerability, patch state, isolation failure or active security finding follows from the taxonomy alone.

## 3. Compatibility with the current repository model

The repository is not starting from zero on process context. The simulation-twin model already has typed support for:

- Asset types such as PLC, RTU, SIS, HMI, HISTORIAN, GATEWAY, SERVER, FIREWALL, SWITCH, SENSOR and ACTUATOR.
- Roles such as process_controller, process_sensor, process_actuator, operator_interface, historian, protocol_gateway, engineering_station and network_infrastructure.
- `process_function`, which stores a declared process area, function, description, inputs, outputs and an explicit modeled/inferred/unknown basis.
- Contextual `criticality` with level, basis, rationale, consequence of loss and impact dimensions.
- Functional `depends_on` and explicit `feedback_dependencies`, kept separate from network adjacency.

That model can represent parts of a **site-specific simulation twin** when the operator supplies the corresponding facts. It does not make the CISA examples into observations.

The evidence-ingestion contract `cds.asset-inventory/1` is narrower. Its interpreted asset fields are identity/evidence fields (asset ID, vendor, product/model, hardware/software/firmware version, zone, IP, protocols and related metadata). It does not interpret the twin's `type`, `role`, `process_function`, `criticality`, `depends_on` or communication-pathway concepts as typed inventory claims. Unrecognized per-asset fields are preserved as bounded extra fields and produce a data-quality finding; they do not enter the matcher as semantic asset attributes.

Therefore, CISA taxonomy can inform twin authoring and future inventory-schema design, but it cannot currently be ingested as typed, provenance-linked site observations through `cds.asset-inventory/1`.

## 4. Safe mapping guidance

The following mappings are conditional on an actual operator inventory or source document identifying the specific object:

| CISA example | Possible repository representation | Limitation |
|---|---|---|
| PLC / RTU | `PLC` / `RTU`, role `process_controller` | Requires exact asset identity; not inferred from process area or protocol |
| Physical sensor, flow meter, pressure/temperature transducer, quality analyzer | `SENSOR`, role `process_sensor` | A monitoring function or “quality” label alone does not identify one sensor endpoint |
| HMI | `HMI`, role `operator_interface` | Must be an identified HMI asset, not merely an operator-facing function |
| Switch / firewall / gateway / server | Corresponding existing type and role | Requires an identified network/host component; do not invent endpoints from a diagram category |
| Pump, valve, dosing, aeration, settling, sludge or treatment system | Model individual identified components; use process function and dependency context where justified | Often a composite system or process function, not one atomic ACTUATOR asset |
| Fiber, industrial Ethernet, cellular, industrial wireless, radio, microwave | A future or existing communication-path/conduit representation | These are media/links, not endpoint devices; do not create fake PLCs, gateways or firewalls for them |
| Reporting, BI, compliance, database/data-lake and polling software | A named software/service hosted on a separately identified asset, where evidence allows | A software function is not automatically a separate physical asset or a known server |

The CISA process-area names may be used as explicit `process_function.process_area` values in a simulation twin when the area is declared by the operator or intentionally modeled. They must not be generated from a hostname, vendor name, port, protocol label or sector membership.

## 5. Research decision

The current `WATER-WASTEWATER-OT-ASSET-TAXONOMY` coverage entry already records the broad source-backed taxonomy with an explicit “not a site inventory” caveat. Adding duplicate catalog entries for each Table 10–13 example would inflate the corpus without making those entries usable or evidentially stronger.

**No new product, vulnerability, protocol, sensor, pump or site-asset records are justified by this source alone.** The existing source record is refreshed with the direct PDF and the specific Appendix D limitations; this review preserves those limits.

## 6. Follow-on engineering requirement

A future, separately scoped engineering task should evaluate a versioned extension to the operator inventory contract before any such fields are consumed by MCP reports. A design should consider:

1. Typed asset type and role, validated against the existing model vocabularies.
2. Process area/function with an explicit evidence basis and per-field provenance.
3. Contextual criticality with rationale and impact dimensions; no automatic inheritance from the CISA example tables.
4. Explicit asset-to-asset functional dependencies, distinct from network communication paths.
5. Network paths/conduits with evidenced endpoints, medium/protocol and collection provenance.
6. Backward compatibility for `cds.asset-inventory/1`; unsupported or ambiguous values must remain unknown rather than being coerced to an existing type.

Acceptance tests should prove that sector taxonomy does not create an asset observation, a protocol mention does not create a deployed protocol claim, composite process systems are not silently collapsed into one endpoint, and missing identity/dependency evidence remains unknown.

This document is a source/schema gap review, not an implementation of the proposed extension.
