# Asset Inventory v2 — contract design and implementation gate

- Design date: 2026-11-09
- Proposed schema tag: `cds.asset-inventory/2`
- Status: **design artifact only; not yet accepted by the ingestion parser or MCP**
- Scope: structured asset role/type, process function, contextual criticality, functional dependencies, communication-path declarations and field-level provenance.
- Compatibility: `cds.asset-inventory/1` remains unchanged and must continue to work.

## 1. Why a versioned contract is required

The current `engine/ingest/evidence.py` accepts `cds.asset-inventory/1`. It recognizes identity fields, zones, IP addresses and protocol labels. Unknown asset-level fields are preserved in `observed:extra_fields` and generate a data-quality finding, but they are deliberately not interpreted.

The twin model already has closed vocabularies and typed structures in `twin/models.py`:

- `ASSET_TYPES` and `ASSET_ROLES`, including the role/type compatibility map.
- `ProcessFunction` with process area, function, description, inputs, outputs and a basis.
- `AssetCriticality` with level, basis, rationale, consequence of loss and impact dimensions.
- `Asset.depends_on` and `feedback_dependencies` for functional process relationships.
- `Connection` for communications/topology.

The key semantic boundary is that functional dependencies and network communication paths are not the same relationship. The twin's `Connection` also contains an `allowed` policy field; an inventory path declaration must not default that policy to true or imply an isolation decision. V2 therefore defines a separate `communication_paths` collection and intentionally has no `allowed`, `policy` or `isolation_status` property.

## 2. Contract files

- JSON Schema: `schemas/cds.asset-inventory-2.schema.json`
- Fictional example: `tests/fixtures/evidence/asset_inventory_v2_design_example.json`

The example is synthetic and exists to exercise the proposed shape. It is **not** currently an ingestible fixture.

## 3. V2 top-level contract

```json
{
  "schema": "cds.asset-inventory/2",
  "generated_at": "RFC3339 timestamp with timezone",
  "collection": {
    "method": "cmdb-export",
    "source_system": "inventory-system",
    "collected_at": "RFC3339 timestamp with timezone"
  },
  "assets": [],
  "communication_paths": []
}
```

- `schema` and a non-empty `assets` list are required.
- `communication_paths` is optional. Omitted means the file made no declaration about communications paths. An empty list means the source explicitly supplied an empty list; neither state proves that no traffic exists.
- Top-level and `collection` fields are closed. Unknown fields there are a contract error.
- Unknown asset fields remain preserved as bounded extras and are not interpreted by V2 unless a later schema version defines them.
- Existing file-level provenance (`generated_at`, collection method/source system/time and the input-file digest) remains. It does not replace field-level provenance.

## 4. Asset fields and per-field provenance

V2 retains the V1 identity fields and adds optional:

| Field | Semantics |
|---|---|
| `type` | Twin asset type vocabulary, e.g. `PLC`, `SENSOR`, `GATEWAY` |
| `role` | Twin role vocabulary, e.g. `process_controller`, `process_sensor` |
| `process_function` | Process area, declared function, description, inputs/outputs and `modeled/inferred/unknown` basis |
| `criticality` | Contextual level, basis, rationale, consequence and impact dimensions; not a CVSS score |
| `depends_on` | Asset IDs this asset functionally depends on |
| `feedback_dependencies` | Explicit subset of `depends_on` edges that are process feedback relationships |
| `field_provenance` | Provenance record for each declared, recognized asset field |

Every recognized field present on a V2 asset must have exactly one matching entry in `field_provenance`; orphan provenance entries are rejected. Required provenance properties are:

- `basis`: `operator_declared`, `source_documented`, `passive_capture` or `read_only_export`.
- `source_ref`: field-level reference such as a CMDB column, workbook cell/range, document section, or passive-capture record identifier.
- Optional `method`, `collected_at` and `confidence` (`high`, `medium`, `low`).

A field's provenance `basis` is distinct from `process_function.basis` and `criticality.basis`. The former describes where the input assertion came from; the latter describes the model's basis for representing process context or criticality.

The provenance object itself is operator-supplied metadata. Its presence does not authenticate the upstream CMDB/document or establish chain of custody. The single-acquisition file hash still binds the parser result to the exact input bytes; it does not prove those bytes are genuine.

V2 replaces the V1 asset-wide `confidence` self-declaration with field-level confidence. A field-level confidence value must not upgrade a CVE verdict or convert a declaration into a verified runtime observation.

## 5. Functional dependencies versus communication paths

### Functional dependencies

- `depends_on` is a directed process/function prerequisite relation, not a network connection.
- Every target ID must resolve to exactly one asset in the same inventory.
- `feedback_dependencies` must be a subset of `depends_on`.
- A feedback loop is never inferred from cyclic data. A cycle may be accepted only when the explicit feedback-edge declarations satisfy the twin's graph rules; otherwise it is a data-quality/validation failure.
- A missing or ambiguous target must remain unresolved/UNKNOWN. The parser must not synthesize an asset for a dangling ID.

### Communication paths

Each top-level `communication_paths` item contains:

- `path_id`
- `source_asset_id` and `destination_asset_id`
- optional explicit `protocol`, `transport` and `port`
- `direction`: `source_to_destination`, `destination_to_source` or `bidirectional`
- optional description
- field-level provenance for each supplied property

A path item is a source declaration about a topology/relationship. Its direction is the declared direction, not proof of packet initiator, live session or current reachability. A protocol label may be normalized only through the existing explicit alias table. An unknown label is preserved as declared evidence and is excluded from protocol matching. A port is accepted only if explicitly supplied; no port is inferred from the protocol name.

The schema intentionally excludes `allowed`, firewall policy, zone-isolation verdicts and claims that traffic was observed. Those require separate evidence/policy contracts and must not be inferred from a topology row.

## 6. Claim and UNKNOWN semantics for the implementation

The parser should keep the existing four claim classes and paging/budget contract:

- `observed` continues to mean “copied from the supplied file.” V2 typed declarations must additionally carry `evidence_origin: operator_supplied_file`, `evidence_class: operator_supplied_declaration`, and `assertion_status: declared_not_runtime_verified`, plus the exact field provenance. They must never be described as live device observations.
- `matched` may attach curated protocol posture only when a declared path/asset protocol label normalizes to a catalogued protocol. The matched claim derives from the corresponding observed protocol claim and remains `curated_knowledge_not_observed_environment`.
- `inferred` is reserved for explicit data-quality rules, e.g. role/type incompatibility, dangling dependency/path endpoint, duplicate IDs or inconsistent feedback declarations.
- `unknown` records omitted/placeholder fields, unresolved relationship endpoints, unsupported types/roles or non-normalizable protocol labels. An unsupported value is preserved verbatim; it is never coerced to the nearest known vocabulary item.

A declared criticality level is contextual source data, not an assessed risk score. No criticality value may be inferred from CISA's sector examples, process-area name, asset type, vendor, protocol, IP/port or CVE count.

## 7. Required application-level validation beyond JSON Schema

The schema file validates structural shape. The parser must additionally enforce:

1. Every declared, recognized asset/path field has one provenance entry, and no provenance entry names an absent field.
2. Asset IDs and path IDs are unique within the file. The V2 parser fails closed on duplicate asset IDs because relationship resolution would otherwise be ambiguous.
3. All provenance objects use allowed basis values, non-empty bounded source references, valid timestamp offsets when supplied and bounded method/confidence values.
4. `role`/ `type` compatibility is checked against `ROLE_ASSET_TYPES`. Preserve the source value and emit a DQ finding; do not rewrite either field.
5. Process function and criticality structures follow the existing twin vocabularies and cross-field rules. Known criticality levels require rationale, consequence and a modeled/inferred basis; `unknown` requires basis `unknown` and no consequence.
6. Dependency references resolve to one asset; feedback dependencies are a subset; cycles are not silently recast as normal dependencies.
7. Communication path endpoints resolve to unique assets. Missing endpoints remain explicit unknowns; no asset is fabricated.
8. Path protocol, transport and port remain separate declarations. A protocol does not imply a port, a port does not prove a protocol, and a path does not prove traffic or policy.
9. All new claims consume the existing intermediate-claim and analysis budgets before materialization, preserve `derived_from` integrity under truncation and remain retrievable by class paging.
10. Output remains inside the existing 128 KiB MCP response budget, with bounded field provenance and path counts.

Suggested initial limits: 10,000 assets (retain V1), 50,000 communication paths, 128 dependencies and feedback edges per asset, 200,000 total dependency edges per file, 256 protocol labels per asset, 128-character asset/path IDs, 512-character source references and 1,024-character descriptions. The existing 20 MiB single-acquisition file cap remains authoritative.

## 8. Backward compatibility and implementation sequence

- V1 parsing and V1 fixtures must remain byte-for-byte semantically unchanged: no changed claim counts, IDs, match results or unknown behavior for existing V1 inputs.
- The dispatcher should accept both tags under `asset-inventory-json`; the MCP tool signature need not gain a new format name.
- The parser version must be bumped when V2 support is implemented.
- V2 should not be used to populate the simulation twin automatically in the first implementation. It first emits typed, provenance-bound claims. A separate reviewed adapter can later map a validated V2 inventory into a twin without converting declaration metadata into observed network facts.
- Phase 4B: implement fail-closed V2 parsing, bounded claims, DQ/UNKNOWN rules, dependency/path resolution and unit/regression tests.
- Phase 4C: project V2 claims through MCP evidence assessment/report output, test output bounds and verify V1 compatibility.

## 9. Acceptance-test matrix for Phase 4B/4C

| Test | Required result |
|---|---|
| Existing V1 fixture, all claims and match results | Unchanged |
| Valid V2 example | Typed claims retain source reference, basis, confidence and file provenance |
| Missing provenance for a supplied recognized field | Hard contract error |
| Provenance for an absent field | Hard contract error |
| Unknown type/role or incompatible role/type | Raw value retained; explicit UNKNOWN/DQ; no coercion |
| Unknown/placeholder process context or criticality | UNKNOWN; no inferred replacement |
| Dangling dependency or duplicate asset ID | No fabricated endpoint; explicit fail-closed or UNKNOWN per rule |
| Feedback edge outside `depends_on` | Contract error |
| Communication path with unknown endpoint | Explicit unresolved claim; no fabricated asset |
| Communication path with no `allowed` policy | No isolation violation or allowed/denied inference |
| Port omitted for Modbus path | Port remains UNKNOWN; no default 502 insertion |
| Unknown protocol label | Raw observed declaration retained; excluded from knowledge matching |
| Huge paths/provenance/extra fields | Budgets and output bounds enforced before expansion |
| Paging each claim class after truncation | All claims retrievable, stable order, valid `derived_from` |
| MCP projection | Declared topology stays separate from observed flows and twin policy |

## 10. Current implementation status

Phase 4A was the contract/schema design. Phase 4B now adds V2 parsing and regression tests to the offline ingestion library and the existing read-only MCP ingestion tool. Combined report projection remains Phase 4C; test execution and CI must still be confirmed before calling the implementation release-ready.


## Phase 4B implementation status (2026-11-09)

The offline inventory parser now accepts both V1 and V2 under the existing
`asset-inventory-json` format id. V2 validation requires exact field-level
provenance coverage, reuses the twin's role/type/process-function/criticality
validators, rejects duplicate IDs and invalid dependency/feedback graphs,
and emits typed declaration claims plus explicit UNKNOWN/DQ claims for
unsupported values and unresolved relationship endpoints. Communication
paths remain distinct from observed flow records; no `allowed` or isolation
policy is inferred. V1 remains on its original parsing/claim path.

The parser is wired behind the existing workspace-confined read-only MCP
ingestion tool. Report-level combined evidence projection of V2 typed claims
remains Phase 4C. Test execution and CI are tracked separately; publication
does not itself imply a successful test run.
