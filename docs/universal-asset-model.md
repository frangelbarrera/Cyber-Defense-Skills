# Universal Asset Model — Architecture Decision Record

Status: Implemented (first vertical slice) on `work/issue-364-universal-asset-model`
Date: 2026-11-24
Scope: `engine/assets/`, `schemas/cds.universal-assets-1.schema.json`, `tests/test_universal_asset_model.py`, `tests/fixtures/universal/`

## 1. Decision

Cyber Defense Skills adopts a small canonical, domain-neutral asset model —
`engine.assets` — that existing and future representations map *onto*, rather
than a replacement for the asset-inventory V1/V2 contracts or the digital-twin
model. This follows the accepted P0 contract-gap review decision
(the public product charter and schema contracts): introduce only the minimum
shared envelope; do not create a second asset-inventory schema or a competing
universal model.

## 2. Existing models audited (and their limitations)

| Representation | Location | Limitation addressed |
| --- | --- | --- |
| Twin `Asset` | `twin/models.py:640-891` | OT-oriented closed vocabularies; identity as plain `"unknown"`-defaulted strings; no hostname; no typed identifiers; single `ip` string |
| Inventory V1/V2 | `engine/ingest/evidence.py` | Identity limited to flat strings; serial/MAC/CPE/purl fall into uninterpreted `extra_fields`; no conflict state; version-fallback rule duplicated with `applicability.py` |
| MCP identity projection | `integrations/mcp_server.py:203-256` | Uppercase `"UNKNOWN"` defaults; a 4th near-copy of the placeholder vocabulary |
| Product identity (intelligence) | `schemas/intelligence/product-identity.schema.json` | Correct typed-identifier design but orphaned from the `cds.*` runtime contract family and unconsumed |
| Intelligence-corpus `entity_ref` | the public knowledge schemas | Knowledge-archive identity, not an asset model |

Seven divergent identity-field representations existed (twin, V1 fields,
V2 fields, MCP dict, applicability getattr, cve_matrix IDENTITY_KEYS,
product-identity schema), with singular/plural mismatches and four drifting
copies of the placeholder vocabulary. There was no first-class representation
for: conflicts between sources, hardware/software components, interfaces as a
collection, or instance-level identifiers (serial, MAC, cloud ids).

## 3. Canonical core design (`engine/assets/core.py`)

- **Kinds**: one closed vocabulary across physical (15), logical (14) and
  component (14) kinds plus `other`. Unsupported source declarations are
  preserved in bounded `extra` with `kind: "other"` (never coerced),
  mirroring the V2 inventory's preserve-as-UNKNOWN discipline.
- **Identity fields**: eight fields (`vendor, product, model, catalog_number,
  hardware_revision, software_version, firmware, hostname`), each a
  `FieldValue` with explicit `declared | unknown | conflicting` status.
  Placeholder strings (`""`, `unknown`, `n/a`, `not specified` — the shared
  vocabulary, now defined once in `engine.assets.core.PLACEHOLDERS`) always
  normalize to `unknown` with an empty value. Conflicts keep a primary value
  plus bounded `alternatives`; nothing is ever chosen or overwritten.
- **Typed identifiers**: records with `type ∈ {cpe23, purl, swid, sku,
  catalog_number, mlfb, part_number, model_number, serial, mac,
  vendor_product_id, cloud_resource_id, android_patch_level,
  apple_platform_version, other}` plus `exactness` (vocabulary reused verbatim
  from the product-identity schema). Structural validation for CPE 2.3
  formatted-string bindings (13 colon-separated components, CPE character
  set), purls (`pkg:<type>/...`), and MAC addresses. These are declared
  identifiers, not observations: no identifier implies runtime verification.
- **Interfaces**: a bounded collection per asset (an asset may have many);
  IPv4/IPv6 literals, MAC, zone and network labels.
- **Relationships**: typed (`contains, component_of, runs_on, hosts,
  depends_on, connected_to, manages, feedback_dependency`); DAG types are
  cycle-checked (iterative DFS, deterministic ordering);
  `feedback_dependency` may cycle by design, mirroring the twin model's
  depends_on/feedback split. Deliberately simple: the graph-analysis engine
  is future work.
- **Canonical uid**: `u1-sha256(schema tag, source_label, asset_id)`. Always
  separate from external identifiers; deterministic and reproducible;
  scoped to one source (cross-snapshot resolution is future work and must not
  overload it). Documents may carry the uid only if it matches the derived
  value (fail-closed).
- **Interchange document**: `cds.universal-assets/1` — parseable, serializable,
  with stable sha256 content fingerprints (canonical JSON, sorted keys).
  Fail-closed loading: 20 MiB byte cap, textual depth cap 100, duplicate JSON
  key rejection, ≤10 000 assets, bounded per-asset collections, RFC 3339
  timestamps with mandatory UTC offset (including the Python 3.10 fraction
  workaround), duplicate asset ids rejected (ambiguous identity fails closed,
  never merges), relationship endpoints must resolve.

## 4. Field-level provenance

`FieldProvenance` reuses the V2 inventory vocabulary verbatim: `basis ∈
{operator_declared, source_documented, passive_capture, read_only_export}`,
`source_ref` (≤512), optional `method` (≤128), `collected_at` (RFC 3339),
`confidence ∈ {high, medium, low}`. Provenance is declared, not authenticated
— the same honest limitation the V2 ingestor documents. External knowledge
(what a vendor's documentation says about a model) never becomes an
observation of the evaluated environment: adapters attach provenance only
from the source document's own `field_provenance` block, and twin-derived
fields carry *no* provenance at all because a twin is a modeled declaration,
not evidence.

## 5. Domain profiles (`engine/assets/profiles.py`)

Versioned, fail-closed payloads (12 at v1: `operating-system,
network-device, cloud-resource, virtualization, hardware, firmware, bmc,
iot-device, ot-device, application, database, software-component`). Known
profiles validate against a closed field spec (bounded strings, enums, string
lists). Unknown profile names/versions are preserved only inside a bounded
safe-preserve shape (≤16 keys, short scalars, short lists) — never an
unbounded blob, honoring this ADR's section 9 security policy. Adding a
domain later means adding a spec entry and bumping the profile's version; no
core or consumer changes.

## 6. Identity resolution and deduplication (`engine/assets/identity.py`)

Per-asset classification `exact | candidate | partial | ambiguous |
conflicting | unknown`, mirroring the curated identity policy
(`knowledge/intelligence/products.yaml`: vendor + product discriminator +
version). Deduplication is strictly non-destructive:

- Identical strong instance identifiers (serial, cloud_resource_id) →
  `merge_candidate_strong_identifier` findings with
  `never_merged_requires_operator_confirmation`.
- MAC / hostname / IP overlaps → informational findings only (spoofable,
  reassigned, repeated across networks — never identity).
- Class-level identifiers (CPE, purl, SWID, catalog numbers) →
  `same_product_class_not_same_instance` context; they name product classes,
  not operator instances, so they never even propose a merge.

`resolution_report()` always returns `merged: []`. No automatic merge exists
anywhere in the model.

## 7. External standards verification (primary sources, access date 2026-11-23)

- **CPE 2.3** — NIST IR 7695 (Naming Specification 2.3, August 2011),
  https://csrc.nist.gov/projects/security-content-automation-protocol/scap-specifications/cpe
  and the official XSD `cpe23Type` pattern: WFN logical construct with 11
  attributes; formatted-string binding `cpe:2.3:part:vendor:product:version:
  update:edition:language:sw_edition:target_sw:target_hw:other`; CPE names
  *product classes*, not installed instances. Decision: adopt as a typed,
  structural-validated identifier with `exactness`; never as a primary key or
  an applicability authority.
- **purl** — package-url spec, now ECMA-427,
  https://github.com/package-url/purl-spec: `pkg:type/namespace/name@version
  ?qualifiers#subpath`; no authority component. Decision: typed identifier
  for software packages/containers; no firmware/OT type exists, so firmware
  uses `generic` purls only where a source declares them.
- **SWID** — ISO/IEC 19770-2:2015 via NIST IR 8060 (April 2016),
  https://csrc.nist.gov/pubs/ir/8060/final: `SoftwareIdentity/@tagId` is a
  globally unique proxy identifier for *installed instances*; primary tags
  are per-installation. Decision: store tag ids as typed identifiers; do not
  implement SWID tag parsing (no public registry; OT devices rarely ship
  tags — documented, not claimed).

## 8. Compatibility strategy

- No existing contract changes: V1/V2 ingestion, twin loader, MCP
  projections, reports and manifest integrity are untouched. The V1 fixture
  claim-count freeze (35/7/4/15) and all 91 existing test files are the
  regression boundary.
- `pyproject.toml` gains `engine.assets` in the setuptools packages list
  (required for wheel completeness); mypy/coverage already cover `engine`.
- The interchange document is additive (`cds.universal-assets/1`), following
  the `cds.<domain>/<major>` naming convention and the schema/parser split
  (`schemas/cds.universal-assets-1.schema.json` validates structure; the
  parser enforces the rest fail-closed).
- V1 documents are rejected by the V2 adapter with an explicit error rather
  than converted: synthesizing mandatory field provenance would fabricate
  provenance the operator never declared. V1 keeps its dual-version
  ingestion path in the evidence ingestor.

## 9. Resource limits

20 MiB input cap; depth 100; ≤10 000 assets; ≤32 identifiers, ≤8 profiles,
≤64 interfaces, ≤128 relationships per asset; ≤200 000 relationship edges;
bounded text fields (1024/512/256/128 chars by class); ≤8 alternatives per
conflicting field; bounded unknown-profile payloads. All limits are module
constants, enforced fail-closed, mirroring the ingestor's budget discipline.

## 10. Explicitly unsupported in this ADR

- Active discovery/scanning, live device polling (future work).
- Intelligence source connectors; CVE applicability changes.
- Graph analysis/attack paths (#368); confidence lifecycle (#369);
  longitudinal memory; multi-agent redesign.
- SBOM/CMDB/CSV/cloud-inventory adapters: reserved for follow-ups with real
  consumers; only the V2-inventory and twin adapters ship here.
- Cross-snapshot identity resolution (uid is source-scoped).
- SWID tag parsing; CPE semantic (dictionary) matching; vendor alias tables
  (curated-knowledge work, must stay evidence-backed).
- Cryptographic chain of custody for provenance: declared metadata only, no
  authenticity or tamper-resistance claims.

## 11. Migration steps (for future consumers)

1. Consumers read `engine.assets` adapters (`from_inventory_v2`, `from_twin`)
   or parse `cds.universal-assets/1` documents.
2. The identity-mapping/placeholder duplication in `evidence.py` /
   `applicability.py` / `mcp_server.py` should converge on
   `engine.assets.core.usable_text` / `PLACEHOLDERS` in a follow-up that
   pins the V1 claim-count freeze first.
3. New domains: add a profile spec (versioned) — no core changes.

## 12. Test and validation summary

`tests/test_universal_asset_model.py` (57 tests): heterogeneous fixture
(11 assets across 10 kinds: Windows server, Debian server, firewall, cloud
workload, container, IP camera, PLC, HMI, database, BMC, plus an
unknown-type asset), identity state machine (placeholder, conflicting,
ambiguous), identifier structural validation (CPE/purl/MAC, valid and
invalid), uid determinism, roundtrip/fingerprint stability, relationship
typing/cycles/dangling refs, dedup tier safety (strong/weak/class/hostname/
ip), profile validation and bounded preservation, adapters (V2 mapping,
unsupported-value preservation, V1 rejection, duplicate/dangling fail-closed,
twin mapping without invented provenance), fail-closed inputs (malformed
JSON, duplicate keys, deep nesting, oversize, invalid timestamps, unknown
keys, count limits), and Draft 2020-12 schema conformance of fixture and
adapter outputs.

Full project suite at the final validated head: 1740 passed, 39 skipped (the skips
are pre-existing environment-conditional tests), zero regressions against
its base commit.

## 13. Independent review cycle and corrections

One adversarial review cycle (fresh-context security + QA reviewer,
read-only, probing the live code) plus self-review produced the following
confirmed defects, all fixed in this branch with regression tests:

| Severity | Finding | Fix |
| --- | --- | --- |
| P1 | Adapters bypassed collection-level invariants (cycles, caps) — could emit collections the parser itself would reject | Adapters serialize and re-parse through `UniversalAssetCollection.from_document` (single validation path); regression test proves a `depends_on` cycle is rejected |
| P2 | `interface.ip` accepted non-address strings like `foo:bar` (colon check was vacuous) | `ipaddress.ip_address` validation, IPv4 and IPv6 |
| P2 | uid delimiter collision (`("a\x00b","c")` vs `("a","b\x00c")`) | Length-prefixed sha256 components |
| P2 | Raw `ValueError`/`ProfileValidationError` escaped `load_universal_assets_text` | All input-shaped rejections wrapped as `UniversalAssetModelError` |
| P2 | `load_universal_assets` used plain `read_text` (no symlink/FIFO/size guard) | Hardened `read_regular_file_bytes` from `engine/agent/safe_file.py` |
| P2 | Non-exact strong identifiers (serial `exactness: descriptive`) proposed merge candidates | Only `exact`/unstated exactness may propose; others stay informational |
| P2 | Strong-identifier namespace ignored (vendorA serial = vendorB serial collision) | Namespaced key `(type, namespace, value)` |
| P3 | `ProfileRef` direct construction could carry an invalid "validated" payload | `__post_init__` re-validates |
| P3 | `kind_source` lost on roundtrip | Declared kind_source honored and consistency-checked |

Reviewer probes reproduced the defects before the fixes and pass after.
Remaining P3 items (documented, non-blocking): the interchange schema's
`fieldValue` string-shorthand accepts any string while the parser
normalizes placeholder strings to `unknown` (silent normalization, not an
error — intentional for hand-written documents); `_find_cycle`'s cycle
report uses a linear `path.index` scan, bounded by the 200k-edge cap.

## 14. Known limitations

- Representational capability ≠ tested domain coverage: the 12 profiles
  are validated contracts, but only the V2-inventory and twin adapters are
  implemented; no SBOM/CMDB/cloud/CSV adapters exist yet.
- Provenance is declared metadata, not a cryptographic chain of custody.
- Cross-snapshot identity resolution is future work (uid is source-scoped).
- CPE validation is structural, not semantic (no NVD dictionary lookup).
- Validation ran on Python 3.12 only (the 3.10/3.11 matrix interpreters
  were unavailable in this environment); the new modules avoid any syntax
  beyond the 3.10 target. The pinned CI toolchain's full-repo baseline
  gates could not run here because the locally installable ruff 0.17.4
  reports ~3.3k pre-existing findings on the pristine base commit too
  (environment/registry artifact, identical with and without this
  branch); the new code itself passes `ruff check`, the S/I/C90 selection
  and mypy cleanly.


## Round-2 audit corrections (second review cycle)

### Source-contract validation (P1-3)
`from_inventory_v2` delegates to `engine.ingest.evidence.validate_asset_inventory_v2_document` — the single shared implementation of the V2 rules. Every declared recognized field requires provenance (exact match, orphaned keys rejected); provenance basis, source_ref, timestamps and confidence are validated; input resource limits (10,000 assets, 50,000 paths) are enforced; duplicate asset/path ids and dangling path endpoints are rejected. V1 documents are rejected (no provenance fabrication). No field can become `declared` without the provenance the V2 contract requires.

### Communication paths (P1-4)
Paths are preserved as typed `CommunicationPath` records (engine/assets/paths.py): path id, endpoints, direction (verbatim), protocol, transport, port, description and per-field provenance. Multiple distinct paths between the same pair are allowed; identity is the path id; one direction-aware synthetic `connected_to` per adjacent pair keeps the relationship graph complete (`destination_to_source` synthesizes from the destination; `bidirectional` synthesizes both orders). The interchange schema carries `communication_paths` (max 50,000).

### Identity namespace policy (P2-7)
Serial and cloud-resource identifiers require an explicit, non-placeholder issuer/tenant namespace before they may propose merge candidates; bare or placeholder-namespace ("unknown", "n/a") values stay informational (`shared_strong_identifier_not_exact`). `exactness` stays separate: `exactness="unknown"` with a real namespace still asserts value identity. Nothing merges automatically.

### PURL structural validation (P2-6)
`_valid_purl` implements ECMA-427 (Clause 5 + Annex C ABNF): lowercase `pkg` scheme, `[a-z][a-z0-9.-]*` type, required non-empty name, non-empty namespace/subpath segments (dot segments rejected raw AND percent-decoded), percent triplets forming valid UTF-8, `%2F` forbidden inside namespace/subpath segments, non-empty version, unique qualifier keys with non-empty values. Structural validity does not prove the package exists or is installed. Corpus: 14 valid + 21 invalid cases in tests.

### Public constructor guarantees (P2-8)
`FieldValue` rejects placeholder strings as declared values; `FieldValue.provenance` and `CommunicationPath.field_provenance` must be real `FieldProvenance` instances (no duck-typed laundering); `CanonicalAsset` defensively copies `identity`/`extra`; `ProfileRef` copies `payload`; `UniversalAssetCollection.__post_init__` enforces duplicate ids, dangling endpoints, per-type cycles and path endpoints on every construction path (not just from_document).

### Twin and V2 context preservation (P2-9)
Twin context (zone, name, protocols, process_function, criticality, operating_limits, deployment_generation + basis/rationale, attributes, services) is preserved in the versioned `twin-context` profile (bounded json payloads: depth ≤ 3, ≤ 16 keys/level, 1024–2048 byte budgets). V2 process_function/criticality/role are preserved in the `declared-context` profile. Both remain modeled/declared values — no provenance is invented. Unsupported twin data (Connection.port/allowed/bidirectional/description, zone-to-zone connections, meta beyond source_label) is documented as out of scope.

### Relationship DAG semantics (P2-10)
Cycles are evaluated per relationship type: `contains/component_of`, `runs_on/hosts`, `depends_on/manages` describe different hierarchies, and inverse pairs across types do not compose into cycles. Same-type cycles are rejected with the type named. Feedback-marked `depends_on` edges (the source contract's intentional process loops) convert as `feedback_dependency` only, so legal V2/twin feedback documents convert without weakening cycle detection.

### Schema/parser consistency (P2-11)
MAC addresses accept one delimiter style (all colons or all hyphens); the schema anyOf matches the parser exactly (dotted form removed). Path description must be non-empty in both. Whitespace path ids and self-loop paths are rejected by the shared source contract itself. The per-asset relationship cap is 1024 (covers the V2 source limits of 128+128 plus synthetic path edges).

### Reviewer findings and dispositions (three independent reviewers, round 2)
| Finding | Severity | Disposition |
| --- | --- | --- |
| A-F1/C-F3 feedback-marked V2/twin cycles rejected | P2 | Fixed: feedback edges map to feedback_dependency only; tests added |
| A-F2 duck-typed provenance laundering | P2 | Fixed: isinstance checks in FieldValue/CommunicationPath; tests added |
| A-F3 relationship cap below V2 source limits | P2 | Fixed: cap 128→1024; fan-out test (200 paths) added |
| B-F1 placeholder namespace unlocks candidates | P2 | Fixed: usable_text gate; tests for unknown/n/a/blank |
| A-F4 empty path description schema mismatch | P3 | Fixed: non-empty in parser; schema parity test |
| A-F6 destination_to_source wrong synthesis direction | P3 | Fixed: direction-aware synthesis; test added |
| B-F3 percent-decoded ".." subpath segments | P3 | Fixed: decoded dot-segment check; tests added |
| A-F7/C-F5 dotted MAC schema over-acceptance | P3 | Fixed: dotted branch removed from schema |
| C-F1 whitespace path ids source/adapter split | P3 | Fixed: shared validator rejects whitespace (both paths aligned) |
| C-F2 self-loop paths source/adapter split | P3 | Fixed: shared validator rejects source==destination |
| A-F5/C-F4 V2 process_function/criticality dropped | P3 | Fixed: declared-context profile preserves them; test added |
| A-F8 collection constructor skips invariants | P3 | Fixed: __post_init__ validates; tests added |
| A-F6(doc) B-F6 docs outdated policy | P3 | Fixed: this document section |
| B-F2 duplicate check ignores namespace | P3 | Deferred: fail-closed, pre-existing, conservative |
| B-F5 hostname/IP findings carry value in identifier.type | P3 | Deferred: strings, JSON-safe, pre-existing schema shape |
| B-F7 classify_identity ambiguous across namespaces | P3 | Deferred: fail-safe direction (downgrades confidence) |
| C service/auth truncation at 64 chars | P3 | Accepted: bounded summaries documented; twin manifest authoritative; oversized twin/V2 text now truncates with explicit *_truncated markers inside profile payloads |
| B-F1 non-finite floats accepted in json profile fields | P2 | Fixed: allow_nan=False + finite check; fail-closed test added |
| A-F1/C-F3 profile json budgets below source maxima | P2 | Fixed: budgets raised to contract maxima (16KB/4KB) + truncation markers; boundary tests added |
| C-F1 schema relationships maxItems stale | P3 | Fixed: 128 -> 1024 parity with parser cap |
| A-F4/C-F4 self-loop paths accepted by canonical layer | P3 | Fixed: shared rule now also in CommunicationPath and collection validation |
| A-F6 RFC3339 acceptance split core/evidence | P3 | Fixed: core regex byte-identical to ingestor |
| A-F5 deep copies shallow for nested values | P3 | Fixed: deepcopy of extra/payload; leak test added |
| B-F3 unbounded integers in preserved payloads | P3 | Fixed: 64-bit magnitude bound |
| A-F2/C-F2 shared-validator docstring overstates parity | P3 | Fixed: docstring precise; unknown collection fields now rejected |
| C-F6 path types not re-exported | P3 | Fixed: CommunicationPath/PATH_FIELDS/PATH_DIRECTIONS exported |
| C zone-to-zone connections unrepresentable | P3 | Accepted: zones are not assets; documented limitation |
