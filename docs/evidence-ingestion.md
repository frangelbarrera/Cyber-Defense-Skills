# Evidence ingestion (operator-supplied offline evidence)

Status: implemented as a bounded, passive ingestion flow. Asset inventory V1 and V2 are supported; V1 retains its original claim path.

`engine/ingest/evidence.py` turns operator-supplied **local files** into a
structured, claim-typed result that an LLM can review through MCP. It reads
files only from the configured workspace, opens no socket, contacts no
device, and never turns curated knowledge into a claimed observation.
Every string that leaves the MCP tool additionally passes the secret
redactor (`engine/redaction.py`), so credential-shaped material in an
observed claim is reported as `[REDACTED]` while the provenance digest
still covers the original bytes.

## Supported formats

| Format id | Input | Parser |
|---|---|---|
| `asset-inventory-json` | One JSON object tagged `htm.asset-inventory/1` or `htm.asset-inventory/2` | this module |
| `suricata-eve` | Suricata EVE JSONL export | reused unchanged from `engine/agent/telemetry.py` |
| `zeek-json` | Zeek JSONL export | reused unchanged from `engine/agent/telemetry.py` |
| `syslog-text` | RFC 3164 / RFC 5424-style syslog text export | `engine/ingest/text_evidence.py` |
| `windows-evtx-json` | Windows event export the operator already converted to JSON/JSONL (no native EVTX parser) | `engine/ingest/text_evidence.py` |
| `database-dump-sql` | SQL schema/grant dump (statement-level classification) | `engine/ingest/text_evidence.py` |
| `database-select-export` | saved read-only SELECT result (CSV, JSON array/object or JSONL) | `engine/ingest/text_evidence.py` |
| `nmap-xml` | Previously generated Nmap XML output | `engine/ingest/nmap_xml.py` |

The Nmap adapter imports a local file only. It reports host, address, port,
service, version and CPE values as untrusted observations. It ignores NSE
script output, starts no scan, opens no socket and performs no CVE matching.
Vulnerability applicability is explicitly `not_assessed`. The parser uses
`defusedxml`, rejects DTD/entity constructs and bounds input to 20 MiB, hosts
to 10,000 and ports to 100,000.

The four text formats are parsed by pure, bounded functions in
`engine/ingest/text_evidence.py` with shared standing semantics:

- a product, vendor or version-looking string in the text never
  confirms CVE applicability; each file reports one explicit unknown
  claim instead;
- secret-like material found in logs, dumps or exports is reported as
  a redacted finding (`finding.secret_material_in_log` /
  `finding.secret_material_in_export`) without copying the value;
- conservative evidence findings only: management services bound to
  all interfaces (`finding.management_service_exposed`), database
  grants of ALL PRIVILEGES or WITH GRANT OPTION
  (`finding.database_grant_*`), powerful role attributes
  (`finding.database_role_powerful_attribute`), single-source event
  volume concentration (`finding.event_volume_concentration`) and
  count-column anomalies in saved exports
  (`finding.export_volume_anomaly`) are anomalies ON THE EVIDENCE,
  not environment facts.

Flow/event exports are parsed by the existing bounded telemetry normalizers;
no second flow parser exists. Protocol labels in inventories are normalized with
the same telemetry normalizer (including its explicit alias table, e.g.
`modbus` → `modbus-tcp`); labels it does not recognize are preserved
verbatim in an observed claim and reported as a data-quality finding.

## Inventory input contract (`htm.asset-inventory/1`)

```json
{
  "schema": "htm.asset-inventory/1",
  "generated_at": "2026-11-04T09:30:00-05:00",
  "collection": {"method": "cmdb-export", "source_system": "…", "collected_at": "…"},
  "assets": [
    {"asset_id": "ENG-WS-01", "hostname": "…", "vendor": "Siemens",
     "product": "SIMATIC WinCC V8.0", "model": "…", "hardware_revision": "…",
     "catalog_number": "…", "firmware": "…", "software_version": "…",
     "zone": "…", "ip": "…", "protocols": ["s7comm"], "confidence": "high"}
  ]
}
```

- `schema` and a non-empty `assets` list are required; every other field is
  optional. `asset_id` is required per asset (≤128 characters).
- Unknown **top-level** or `collection` fields are a contract violation
  (hard error). Unknown **asset** fields are preserved in an
  `observed:extra_fields` claim plus a `dq.unrecognized_asset_fields`
  finding; nothing is silently dropped, and each preserved value is bounded
  by serialized size (see *Extra-field bounding* below). An extra-field
  **name** longer than 128 characters is a contract violation (hard error).
- Placeholder values (`unknown`, `n/a`, `not specified`, empty) are treated
  as "not declared" and become `unknown` claims; they are never substituted
  with inferred data.
- `confidence` is an optional per-asset self-declaration (`high`, `medium`,
  `low`) and is preserved only when declared.

## V2 typed inventory contract (`htm.asset-inventory/2`)

V2 is accepted by the same `asset-inventory-json` format id. V1 files retain
their existing parsing and claim construction path; the parser implementation
version is 2.

V2 adds typed declarations for asset `type`, `role`, `process_function`,
`criticality`, functional `depends_on` / `feedback_dependencies`, and a
separate top-level `communication_paths` collection. It reuses the closed
vocabularies and cross-field validators in `twin.models` for supported role,
type, process-function and criticality values.

Every recognized V2 field present on an asset or communication path must
have exactly one corresponding `field_provenance` entry. Missing and orphan
entries fail closed. Each entry identifies its assertion basis and source
reference, with optional method, collection timestamp with an explicit UTC
offset, and self-declared confidence. These metadata are not authentication
or chain-of-custody proof; confidence never upgrades CVE applicability or
proves runtime observation.

Unsupported type/role strings are preserved verbatim as observed declarations
and also surfaced as UNKNOWN; the parser does not coerce them. A recognized
but incompatible role/type pair is preserved and produces an explicit
UNKNOWN plus a data-quality finding. Process function and criticality remain
declared context, not measured process or risk facts.

Functional dependencies resolve only against unique asset IDs in the same
file. Dangling targets produce UNKNOWN claims; duplicate IDs, self-dependencies,
invalid feedback subsets and unmarked dependency cycles fail closed. Explicit
feedback edges must participate in a directed cycle, matching the twin rule.

Communication paths are declarations, not observed flows or policy rules.
They have unique path IDs, field provenance, endpoint asset IDs, optional
protocol/transport/port and a declared direction. Dangling endpoints remain
UNKNOWN. Missing port is UNKNOWN: the parser does not infer TCP/502 from
Modbus, and does not create an `allowed` decision or an isolation finding.
Unknown protocol labels are preserved and excluded from knowledge matching.

V2 resource ceilings are: 10,000 assets, 50,000 communication paths, 128
functional/feedback dependencies per asset, 200,000 dependency edges total
per file, 256 protocol labels per asset, 128-character asset/path IDs,
512-character field source references, 128 process-function inputs/outputs
of at most 256 characters, and 1,024-character process/criticality text
fields. The 20 MiB single-acquisition input ceiling and the existing matching,
intermediate-claim, paging and 128 KiB MCP transport budgets remain in force.

V2 uses the existing input, analysis, intermediate-claim, paging and 128 KiB
MCP output budgets. The existing MCP ingestion tool accepts V2 through the
same path; it remains read-only and does not populate a simulation twin.
Combined MCP report projection of V2 process/topology claims is provided
by this PR through the `htm.mcp.claims/1` envelope; the limitations below
still apply.

## Extra-field bounding

Unknown asset fields are preserved on purpose, but one input file may be up
to 20 MiB while the MCP response is capped at 128 KiB, so a raw extra field
could make the whole response overflow its consumer's output budget. Each
preserved value is therefore bounded by its strict JSON serialization
(`json.dumps(..., ensure_ascii=False, allow_nan=False, sort_keys=True,
separators=(",", ":"))`):

| Cap | Value | Behavior beyond the cap |
|---|---|---|
| Extra-field name length | 128 characters | contract violation (hard error) |
| Entries per asset | 64 (sorted by name) | later names are counted in `entries_omitted` on the claim and `fields_declared`/`fields_truncated` on the `dq.unrecognized_asset_fields` finding |
| Serialized value size | 2048 bytes per value | value replaced by a marker: `value_truncated: true`, `serialized_bytes`, `sha256` of the full value, plus a ≤256-byte `preview` |
| Per-asset serialized budget | 16384 bytes | once exhausted, later values get markers without preview |

A value that Python's JSON parser accepts but strict JSON serialization
rejects (`NaN`/`Infinity`) can never be preserved raw; it always becomes a
marker with `serialization: repr_fallback_non_strict_json` and the SHA-256
of its deterministic `repr` text. The marker keeps the value auditable
against the source file (whose own SHA-256 is in the provenance) while the
claim stays within every response budget; the full value always remains in
the source file.

## Claim classes

Every result separates four claim classes:

| Class | Meaning | Evidence binding |
|---|---|---|
| `observed` | Copied from the supplied file (identity fields, protocols, confidence, extra fields, flow events) | `record_index` (inventory) or `record_line` (flows); values are bounded at 1024 characters and flagged when cut |
| `matched` | Curated knowledge applied by the deterministic matcher (`engine/applicability.py`) | `knowledge_record` id, catalog, verdict, reason, the record's own `references`, review `confidence`, and `derived_from` pointing at emitted observed claims; always carries `evidence_class: curated_knowledge_not_observed_environment` |
| `inferred` | Explicit data-quality rules in this module | `rule` id (`dq.…`), subject, statement, `derived_from` |
| `unknown` | What the evidence did not declare | `field`, `reason` (`absent_or_placeholder_in_evidence`, `not_declared_in_evidence`, `protocol_not_in_curated_knowledge`) |

Knowledge matching behavior:

- CVE intelligence: each asset with a usable vendor plus at least one
  product discriminator (product / model / catalog number) is evaluated
  against every curated record with the canonical matcher. Verdicts
  `AFFECTED`, `POTENTIALLY_AFFECTED` and `FIXED` become matched claims with
  the record's source references. Vendor-only assets never match; ambiguous
  identities (several records matching one asset) are all reported, never
  merged; a missing version yields `POTENTIALLY_AFFECTED`, never a guess.
- Protocol posture: a declared/observed protocol id present in the curated
  protocol catalog yields the record's declared posture text and references,
  explicitly labeled as knowledge about the protocol in general, not an
  observation of the asset. Unknown protocol ids become `unknown` claims.
  A declared protocol label that the normalizer cannot turn into an
  explicit application-protocol id (for example `Modbus/TCP`, `tcp`, an
  empty string or a non-string item) is still evidence: it is emitted
  verbatim as an **observed** claim (`declared_value`, `record_index`,
  no `normalized_protocol`) and the `dq.unnormalized_protocol_label`
  finding in `inferred` derives from that claim via `derived_from`
  instead of replacing it. Such labels are excluded from knowledge
  context, which derives only from normalizable declarations.

Version fallback mirrors `evaluate_twin_asset`: `software_version` when
usable, otherwise `firmware`; nothing else is inferred.

## Provenance

`result.provenance` always contains:

- `source_file` (file name only; MCP adds `workspace_relative_path`),
- `sha256` and `size_bytes` computed over the **single bounded acquisition**
  of the file (see below; symbolic links are rejected),
- `parser` id `htm.evidence-ingest` and version `2`,
- `declared` provenance **preserved verbatim from the file when present and
  `null` when absent**: `generated_at` (with derived `has_timezone` /
  `parseable` markers), `collection.method`, `collection.source_system`,
  `collection.collected_at`. No field is ever invented.

### Single-acquisition integrity

The file is opened **exactly once** per ingestion. The SHA-256 digest, the
byte size and the text handed to the parsers all come from that one read, so
the provenance digest can never describe bytes other than the ones the
claims were built from — there is no second read and no window in which a
concurrent modification could make the digest and the parsed content
diverge. The acquisition rejects, in order: symbolic links, non-regular
files (checked before the open, so a POSIX fifo cannot block it), content
over the byte cap (enforced on the bytes actually read), and any file whose
inode identity or size changed around the read (modification during
acquisition, or a `st_size` that lies about the content). Flow exports are
parsed from that same acquired buffer by the telemetry normalizers; no
second parse read exists.

**No-follow, identity-bound acquisition.** The final open is
descriptor-based and uses `O_NOFOLLOW`: a path swapped to a symlink between
the preceding checks and the open is rejected (`ELOOP`) instead of being
followed. The MCP workspace additionally captures the `(st_dev, st_ino)`
identity of the file it resolved and confinement-checked **in the same
`stat` call** that enforces the size cap, and passes it to the ingestion
library (`expected_file_identity`); the opened descriptor's identity is
compared against it, so the read is bound to exactly the workspace-resolved
file and a swap to any other regular file after resolution is rejected.
Platforms without `O_NOFOLLOW` reject file acquisition before opening it.
For native Windows use, run the project under WSL2 as described in
`docs/getting-started.md`.

**Residual race and what the digest proves.** The acquisition compares
`(device, inode, size, mtime_ns)` around the read; a same-size in-place
rewrite that preserves the inode identity and metadata can therefore go
undetected by the acquisition guard. The digest proves that the provenance
describes exactly the bytes that were parsed; it does **not** prove that
those bytes are the authentic output of the declared collection tool, and
it does not replace evidence preservation (hash at collection time, chain
of custody) on the operator side. This limitation is part of the ingestion
threat model, not a defect to be fixed by re-reading.

## Analysis budget

`max_claims` bounds only what the result **emits**. The work that produces
the claims is bounded separately by two module constants, so a large
inventory with many CVE/protocol candidates cannot turn into unbounded
matching work or unbounded intermediate memory:

| Budget | Value | What it bounds |
|---|---|---|
| Matching evaluations | 100 000 | Deterministic matcher work: each (matchable asset × CVE record) evaluation and each protocol-posture lookup costs exactly one evaluation; the count is independent of how selective the catalog is |
| Intermediate claims | 250 000 | Claim-shaped objects materialized before emission truncation: observed claims, matched/unknown claims, auxiliary data-quality findings (reserved when appended) and the inferred claims built from them, across the whole file (all-or-nothing per asset batch) |

Both values are sized to analyze the maximal structurally valid inputs
(10 000 assets against the current catalog, 100 000 flow events) without
truncation, with headroom for catalog growth. They are module constants on
purpose: the MCP tool accepts only a path, a format enum and `max_claims`,
so a caller cannot raise them.

Enforcement is **before expansion, not after it**: every claim and every
auxiliary data-quality finding reserves its intermediate slot as it is
built, so a single adversarial asset (for example a `protocols` array far
larger than the budget while the file stays under the input byte cap)
stops expanding exactly at the budget instead of materializing an unbudgeted
per-asset list first. When the budget runs out mid-asset, the partial batch
**and its findings are discarded whole** — a rejected asset leaves no claims
behind — and the run is flagged incomplete.

Behavior when a budget is exhausted — safe and visible, never silent:

- the remaining work stops deterministically (file order for assets,
  sorted record ids for CVE candidates, first-declaration order for
  protocol labels); what is already built stays;
- the result reports top-level `analysis_complete: false` and an
  `analysis_budget` block with exact counters: budgets, evaluations used
  and skipped (`used + skipped` always equals the total candidate count),
  claims built and not built, and `records_declared` vs
  `records_fully_claimed`;
- an explicit `dq.analysis_budget_exceeded` finding is appended to the
  `inferred` claims when emission allows, naming the skipped counts;
- a truncated result never reports `analysis_complete: true`, so an
  evaluation that stopped early cannot be mistaken for a complete one.

Truncated runs keep the evidence chain intact: matched claims still derive
only from observed claims that exist in the result, and the observed /
matched / inferred / unknown separation is unchanged.

## Emission: class representatives, paging, transport budget

`max_claims` bounds only what one response emits. Three mechanisms keep the
emission honest and every class retrievable:

1. **Representatives.** Pure class-order truncation would let the observed
   claims of a large inventory consume the whole budget and hide every
   knowledge match, data-quality finding and unknown gap. Emission
   therefore first reserves up to 8 representative claims for every
   non-empty class (scaled down when the whole budget is smaller; below
   one claim per non-empty class the reservation reaches zero and the
   fixed class order takes the budget, flagged by ``truncated``), then
   distributes the remaining budget in the fixed class order
   (observed → matched → inferred → unknown) exactly as before.
2. **Paging.** `claim_class` (one of `observed`, `matched`, `inferred`,
   `unknown`) makes that class the emission priority, so ALL of its claims
   are retrievable even when the observed class vastly outnumbers
   `max_claims`; `claim_offset` pages through the class and the result's
   `emission.next_offset` carries the cursor for the next page (None when
   the class is exhausted). `claim_offset` is only valid together with a
   named class; `emission.emitted_per_class` and `representatives_per_class`
   document exactly what was emitted and why.
3. **Transport budget.** Claim-count truncation cannot know serialized byte
   sizes, and one large claim (or many medium ones) could still overflow a
   consumer's output limit. `max_output_bytes` (library keyword argument,
   `None` = unbounded) drops emitted claims until the serialized result
   fits: deterministically, halving the first non-empty class in the order
   observed → inferred → matched → unknown per pass, i.e. the abundant
   observed class and the re-derivable data-quality findings are given up
   first while knowledge matches and unknown gaps are kept longest (both
   stay retrievable via paging). Every drop is counted in
   `transport.claims_dropped_for_transport`, flagged in
   `transport.truncated`, and `transport.serialized_bytes` records the
   final serialized size. A budget below the fixed result overhead fails
   closed.

`truncated` reports claim-count truncation, `transport.truncated` reports
byte-budget drops, `analysis_complete` reports analysis-budget skips; none
of them can be true while the result claims to be a complete evaluation.

## Limits (fail closed, no partial result)

| Limit | Value | Origin |
|---|---|---|
| Input bytes | 20 MiB | reused from `engine.agent.telemetry`, enforced on the acquired buffer |
| JSON document depth | 100 | reused textual depth guard from telemetry |
| Inventory assets | 10 000 | this module |
| Flow events | 100 000 | reused from telemetry |
| Declared text values in claims | 1024 characters, flagged when cut | this module |
| Claims per result | `max_claims` (core default 500; MCP 1–500) | representative reservation + class-order truncation, always flagged; counts report full built totals |
| Extra-field name / entries / value / per-asset budget | 128 chars / 64 / 2048 B / 16384 B | see *Extra-field bounding* |
| Matching evaluations per file | 100 000 | this module (analysis budget) |
| Intermediate claim objects per file | 250 000 | this module (analysis budget) |
| Transport output bytes | library `max_output_bytes` (optional); MCP reserves the shared 128 KiB | byte-fit drop pass, always flagged |

Structural problems (invalid JSON, wrong schema tag, unrecognized top-level
fields, missing `asset_id`, bad types, empty assets) raise `ValueError` with
the offending location; no partial result is returned. Structural validation
of every asset runs before any budgeted stage, so a malformed record fails
the whole ingestion even when the budgets would have truncated earlier.

## MCP access

The read-only MCP connector exposes one additional tool:

```
ingest_evidence_file(evidence_path, evidence_format="asset-inventory-json",
                     max_claims=200, claim_class="all", claim_offset=0)
```

- `evidence_path` must resolve to a regular file inside the configured
  workspace (`Workspace.resolve_file`: no traversal, no symlink escape,
  20 MiB cap). Absolute paths and `..` outside the workspace are rejected.
- `claim_class`/`claim_offset` page through one claim class; invalid
  combinations are rejected at the tool boundary.
- The knowledge catalog must exist in the workspace; matching runs against
  the same validated catalog the knowledge tools expose.
- The call runs inside the process egress guard (`network_guard`) as
  defense in depth; the tool has no LLM, no actions and no write path.
- The ingestion result is fitted to the shared 128 KiB output bound by the
  transport budget (the workspace-relative provenance path size is
  reserved exactly), so a large preserved extra field degrades to a
  bounded marker instead of failing the whole tool call; `Workspace._bounded`
  remains as the final guard.

The LLM cannot add actions through this surface: the tool accepts only a
path, a format enum, a claim limit and class-paging arguments, and its
output contains claims, not actions. Matched claims are always labeled
`curated_knowledge_not_observed_environment`, so catalog knowledge cannot
masquerade as an observation.

## Test evidence

- `tests/test_evidence_ingest.py` — end-to-end fixtures
  (`tests/fixtures/evidence/asset_inventory_lab.json`,
  `tests/fixtures/evidence/modbus_flows_eve.jsonl`) against the real
  curated catalog; provenance binding; single-acquisition regressions
  (digest ↔ parsed-content pairing for every format, exactly-one-open,
  shrink/grow-during-acquisition rejection); malformed inputs; limits;
  ambiguity; unknown data; symlink rejection; analysis-budget regressions
  (honest counters on a complete run, work-limit actually applied via a
  matcher-invocation counter, conservation `used + skipped = candidates`,
  real-scale 300 000-candidate run stopped at the 100 000 budget,
  intermediate-memory truncation at asset boundaries, flow budgets,
  `derived_from` integrity under truncation); V2 typed-claim regressions
  (valid fixture and Draft 2020-12 schema, missing/orphan field provenance,
  timezone validation, duplicate asset/path IDs, role/type mismatch,
  unsupported vocabulary preservation, process/criticality bounds,
  dependency and feedback graph rules, dangling dependencies/path endpoints,
  unnormalized protocol UNKNOWNs, no inferred Modbus port, paging and V1
  claim-count preservation); emission regressions
  (representatives for every class under truncation, `claim_class`
  retrieval of all matched claims on a large inventory, deterministic
  `claim_offset` paging that reconstructs a class in order, invalid
  emission requests rejected, transport budget dropping observed claims
  first while knowledge claims stay, below-overhead budget failing
  closed); extra-field bounding regressions (hash/size/preview markers,
  budget exhaustion keeping names and counts, entry caps, oversized key
  names rejected, `NaN` values never preserved raw).
- `tests/test_nmap_xml.py` — Nmap host, address, port, service and CPE parsing;
  malformed XML, DTD/XXE rejection, invalid values and resource ceilings.
- `tests/test_mcp_server.py` — workspace confinement, format/limit
  validation, truncation, malformed-input failure at the tool boundary,
  analysis-budget visibility across the MCP boundary, 128 KiB output-limit
  regression with a ~900 KB preserved extra field, invalid class-paging
  arguments rejected at the tool boundary, cross-boundary `claim_class`
  retrieval, V2 typed inventory ingestion, and offline Nmap XML ingestion.
- `tests/test_mcp_sdk.py` — real SDK registration of exactly the eight
  platform tools, the two read-only capability-registry views and the five
  CVE tools, plus the ingestion tool's input schema (including
  `claim_class`/`claim_offset`).

## Scope and known limitations (Phases 3/4 remain intentionally partial)

The ingestion layer accepts two JSON inventory contract versions (V1 and
V2), Suricata EVE and Zeek JSONL exports, four operator-exported text
formats, and offline Nmap XML. V2 typed claims are available
through the ingestion library and existing read-only MCP ingestion tool.
Combined report-level projection of V2 process/topology claims is included
in this PR through the `htm.mcp.claims/1` envelope. It does **not** yet
provide, and no phase checkbox
may be ticked on the strength of this implementation alone:

- static, non-executing analysis of PLC/SCADA engineering exports and
  source artifacts;
- redaction / data minimization before any optional external LLM transfer
  (ingestion is local-only today);
- decompression limits (compressed inputs are simply rejected as
  non-UTF-8/invalid; no archive handling exists);
- the full planned data-quality set — conflicting addresses, unmodeled
  traffic and stale timestamps beyond the declared-provenance checks are
  not yet reported;
- XLSX inventories (CSV saved SELECT exports are supported via
  `database-select-export`), native EVTX parsing (only operator-converted
  JSON is accepted), posture-vuln / malware-behavior / behavior-rule
  matching against inventories, and flow behavior analysis;
- combined MCP assessment/report projection for V2 process functions,
  criticality, functional dependencies and communication paths.

Known integrity limitation: the single-acquisition guard cannot detect a
same-size in-place rewrite that preserves inode identity and metadata (see
*Single-acquisition integrity*); the digest binds provenance to parsed
bytes, it does not prove source authenticity.

## Common claim report contract

Combined MCP reports use the versioned envelope `htm.mcp.claims/1`,
validated by [`schemas/htm.mcp-claims-1.schema.json`](../schemas/htm.mcp-claims-1.schema.json).
The same envelope is used for deterministic simulation-twin assessments and
combined operator-evidence assessments.

The envelope standardizes claim identity, class, type, structured subject,
typed value, provenance, curated-record references and `derived_from`
relationships. It does not flatten source-specific payloads into a universal
untyped string: inventory declarations, flow events, simulated connections
and matched knowledge retain their claim types and evidence classes.
The evidence-assessment form additionally carries per-source provenance and
analysis/emission/transport completeness. Simulation-twin reports retain
their own model provenance and evaluation metadata.

The schema validates the report structure. Semantic checks such as ensuring
that every `derived_from` identifier resolves to an emitted observed claim,
or that a communication-path subject is not confused with an asset subject,
remain covered by deterministic code and regression tests.

## Evidence adapter capability registry

The ingestion module exposes a descriptive registry with schema
`htm.evidence-capability-registry/1`. The registry is available through the
read-only MCP tool `list_evidence_capabilities` and the Python API
`engine.ingest.list_evidence_capabilities()`.

The registry is **metadata, not an authorization system**. It reports which
adapters are implemented, which evidence sources are not implemented, and
which operations are outside the agreed product scope. It cannot enable a
capability, grant a permission, or bypass the deterministic safety boundary.

Current implemented formats:

| Format | Input | Parser | Boundary |
|---|---|---|---|
| `asset-inventory-json` | Operator-supplied UTF-8 JSON, V1 and V2 schemas | `htm.evidence-ingest` v2 | Reads a local inventory declaration; does not discover assets |
| `suricata-eve` | Operator-supplied Suricata EVE JSONL | `htm.evidence-ingest` v2 | Parses an exported event file; does not start or control Suricata |
| `zeek-json` | Operator-supplied Zeek JSONL | `htm.evidence-ingest` v2 | Parses exported records; does not start or control Zeek |
| `syslog-text` | Operator-supplied RFC-style syslog text | `htm.evidence-ingest` v2 | Reviews exported text; does not connect to a log service |
| `windows-evtx-json` | Operator-converted Windows event JSON/JSONL | `htm.evidence-ingest` v2 | No native EVTX parser |
| `database-dump-sql` | Operator-supplied SQL schema/grant dump | `htm.evidence-ingest` v2 | Statement-level review; does not execute SQL |
| `database-select-export` | Saved read-only SELECT output in CSV/JSON/JSONL | `htm.evidence-ingest` v2 | Reads saved output; does not execute queries |
| `nmap-xml` | Operator-supplied Nmap XML | `htm.evidence-ingest` v2 | Imports prior scan output; does not run Nmap or verify current target state |

All implemented adapters are offline-only and declare no network access,
target interaction, target writes or product-state writes. They preserve
provenance and return the existing four claim classes:
`observed`, `matched`, `inferred` and `unknown`.

The current registry explicitly reports:

- PCAP/PCAPNG remains not implemented. An internal Bubblewrap/prlimit TShark runner prototype and a separate deterministic TCP/UDP flow-aggregation helper exist, but neither is wired into ingestion/MCP. The runner rejects compressed/unknown signatures and retains repeated dissector fields so ambiguous encapsulated packets are not grouped. The [offline parser design](audit/pcap-offline-adapter-design.md) records the remaining kernel, claim-mapping and end-to-end validation gates.
- General endpoint/OS log imports, cloud configuration exports, and
  dedicated robotics, aviation/avionics and defense evidence packs as not
  implemented.
- Live passive telemetry as not implemented and requiring a separate impact
  and authorization review.
- Active network scanning, exploitation and target modification/remediation
  as prohibited by the agreed product scope.

Registry status is not proof of test execution or field effectiveness.
Implementation metadata points to code and test locations, while validation
results must be reported separately. The registry currently covers evidence
adapters; it is not yet a complete inventory of every platform, intelligence
or assessment capability in the engine.
