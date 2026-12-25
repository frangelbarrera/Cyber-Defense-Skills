# Intelligence source registry contract (schema v2)

Status: implemented for `knowledge/intelligence/sources.yaml`  
Registry: 257 records (256 v1 records unchanged plus the new approved
`FIRST-EPSS` id) · `schema_version: 2` · reviewed 2026-11-24  
Validators: `knowledge/source_contract.py` (runtime),
`schemas/cds.intelligence-source-registry-2.schema.json` (document schema)  
Tests: `tests/test_source_contract_v2.py`, `tests/test_source_reconciliation_decisions.py`

## Purpose and compatibility strategy

Schema v1 is the descriptive registry the runtime already loads
(`engine.kb._load_source_registry`): `id`, `organization`, `type`, `url`, and
optional `notes`, `machine_readable_url`,
`versioned_ics_bundle_template`. Schema v2 is **additive**: an entry MAY carry
a `contract` block declaring the operational dimensions the connectors
require. The migration rules are:

1. v1 readers ignore keys they do not know, so every existing consumer keeps
   loading the v2 file unchanged. `engine.kb` is not modified by this
   contract; its fail-closed loader and the promotion gates keep working.
2. All 256 v1 records keep their fields and meaning byte-for-byte except the
   three entries that gained contract blocks (`NVD`, `CISA-KEV`) or the
   evidence-based URL correction documented in the phase-0 reconciliation
   (`SIEMENS-PRODUCTCERT`).
3. A v1-only registry (no `contract` blocks anywhere) remains valid at
   `schema_version: 1`; contract blocks require `schema_version: 2`.
4. Unknown keys inside `contract` are validation findings, never silently
   accepted values. Unknown or incomplete fields are never turned into
   invented data.
5. A source without a verified contract is never operational: operationality
   is defined exclusively by `contract.status: operational` with a complete,
   read-only access block. Presence of a URL alone never marks a source as
   integrated.
   Every contract block — operational or not — must carry the four dimension
   sections `access`, `security`, `usage` and `freshness`, exactly like the
   JSON Schema document (`CONTRACT_MISSING_SECTION` finding); an incomplete
   contract is rejected at load time, so the connector registry fails with a
   typed `INVALID_REGISTRY` error instead of a `KeyError` inside a connector.
6. Bumping to `schema_version: 3` requires a written migration note in this
   document and a compatibility test that loads the previous schema file.

## Contract dimensions

Each `contract` block has five sections: identity plus the four dimensions
`access`, `security`, `usage` and `freshness`, all required in every contract
block (parity between the Python validator and the JSON Schema document).
Every field is validated by
`knowledge.source_contract.validate_source_registry` and by the JSON Schema
document; the tables below are normative.

### Identity (`status`, `category`, `data_types`)

| Field | Rule |
| --- | --- |
| `schema_version` | must be `2` inside every contract block |
| `status` | `operational` or `documented_reference` |
| `category` | non-empty string, e.g. `vulnerability_intelligence` |
| `data_types` | non-empty list of strings describing the data offered |

Identity fields that already exist at entry level (`id`, `organization`,
`type`, `url`, `machine_readable_url`, relations) are v1 fields and stay where
they are; the reconciliation matrix decides when two entries describe the same
resource.

### Access (`access`)

| Field | Rule |
| --- | --- |
| `method` | one of `rest_api`, `json_feed`, `csv_feed`, `web_portal`, `repository` |
| `protocol` | `https` only |
| `host` | lowercase bare hostname, no scheme/port/userinfo |
| `base_url` | https URL whose hostname equals `host`, no userinfo or port |
| `read_only` | must be `true`; intelligence connectors are read-only |
| `operations` | non-empty list; each operation declares `id`, `method` (`GET`/`HEAD` only — write methods are validation findings), `path` (absolute and inside the `base_url` path), `parameters` (`name`, `type` from a closed set, `required`), `response_format`, `response_schema`, `max_results` (1..100000) and `normalizer` (dotted module path of the module that normalizes responses) |
| `authentication` | `required` boolean; when a key is used, `optional_key_env` names the environment variable (a NAME, never a value) and `key_header` names the header |

### Security (`security`)

| Field | Rule |
| --- | --- |
| `rate_limit` | `provider_documented` boolean. When true, the documented numeric limits are recorded; when false, numeric provider limits are **forbidden** so no quota can be invented |
| `client_min_request_interval_seconds` | client-side pacing, 0.1..60 |
| `response_max_bytes` | hard response size cap, 1024..52428800 |
| `timeout_seconds` | 1..120 |
| `max_retries` | 0..5 |
| `max_concurrent_requests` | 1..8 |
| `allowed_content_types` | non-empty list of `type/subtype` values; unexpected MIME fails closed |
| `redirect_policy` | `never_follow` only — a redirect is a typed `DESTINATION_CHANGED` error, the Location header is never dereferenced |
| `circuit_breaker` | `failure_threshold` (1..20), `cooldown_seconds` (30..3600) |

### Usage (`usage`)

| Field | Rule |
| --- | --- |
| `license` | non-empty; `unverified` is the honest value when terms were not checked |
| `attribution` | required attribution line |
| `redistribution` | `permitted`, `forbidden`, `condition_review_pending` or `unknown` |
| `automated_access` | `allowed_public_rate_limited`, `lookup_only`, `restricted` or `unknown` |
| `conditions` | verified conditions with the verification date and evidence |
| `authority_classification` | tier consistent with `authority_policy.order` |
| `limitations` | non-empty list of known limitations (e.g. "absence of results is not evidence of absence") |

### Freshness (`freshness`)

| Field | Rule |
| --- | --- |
| `update_cadence` | `continuous`, `daily`, `on_release`, `periodic` or `unknown` |
| `response_version_field` | response field carrying the version/date evidence (e.g. NVD `timestamp`, KEV `catalogVersion`, EPSS `date`) |
| `cache_ttl_seconds` | 60..2592000 |
| `stale_after_seconds` | must be greater than `cache_ttl_seconds` so the `stale` state is observable before eviction |

## Registered contracts (2026-11-24)

| Id | Status | Endpoint | Key facts |
| --- | --- | --- | --- |
| `NVD` | operational | `https://services.nvd.nist.gov/rest/json/cves/2.0` | rate limits 5/30 s (no key) and 50/30 s (key), verified via nvd.nist.gov/developers/start-here; optional `NVD_API_KEY` env var sent as `apiKey` header; 2000 records per page |
| `CISA-KEV` | operational | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | public feed, no documented query limits; live request from the dev environment was CDN-blocked (403) on 2026-11-24 — the connector degrades through its typed unavailability path |
| `FIRST-EPSS` | operational | `https://api.first.org/data/v1/epss` | new id approved in the phase-0 reconciliation; verified live 2026-11-24; `cve` parameter accepts a comma-separated list (max 2000 chars); documented for lookup, not bulk access |

`SIEMENS-PRODUCTCERT` keeps its id with the canonical URL corrected to
`https://productcert.siemens.com/` (the old `cert-portal.siemens.com` host
returns 403); it stays a documented reference because no stable feed URL was
verified.

## Validation workflow

- `python -c "from knowledge.source_contract import load_source_registry; print(load_source_registry('knowledge/intelligence/sources.yaml').findings)"`
  prints the findings for the current registry (empty list expected).
- `python -m pytest tests/test_source_contract_v2.py -q` runs the contract
  and compatibility suite, including the JSON Schema conformance check and
  the secret-material guard.
- `python -m scripts.review_knowledge --format text` keeps validating the v1
  invariants (id/organization/type, https URLs, no duplicates).

Provider facts (rate limits, license, redistribution) are only recorded when
they were actually documented and verified; the verification date and source
are part of `usage.conditions`. Anything not verified stays `unverified` /
`unknown` and must not be promoted by inference — the phase-0 decision matrix
tracks which sources remain pending or excluded for exactly that reason.
