# Local NVD vulnerability index

The repository uses a separate, local SQLite index for offline CVE lookup. The
index is built by `python -m intel.nvd_index.sync` from the yearly release
assets named `CVE-<YEAR>.json.xz` discovered from the latest GitHub release
of `fkie-cad/nvd-json-data-feeds`, with CISA KEV and FIRST EPSS metadata joined
when identifiers match. The feed files and database are never
stored in Git, local runtime directories or removed research archives.

The database lives at `var/intel/nvd.sqlite` by default. Set `CDS_INTEL_DB`
to use another location, or `CYBER_DEFENSE_SKILLS_ROOT` when embedding the
repository in a larger workspace. SQLite uses WAL mode and an FTS5 index on
CVE identifiers and English descriptions. Sync is idempotent and preserves the
last good database when a download fails: data is built in `nvd.sqlite.tmp` and
published with an atomic replacement only after the complete run succeeds.
After the first full build, sync refreshes the latest calendar year and any
year whose release asset digest changed; `--full` walks every year.

## Build cost

The first full sync is a local batch job; later runs are incremental. Expect a
few GB of RAM for a full build. The generated SQLite database stays local and
out of Git.

## Freshness contract

The query path never downloads data. If the database is absent, lookup and
search return the typed `INDEX_MISSING` error and the exact refresh command.
If the database is older than 36 hours, they return `INDEX_STALE` with the
same command. Optional background refresh is disabled by default; setting
`CDS_INTEL_AUTO_SYNC=1` permits the first query in a process to start a
background sync when the index is stale.

The status operation only reads metadata and reports `built_at`, `cve_count`,
`kev_count`, and `age_hours`.

## MCP contract

The read-only MCP tools are:

- `lookup_cve(cve_id)` — one bounded record or `NOT_FOUND`.
- `search_cves(q, limit, min_cvss, kev_only)` — at most 20 bounded records.
- `intel_sync_status()` — status only; it never downloads.

Descriptions returned to the model are capped at 800 characters and CPE data
is bounded to the stored cap of 50 values.

## Attribution

> Vulnerability data from the NVD. This product uses the community
> reconstruction at github.com/fkie-cad/nvd-json-data-feeds, which is not
> endorsed or certified by the NVD. KEV: CISA. EPSS: FIRST.

The full acceptance run must use fixture data for tests. A real feed build is
an operational checkpoint and must never result in a SQLite file or feed asset
being committed.

## MCP intelligence capability discovery

The read-only MCP tool \`list_intelligence_capabilities\` returns the dynamic
\`cds.intelligence-capability-registry/1\` view of the loaded knowledge base,
specialized local indexes and NVD source state.

It distinguishes:

- **Loaded YAML catalogs:** protocols, techniques, playbooks, malware
  profiles, vulnerabilities, curated CVE intelligence and process behaviors,
  with loaded record and source-file counts.
- **Product-family index:** a separate local index consumed by assessment
  matching; it is not exposed as a general \`list_knowledge_records\` catalog.
- **Protocol reference index:** \`knowledge/intelligence/protocols.yaml\` is
  reported as a reference-only index, not conflated with the loaded
  \`knowledge/protocols/\` runtime catalog.
- **Source registry:** source metadata, reviewed timestamp and repository
  digest loaded by \`KnowledgeBase\`.
- **NVD/KEV/EPSS:** active local/remote source mode, local SQLite index state,
  and the implemented remote/local query paths.

The capability query reads the local knowledge files and NVD status metadata
only. It does not make remote HTTP requests, download feeds, refresh the
SQLite database or change source-mode configuration. Remote lookups and local
index synchronization remain separate operations with their own controls.

A loaded catalog is curated knowledge, not an observation about an assessed
environment. A reference-only or research catalog is not a runtime
capability merely because a file exists in the repository.
