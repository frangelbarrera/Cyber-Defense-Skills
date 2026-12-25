# defense-skills

These local skills give a connected AI a small, auditable defensive cybersecurity surface. Tool-side policy and structured operator scope are authoritative; model text never grants permission.

| Specialist | Primary operation |
|---|---|
| Vulnerability intelligence | `lookup_cve`, `search_cves` |
| Network exposure | plan, decide, and execute one approved TCP objective |
| Malware triage | `inspect_file` |
| Host evidence review | `ingest_evidence_file`, `run_evidence_assessment` |
| Defensive exposure review | `inspect_file`, scoped `read_only_query` |
| Security report interpretation | curated records and capability registries |
| Official legal and regulatory sources | scoped `read_only_query` for an operator-supplied official URL |

No skill exploits, writes to targets, executes samples, guesses credentials, fuzzes services, performs lateral movement, or expands scope. Capabilities not implemented by the MCP server must be reported as unavailable rather than implied by this catalog.
