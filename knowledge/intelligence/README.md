# OT/ICS Intelligence

This directory holds source-attributed, normalized security intelligence for the industrial twin. It is not a dump of scanner output and is not executable authority.

## Current corpus

- `sources.yaml`: preferred authoritative feeds and reference documentation.
- `vulnerabilities/`: reviewed CVE/vendor advisory records with product/version evidence.
- `threats/`: defensive summaries of public advisories and observed behaviors.
- `protocols.yaml`: protocol identity hints and safe assessment notes.
- `tools.yaml`: tool metadata, official installation references and safety-classified profiles.
- `products.yaml`: product/OS families and identity fields used for applicability matching.
- `coverage.yaml`: source-linked coverage domains; a maintained index, not a claim of completeness.

## Evidence and review requirements

Every vulnerability record should carry:

- source IDs linking to `sources.yaml` and direct HTTPS references;
- advisory publication/revision/update dates where available and a review date;
- exact product/model/catalog number/version evidence, or a written caveat where the source is ambiguous;
- publisher-specific CVSS values and vectors, never silently merged;
- review status, confidence and caveats;
- a posture-record link and technique references;
- an execution policy excluding embedded payloads and automatic device actions.

Unknown firmware is not considered vulnerable or fixed. KEV absence is not proof of no exploitation. Product-family and port matches are not sufficient for applicability. Catalog entries do not authorize testing or execution. Missing or ambiguous coverage remains explicit.

Follow the [knowledge review process](../../docs/knowledge-review-process.md): verify primary evidence, exact product applicability, technical consistency, safety boundaries and contradictory evidence; record the independent reviewer and unresolved uncertainty. The deterministic repository reviewer validates internal schemas and references but does not prove external facts or guarantee an advisory URL has not changed.

Run the deterministic check with:

```bash
python -m scripts.review_knowledge --format text
```

## Ingestion

- CVE JSON 5 and CISA KEV: `python -m scripts.ingest_ot_intel --help`.
- CSAF 2.0: `python -m scripts.import_csaf --help`; see [CSAF import](../../docs/csaf-import.md).

Importers read operator-supplied local snapshots. They do not fetch remote content, install tools, execute scanners or activate tests. CSAF source documents are preserved in full; product status is never promoted automatically to asset-level applicability.

## Execution boundary

Current scenario actions remain constrained by registered typed read-only handlers. Catalogued command templates are reference material only. CYBER-DEFENSE-SKILLS does not provide production active testing, a general model-to-shell bridge or authority to expand the action surface.