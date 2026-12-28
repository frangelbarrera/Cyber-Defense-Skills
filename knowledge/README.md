# Knowledge Base

Declarative defensive knowledge: behavior descriptions, applicability conditions, mitigations and source-attributed OT/ICS intelligence.

| Directory | Purpose |
|---|---|
| `attack-techniques/` | ATT&CK for ICS entries with twin preconditions, typed effects, detection sensors and chain role |
| `protocols/` | Protocol authentication/posture models and lab-event maps |
| `process-behaviors/` | Deterministic process-signal comparisons with explicitly modeled or sourced thresholds |
| `malware-pathology/` | Declarative behavior profiles; no malware code |
| `playbooks/` | Deterministic posture-to-recommendation rules |
| `vulns/` | Vulnerability and lifecycle posture predicates |
| `scenarios/` | Versioned conditional graphs for bounded read-only observations/checks |
| `intelligence/` | Source registry, CVE/vendor advisory records, product/OS identity catalog, versioned technology-domain taxonomy, protocol/tool references and defensive threat summaries |
| `legal/` | Bounded source-linked legal and regulatory knowledge for research and compliance support; not legal advice or automatic compliance determination |

The `legal/` catalog is intentionally separate from the assessment `KnowledgeBase`. It validates jurisdiction, source, instrument, obligation, deadline, incident-reporting and technical-evidence mappings without making a legal applicability or compliance decision. See [legal and regulatory knowledge](../docs/legal-compliance.md).

`intelligence/technology-domains.yaml` defines a source-linked hierarchy and
cross-references the existing product-family IDs. Its policy is descriptive
only. It does not match installed products, establish vulnerability or
technique applicability, authorize testing, or provide asset identity evidence.
Simulation twins may declare optional `technology_domain_ids` per asset. Those
labels are used only as bounded LLM prioritization context when the IDs resolve
against this catalog; they are not inferred from an asset's other fields.

## Scope terminology

“Operational technology” follows the NIST SP 800-82 Rev. 3 glossary definition (source `NIST-OT-DEFINITION`, verified 2026-11-14). The definition anchors corpus scope only; it is not product or vulnerability evidence.

## Contribution and evidence rules

1. Do not add exploit code, payloads, credential material, arbitrary shell or operational intrusion procedures.
2. Cite primary sources and verify ATT&CK IDs and names against the authoritative matrix.
3. Predicates are schema-validated. Top-level preconditions are AND; `all_asset` requires one asset to satisfy the full conjunction; `any_of` expresses alternatives.
4. Use only supported asset-query keys and the closed vocabulary for typed state effects.
5. A product-family, port or protocol match is not proof of vulnerability. Exact vendor, model/catalog number and firmware/software version evidence is required; unknown version means unknown applicability.
6. Preserve publisher-specific scores, dates and conflicting assessments. KEV membership can prioritize remediation; absence from KEV is not proof that exploitation has not occurred. Catalog entries do not authorize testing or execution.
7. Legal records must preserve jurisdiction, authority level, article/provision locator, effective status, source URL, confidence, caveats and review state. A technical mapping supports evidence only; it does not prove legal compliance.
8. `knowledge/intelligence/tools.yaml` is reference data, not execution authority. Tool and command descriptions remain inert unless a reviewed typed handler implements an allowed operation.
9. Every knowledge batch must follow the [knowledge review process](../docs/knowledge-review-process.md). Run `python -m scripts.review_knowledge --format text`, `ruff check .`, `python -m ui.cli safety-check --no-color` and `pytest -q` before publication.

## Offline intelligence import

- CVE JSON 5 and CISA KEV snapshots: `python -m scripts.ingest_ot_intel --help`.
- CSAF 2.0 advisory JSON: see [CSAF import](../docs/csaf-import.md) and run `python -m scripts.import_csaf --help`.

Importers read operator-supplied local files only. They do not fetch remote content, install tools, execute scanners or activate tests. CSAF imports preserve the complete source document and do not automatically establish asset-level applicability.

Process-behavior rules compare operator-supplied, already normalized signal samples. A match is not a CVE, a safety determination or proof of a physical fault. Modeled thresholds are not engineering setpoints or universal operating limits. Insufficient samples produce an inconclusive result, never a clean bill of health.
