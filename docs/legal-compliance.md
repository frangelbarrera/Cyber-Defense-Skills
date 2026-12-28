# Legal and regulatory knowledge (MVP)

Cyber Defense Skills now includes a small, source-linked legal knowledge catalog under `knowledge/legal/`. It is a research and compliance-support capability, not a law firm, legal opinion, certification, or automatic compliance decision.

## Current scope

The MVP covers a bounded set of official sources and jurisdictions:

- European Union: GDPR and NIS2 at the EU-instrument level;
- Spain is represented as a jurisdiction profile for future national implementation records;
- United States federal guidance is represented separately from binding law;
- California: bounded CCPA/CPRA scope guidance from the California Attorney General;
- Brazil: LGPD and ANPD authority sources;
- international cooperation: Budapest Convention and UNODC SHERLOC discovery sources.

This is not exhaustive global coverage. A directive, treaty, authority page, standard, FAQ and statute are different source classes and must never be silently treated as equivalent.

## Catalog contract

Each record should preserve:

- jurisdiction and territorial level;
- source URL, publisher, language and authority level;
- instrument type, status and effective date where verified;
- provision or article locator;
- subject role and trigger;
- action, deadline and exceptions;
- evidence examples;
- confidence, review state and unresolved questions;
- links to technical controls, without claiming that the mapping proves compliance.

`knowledge.legal.load()` validates schema versions, unique IDs, required fields and cross-references. It performs no network access and never makes an applicability decision by itself.

## Intended workflow

1. Collect jurisdiction, sector, organization role, size, data categories, locations and service facts.
2. Load the relevant official source records and confirm current status.
3. Identify potentially applicable instruments and obligations.
4. Show missing facts, conflicts, deadlines and national-transposition dependencies.
5. Link technical evidence and controls to the obligation as supporting evidence only.
6. Require a qualified legal or compliance reviewer before external reliance or notification.

The catalog should be extended in small, independently reviewed batches. Prefer official links and minimal metadata over copying full legal texts. Preserve official-language versions and label translations as official, human, or machine-generated.

## Safety and professional limits

Do not use this catalog to:

- determine that an organization is legally compliant;
- select a legal basis without professional review;
- calculate a binding deadline when the trigger or jurisdiction is uncertain;
- file a notification or contact an authority automatically;
- infer domestic law from a treaty or EU directive alone;
- treat a technical control as proof of legal compliance;
- publish copied legal or guidance text without rights review.

The existing assessment manifest and report integrity features can support evidence packs. They remain integrity mechanisms, not proof of source authenticity, authorship or truth.

## Validation

```bash
python -c "from knowledge.legal import load; c=load('knowledge/legal'); assert c.is_valid, c.findings"
pytest -q tests/legal
```
