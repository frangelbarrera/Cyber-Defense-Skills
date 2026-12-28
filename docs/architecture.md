# Architecture

The repository contains three distinct assessment paths: deterministic simulation
and scenario evaluation; offline evidence ingestion; and selected, bounded live
reads or authorized active TCP discovery through the MCP operator boundary. These
paths do not combine into universal device or vulnerability coverage.

## Knowledge base

`engine/kb.py` validates five YAML families: techniques, malware pathology,
playbooks, vulnerabilities and protocols. It also loads a versioned technology
taxonomy, checks its source and product-family references, and validates its
parent graph and non-authorizing policy. The product-family records remain a
reference catalog, not an asset-matching engine. `knowledge/scenarios/` is a
separate declarative graph catalog. The condition DSL rejects malformed or
unknown operators before any action executes. The CLI only registers `observe`
and `check`; scenario YAML never executes Python, shell or URLs.

`knowledge/legal/` is a separate declarative catalog for bounded legal and
regulatory research. `knowledge.legal.load()` validates official-source metadata,
jurisdictions, instruments, provision-linked obligations, deadlines and
technical-evidence mappings. It performs no network access, does not decide
legal applicability or compliance, and cannot authorize collection or
notification. See [legal and regulatory knowledge](legal-compliance.md).

## Assessment flow

`planner.py` creates a deterministic plan and `engine/orchestrator/agent.py`
executes it through `SafetyGate`. `simulate.py` applies typed effects to
`twin/state.py`, records before/after deltas and reverts the model. Optional
assessment LLM only reorders the already-allowlisted technique candidates.
Optional taxonomy context is built from explicit, catalog-resolved twin labels;
it contains no asset identifiers or product-family matches and cannot change
candidate membership or technique applicability.

## Conditional runtime

`engine/agent/scenario.py` validates schema, graph reachability and terminal
paths. `runtime.py` applies a step budget, fixed action registry, SafetyGate,
evidence persistence and recovery. `adapters.py` reads a simulation twin and
optional exported lab JSONL; it never opens network connections or writes
registers. `evidence.py` persists a separate normalized JSONL SHA-256 chain.
The audit/evidence chains are tamper-evident, not signed; independently anchor
hashes for stronger provenance.

With `--planner llm`, `decision.py` may select only among transitions whose
conditions already evaluated true. It cannot make a false condition true or
add a node/action. The request sends bounded sanitized facts to the explicitly
configured endpoint; deterministic mode is the default.

## Safety and detection limits

`net_guard.py` is best-effort process-level socket patching, not a sandbox or
hard OS boundary. Native extensions, subprocesses and other processes are
outside its guarantee. Enforce isolation with OS/container/VM/network controls.
`cyber-defense-skills lab-check` compares JSONL ground truth to predicted sensor coverage; it
does not ingest IDS/SIEM alerts and cannot prove an alert fired.

## Trust boundaries

1. Twin loader requires `simulation: true`.
2. Knowledge/scenario YAML is schema-validated declarative data.
3. Every CLI scenario action is registered, twin-bound and gated.
4. Every step is recorded to the audit and evidence hash chains.
5. LLM authority is restricted to enumerated, condition-satisfied transitions.


## Offline detection correlation

The read-only baseline assessment can correlate exported Suricata EVE and
Zeek JSON alerts with exact analyst-authored rules. Each rule binds an exact
signature or Suricata signature ID to an ATT&CK for ICS technique ID. Alert
source/destination IPs are linked only to exact IP addresses declared in the
simulation twin. The output distinguishes `confirmed`, `partial`,
`not_observed` and `inconclusive`; ordinary flows and protocol ports never
count as detections. See [detection-correlation.md](detection-correlation.md).


## Extensible security assessment

`integrations.discovery` performs the currently implemented bounded TCP connect
collection after local policy, exact scope, explicit target approval and the
single-use signed workflow have passed. It does not send application payloads or
read banners. `engine/security_assessment.py` consumes the returned endpoint
results through a deterministic plugin interface and emits the
`cds.security-assessment/1` report attached to the MCP discovery response.

The only registered assessment plugin is `network.tcp-exposure`. A successful
connect becomes an informational reachability observation, not a vulnerability
claim. Closed and timed-out endpoints remain inconclusive. Service
identification and vulnerability applicability are explicitly marked as not
assessed. The assessment engine itself performs no network I/O; future collectors
must implement and test their own authorization and safety contracts before a
plugin can consume their evidence.

`list_security_assessment_capabilities` reports the implemented plugin and
assessment engines that are not yet implemented. It is descriptive, not an
authorization mechanism.

## External LLM data governance

Both optional LLM paths apply shared OT-aware context minimization and append metadata-only transfer records before outbound HTTP requests. Missing or unwritable audit paths block the request and retain deterministic fallback. See [llm-data-governance.md](llm-data-governance.md).


## CVE evidence provenance

CVE assessments retain the SHA-256 of the curated advisory record and the
loaded source-registry snapshot. Advisory-level source IDs and selected
product-row source references are resolved into organization, source type,
HTTPS URL and row scope in the JSON report. Unresolved references remain
visible as unresolved. These hashes fingerprint local repository data; they
do not authenticate or snapshot remote web pages. See
[cve-evidence-provenance.md](cve-evidence-provenance.md).
