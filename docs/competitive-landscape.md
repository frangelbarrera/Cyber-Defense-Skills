# Product references and roadmap

The most viable way to extend CYBER-DEFENSE-SKILLS is to interoperate with specialized tools and turn their outputs into traceable evidence. A single universal engine is not a realistic promise: mature products cover different domains and depend on their own sensors, agents, catalogs and rules.

## What established tools provide

| Product | Documented strength | Idea for CYBER-DEFENSE-SKILLS | Comparison limit |
|---|---|---|---|
| Tenable Nessus | Vulnerability and configuration assessment across systems, devices and applications, with prioritization and remediation guidance. [1] | Prioritize by severity and context while retaining each result's source and evidence. | This is not a practical evaluation of CYBER-DEFENSE-SKILLS or a comparison of accuracy. |
| Qualys VMDR | Asset and vulnerability management using scanners, agents and passive sensors; includes prioritization, SCA and CIS assessment. [2] | Ingest inventories from multiple methods and distinguish sensor coverage from declared coverage. | This does not imply that CYBER-DEFENSE-SKILLS has equivalent sensors or coverage. |
| Rapid7 InsightVM | Network vulnerability assessment within an exposure and asset-management platform. [3] | Unify exposure and asset context through common data contracts. | The product page does not establish equivalent technical depth or results. |
| Greenbone / OpenVAS | Vulnerability management and scanning platform with public documentation for Greenbone Community Edition. [4] | Import reports produced by already-authorized scanning tools. | Report import does not implement or validate the scanning engine. |
| Wazuh | Syscollector gathers software inventory, and the vulnerability detector correlates data with vulnerability sources. [5] | Correlate exact identity and version with versioned intelligence, while exposing unknowns. | Results depend on configured agents, inventory and sources. |
| ProjectDiscovery Nuclei | Template-based scanner for web, network, cloud and other surfaces; templates send requests to targets. [6] | Evaluate report formats as future evidence sources, with separate scope controls for execution. | CYBER-DEFENSE-SKILLS must not execute imported templates or send active requests implicitly. |
| OWASP ZAP | Separates passive scanning from active scanning; active scanning sends known attacks. [7] | Design adapters by operation and label passive observation separately from active testing. | Active scanning is outside the product's current policy. |
| Nmap | Discovers hosts, ports, services and versions through network probes. [8] | Import existing XML as offline observation without launching Nmap from MCP. | An imported file does not authenticate its source or confirm the asset's current state. |

## Design decisions

1. **Import outputs before building new scanners.** Nmap, Wazuh, Nessus, Greenbone, ZAP and other report formats can be added gradually. Each adapter should record the format version, file digest, declared source and resource limits.
2. **Use a common model without erasing source semantics.** Represent assets, observations, findings, sources, times, declared confidence and `derived_from` relationships. Keep payloads typed by format. Do not turn an open port, version or catalog match into a confirmed vulnerability.
3. **Separate connectors by risk.** Local ingestion differs from remote reads, agent-based collection, active scanning and remediation. Each new surface needs narrow permissions, exact scope, limits, audit records and negative tests. This release adds only an offline XML reader.
4. **Version intelligence and mappings.** CVE, CPE, KEV, EPSS, product catalogs, ATT&CK, CIS controls, NIST CSF and regulatory requirements should include a source, jurisdiction or framework, version and review date. A compliance mapping is a technical reference, not legal advice or certification.
5. **Measure coverage with verifiable states.** Distinguish `catalogued`, `format importable`, `implemented`, `tested`, `fixture validated` and `validated in an authorized environment`. Do not count profiles or sources as technologies assessed in production.

## Proposed next increments

| Priority | Deliverable | Acceptance criteria |
|---|---|---|
| P0 | Defensive Nmap XML import | Hardened, bounded XML; hosts, ports, services and CPEs reported as observations; offline parser; MCP enumeration available; DTD/XXE, resource-limit and no-CVE-applicability tests. |
| P1 | Normalized finding model and adapter contract | Versioned fields for assets, observations, findings, evidence, sources, time and references; preserve source payloads; schema validation and round-trip tests. |
| P1 | Additional offline adapters | Select official report formats from Nessus, Greenbone/OpenVAS, ZAP or Wazuh; use synthetic fixtures; verify limits and provenance; do not run scanners or templates. |
| P2 | Inventory and vulnerability correlation | Exact CPE/product/version matches where available; ambiguous and missing results remain `unknown`; link official advisories and record matching rules. |
| P2 | Compliance coverage | Versioned mappings by jurisdiction and framework, linked to concrete evidence; record applicability and exceptions as unknown when evidence is missing. |
| P3 | Active or agent-based collection | Separate design per platform with a threat model, permissions, local policy, security review, lab tests and per-target consent before any connection. |
| Out of scope | Exploitation, malware execution, payloads, arbitrary commands and autonomous target modification | These capabilities are not enabled by adding new import formats. |

## Frameworks and reference sources

NIST CSF 2.0 organizes cybersecurity outcomes into functions and categories. [9] The NIS2 Directive sets obligations for entities within its scope in the European Union. [10] The Cyber Resilience Act defines cybersecurity requirements for products with digital elements and obligations under the regulation's schedule. [11] CIS Controls v8.1 provides prioritized safeguards. [12] CYBER-DEFENSE-SKILLS can link evidence to these frameworks through explicit, versioned mappings. Qualified owners remain responsible for legal interpretation and applicability.

## References

[1]: https://www.tenable.com/products/nessus "Tenable Nessus"
[2]: https://www.qualys.com/apps/vulnerability-management-detection-response "Qualys VMDR"
[3]: https://www.rapid7.com/products/insightvm/ "Rapid7 InsightVM"
[4]: https://greenbone.github.io/docs/latest/ "Greenbone Community Edition documentation"
[5]: https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html "Wazuh vulnerability detection"
[6]: https://docs.projectdiscovery.io/tools/nuclei/overview "ProjectDiscovery Nuclei overview"
[7]: https://www.zaproxy.org/docs/desktop/start/features/pscan/ "OWASP ZAP passive scan"
[8]: https://nmap.org/book/man.html "Nmap reference guide"
[9]: https://www.nist.gov/cyberframework/resources "NIST Cybersecurity Framework resources"
[10]: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022L2555 "Directive EU 2022/2555"
[11]: https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng "Regulation EU 2024/2847"
[12]: https://www.cisecurity.org/controls/v8-1 "CIS Critical Security Controls v8.1"
