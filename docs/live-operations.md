# Defensive live operations

CYBER-DEFENSE-SKILLS includes a live-operations layer designed to connect AI to security tools in a controlled manner. The catalog does not automatically turn every installed program into an authorized tool: each operation has an identifier, transport, execution mode, limits, implementation status, and approval requirements.

## Catalog and planning

The MCP tool `list_live_tool_catalog` lists profiles such as TCP Connect, local endpoint facts, hash analysis, VirusTotal, Nmap, ClamAV, Semgrep, Trivy, and hosted intelligence sources. It also checks whether a local binary is installed by searching `PATH`, without executing it. Nmap, ClamAV, Semgrep, and Trivy now have reviewed, allowlisted local adapters; VirusTotal and hosted intelligence still require an external connector.

`plan_live_operation` creates an operation digest and returns an exact approval payload. It does not execute commands, open sockets, resolve DNS, open a browser, or upload data. An operation blocked because an adapter is missing cannot be turned into an execution by model instructions. `execute_live_operation` consumes a single-use signed authorization before starting the adapter and does not accept client-supplied `command`, `shell`, `argv`, or executable fields.

## Indicators

`analyze_hash_indicator` validates and normalizes MD5, SHA-1, SHA-256, SHA-384, and SHA-512. It returns `unknown` when no source has been queried; absence of a result is never interpreted as benign. The associated file is neither executed nor downloaded.

`analyze_url_indicator` analyzes the structure of an HTTP/HTTPS URL and detects userinfo, cleartext HTTP, literal IP addresses, private/local IP addresses, and non-default ports. This is parse-only analysis: there is no DNS, HTTP, redirect following, or content download.

## Execution boundary

Implemented live operations continue to use the existing scope, policy, signed-approval, audit, and workflow controls. TCP Connect and the Nmap profile are the active network operations; Nmap uses `-Pn`, `-n`, `-sT`, `-sV`, `--version-light`, and retry/time limits, so it requires exact approval per target and port. ClamAV does not run quarantine or deletion; Semgrep does not apply autofixes; Trivy does not pull images, use credentials, or modify files. VirusTotal and hosted providers remain cataloged as connector-dependent.

Automatic remediation, firewall installation, patching, configuration changes, host isolation, sample uploads, malware detonation, and arbitrary command execution are outside this contract. Results are bounded evidence, not verdicts that vulnerabilities are absent. The next phase is to add explicit per-adapter preflight, cooperative cancellation, and reputation connectors with TTL, provenance, and cross-source conflict handling.
