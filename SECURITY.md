# Security Policy

## Product boundary

Cyber Defense Skills is a defensive assessment tool. It can analyze offline evidence, simulation twins, read-only interfaces and explicitly approved, bounded active discovery. It is not an exploitation framework and must not be used to inject code, malware or exploit payloads.

The project does not independently verify ownership, authorization, evidence authenticity, host safety or the operational condition of a target. The operator is responsible for confirming authorization and choosing a safe assessment window. A prompt, model response, IP address, MCP connection or local file is not proof of permission.

## Operator approval is mandatory for live activity

A connected AI must ask the operator before any live operation. The operator must approve the exact target, ports, method and assessment window through the local policy and structured scope; natural-language approval alone is not an authorization mechanism. If the policy, scope or audit trail is unavailable, the operation must fail closed.

For multi-target work, the interactive MCP workflow separates planning from
execution. Planning creates candidate targets and questions without making
connections. The operator approves or rejects each exact candidate (action,
target and port); execution consumes one approval once and rechecks the scope
digest. Execution also requires a matching short-lived signed authorization
created outside the MCP conversation; that authorization is consumed once.
A request such as "check everything" is not an active authorization, and
choosing fewer questions does not grant access outside the explicit policy and
per-call scope.

Active discovery is permitted only when all of the following are true:

- a local operator policy exists and narrows the allowed targets and ports;
- the call supplies a structured `active_check: true`;
- `active_check_targets` explicitly lists every target that may receive a probe;
- the target and port are within both policy and call scope;
- the operation remains within its time, address and concurrency limits; and
- the action is recorded in the local audit log.

The current discovery implementation performs bounded TCP connect checks and a separately authorized HTTP(S) HEAD request. HEAD binds a signed, single-use authorization to the policy and scope digests, exact host, port and method. It reads no body and refuses all redirects. It reports HTTP/TLS observations, not vulnerability verdicts. TCP connect checks do not send application payloads, read banners, follow routes, recurse into newly found hosts or attempt authentication. Any connection can affect fragile equipment, so passive or offline assessment is the default recommendation for OT/ICS, medical, transportation and other safety-critical environments.

## Prohibited operations

The MCP and its connected AI must not:

- exploit a vulnerability or deliver an exploit payload;
- inject code, malware, scripts or firmware;
- guess, spray or validate passwords;
- perform brute force, fuzzing, denial-of-service or stress testing;
- write to controllers, devices, databases or production services;
- change configuration, accounts, firmware, process state or operating mode;
- perform lateral movement, persistence, stealth or evasion; or
- expand a target, port, path or method beyond the operator-approved scope.

An AI cannot grant itself permission, widen a scope, or turn a read-only operation into a write operation.

The network discovery workflow and Android ADB adapter consume local signed
operator authorizations created with ``cyber-defense-skills-authorize``. Each
short-lived Ed25519 approval binds the exact policy digest, scope, operation,
target and expiry, then can be consumed once. This proves possession of the
local authorization key and integrity of the approved payload. It does not
prove a person's legal identity, target ownership or operational safety. An
approval for one operation does not authorize another. No write-capable
remediation operation is implemented by this control.

## Android ADB read-only boundary

The Android adapter is intentionally narrow and is not a general device agent. It
accepts only the fixed operations `device-identity`, `app-manifest`,
`security-settings` and `diagnostic-logs`. The device must already be paired and
authorized by the operator; unauthorized, offline or missing ADB states fail
closed. The MCP surface has no `command`, `shell`, `argv` or script parameter.
ADB arguments are selected by a local allowlist, use `shell=False`, and are
bounded by timeout, byte and line limits. Installation, uninstall, push/pull,
backup extraction, unlock or pairing bypass, root/jailbreak, settings writes and
arbitrary shell access are outside the contract.

Each Android call requires a local policy, a structured passive scope containing
the exact device serial, an explicit active check naming that same device, and a
short-lived Ed25519 approval created outside the MCP conversation. The approval
binds the policy and scope digests, adapter, operation, target, transport and
output-limit digest, and is consumed once before collection. Preparation computes
this payload without contacting ADB. Results and errors are redacted and local
audit records contain bounded metadata rather than raw device output or secrets.

This adapter does not provide a complete Android security assessment, malware
analysis, antivirus verdict, EDR/DLP coverage, forensic acquisition, exploit
verification or a guarantee that all device data is safe. Its evidence is limited
to the four selected read-only ADB views and the device's own exposed responses;
the operator remains responsible for authorization, device safety and any deeper
review.

The connector catalog covers Android/iOS, Wi-Fi/LAN, SCADA/ICS, drones and
endpoints, but a catalog entry is not an installed adapter or authorization.
Physical adapters must expose only reviewed read-only operations, ask about
each exact target and operation through the interactive workflow, and fail
closed when the adapter, policy, audit or safety profile is unavailable.

## Controls and limitations

| Control | Current behavior and limitation |
|---|---|
| Local operator policy | Written through the CLI, read on every call, and can only be narrowed by a client-supplied scope. |
| Explicit active approval | Active discovery requires `active_check` and an exact `active_check_targets` list, including for ordinary IT targets. |
| Read-only query validation | HTTP GET, and a separately signed one-shot HEAD, stay within scope; HEAD does not follow redirects or read a body. SQL is restricted to one SELECT/SHOW statement; file reads are bounded and confined. |
| Redaction | Returned strings and structures are redacted, but redaction is defense in depth and cannot guarantee that every encoded or unknown secret is removed. |
| Local audit | Tool calls are recorded in an append-only local JSONL chain. A process-level guard is not a digital signature or tamper-proof remote log. |
| Egress guard | Best-effort process-level protection only. Use OS/container/VM network namespaces and external firewalls for isolation. |
| Kill switch and budgets | Existing kill switches, time limits, address limits and concurrency limits remain active. |

The HTTP client does not trust ambient proxy configuration. This reduces accidental proxy routing but is not a substitute for validating DNS, routing and the effective network destination at the OS/firewall layer.

## Local data and LLM handling

Assessment data, audit records and encrypted credential references are intended to remain local. LLM features are off by default. When enabled, only bounded, redacted data should be sent to an explicitly configured endpoint. Treat prompts, imported files, knowledge records and model responses as untrusted data.

## Reporting a vulnerability

Use a private GitHub Security Advisory in the [CYBER-DEFENSE-SKILLS repository](https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS) for safety bypasses, authorization failures, secret exposure, operational content injection or supply-chain issues. Include the affected version, reproduction steps and impact.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | yes, Alpha |
| older versions | no |
