# External LLM data-transfer governance

Cyber Defense Skills supports optional LLM calls for assessment candidate
prioritization and conditional-scenario branch selection. These calls are
external data transfers; deterministic operation remains the default.

## Data minimization

Both external LLM paths use the same bounded policy in
`engine.llm_privacy`: assessment candidate prioritization and conditional
scenario branch selection.

Before transmission, the policy:

- Replaces values in recognized secret/credential fields and common free-text
  assignments (password, API key, token, Authorization/Bearer) with
  `[REDACTED]`; PEM private-key blocks are removed.
- Pseudonymizes recognized OT identity fields (IP, MAC, hostname/FQDN,
  asset/device/node ID, serial, site/facility/plant/location and path fields).
  It also recognizes IPv4, IPv6, MAC, email, Windows SID, UNC paths, Windows
  paths and absolute POSIX paths with arbitrary path roots in free text. Free-text
  POSIX matching requires at least two path components to avoid redacting prose
  tokens such as `yes /no`; single-component values should use structured path
  fields or explicit operator rules. URI path segments (including repeated
  slashes) are preserved rather than treated as filesystem or network-share paths.
- Recognizes a distinctive hostname/FQDN in free text when it is explicitly
  labelled with "hostname" or "host name". This is a targeted contextual
  pattern, not detection of every unlabelled hostname.
- Registers distinctive structured identifiers before processing free text,
  so a hostname/serial/site label that appears in more than one field or
  sentence receives the same pseudonym inside that one request. Common
  alphabetic labels are not turned into global word filters; configure such
  values explicitly when they are sensitive.
- Bounds nested depth, collection sizes, string lengths and operator policy
  configuration. Unsupported object types are not stringified into a
  possible data leak; they are replaced with a bounded placeholder.
- Preserves ordinary technical context, including vendor, protocol, CVE,
  ATT&CK technique and version strings, unless the operator explicitly
  configures an exact value or DNS suffix as sensitive.
- Version and firmware fields (keys matching `version`, `firmware`,
  `software_version`, `firmware_version`, `revision`, `build` or `release`)
  are exempt from network-pattern redaction, as is a dotted quad that
  directly follows a version phrase in free text. An address-shaped value
  such as `1.2.3.4` under those keys can therefore reach the provider;
  operators who classify such strings as sensitive must add them to
  `CDS_LLM_SENSITIVE_VALUES_JSON`. Under those keys IPv6 and MAC redaction
  is skipped as well.

Pseudonyms carry a random per-request namespace. The same identifier remains
linkable within one request, but tokens are different across requests. The
reverse mapping remains only in local process memory. In the two decision
flows, a returned pseudonym is resolved locally only for the already-present
candidate identifier and then checked against the original allowlist. The
model cannot use that mapping to create a new candidate or action. Free-form
model rationales are not reverse-substituted. The mapping is never written to
the transfer audit.

### Operator-controlled sensitive values

The application can redact exact internal names that cannot safely be
identified by generic patterns, such as a site label, production line name,
internal host short name, customer code or private DNS namespace. Configure
JSON arrays through environment variables:

```bash
export CDS_LLM_SENSITIVE_VALUES_JSON='["Plant Alpha","Line-01","Customer-42"]'
export CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON='["corp.example","plant.internal"]'
```

PowerShell:

```powershell
$env:CDS_LLM_SENSITIVE_VALUES_JSON = '["Plant Alpha","Line-01","Customer-42"]'
$env:CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON = '["corp.example","plant.internal"]'
```

These are literal values, not regular expressions. Matching is case-insensitive
with conservative token boundaries; DNS suffix entries also match their
subdomains. Use DNS suffixes in ASCII/IDNA A-label form. The configuration is
bounded (16 KiB total JSON per setting, at most 128 entries, each 2–256
printable characters). Invalid JSON, unsupported value types, malformed
suffixes or IP literals in the DNS-suffix list cause that optional LLM request
to be blocked and the engine to keep its deterministic result. Error messages
do not echo configured values.

Do not add public terms such as `Siemens`, `Modbus`, `CVE-2025-1234`,
`T0800` or public vendor domains merely to increase the number of redactions:
that would unnecessarily reduce the model's technical context and assessment
utility. Add only identifiers the operator has classified as sensitive.

This is a targeted minimization layer, not a general-purpose DLP engine or
proof of anonymization. It cannot guarantee detection of every hostname,
proprietary identifier, encoded value, image, binary, or sensitive fact
embedded in natural language. Structured fields are preferred; unknown
identifier patterns should be covered with operator configuration. A
free-text value following an explicit hostname label is pseudonymized when it
contains a digit, hyphen or DNS label separator; ordinary alphabetic words are
left alone to avoid treating prose as a hostname. Unlabelled single-label
hostnames may still be missed. Operators must review what they configure the
application to send and use a trusted endpoint.
### Declared technology-domain context

Assessment prioritization may include up to 12 known taxonomy entries and
their parent domains. The entries are selected only from explicit
`technology_domain_ids` on the synthetic twin. Unknown labels block the LLM
request and keep the deterministic plan.

The request includes the catalog ID, name, scope, source IDs, and a fixed
statement that the label is explicitly declared and applicability is unknown.
It does not include asset IDs, addresses, vendor/model/version fields, or the
catalog's product-family links. Domain text is fenced as untrusted data, and
the shared redaction policy and 8 KiB user-content limit still apply. The LLM
can only reorder the existing candidate set; taxonomy context cannot establish
product identity, vulnerability or technique applicability, or authorization.

## Transfer audit

An outbound call is blocked unless a local transfer-audit path is configured
and its metadata record can be appended successfully. The assessment CLI
writes llm-transfer-audit.jsonl beside its report; conditional scenario runs
write the same file beside their scenario report.

Each record contains:
- UTC timestamp, purpose, endpoint origin and model name;
- serialized payload byte count and SHA-256 digest;
- top-level payload field names and redaction counters;
- explicit flags confirming that prompt content and credentials were not persisted.

The audit deliberately does not store prompts, request bodies, API keys,
authorization headers, response content or model rationales. It is a local
hash-chained, tamper-evident metadata log, but it is not signed or
remotely anchored. The verifier checks each record and previous-hash link;
append operations refuse to continue if an existing chain is invalid. Protect
the report directory with normal filesystem permissions and independently
anchor the head hash if stronger chain-of-custody is required.

## Configuration and behavior

When using --planner llm, the application writes transfer metadata to the
run's report directory before making the HTTP request. When calling the Python
APIs directly, provide audit_path to prioritize_plan or LLMBranchSelector,
or set CDS_LLM_TRANSFER_AUDIT_PATH.

If the audit path is absent or cannot be written, the outbound call is not
made and the engine keeps its deterministic fallback. This is intentionally
fail-closed.

## Limitations

- This control does not prevent the endpoint provider from retaining data
  received in a successful request; review the provider's terms and retention settings.
- The metadata digest proves which serialized payload was described by the
  local audit record only if the local audit file itself is trustworthy.
- IP/MAC redaction and key-based filtering reduce exposure but are not a
  substitute for human data classification or host-level egress controls.
- The LLM remains advisory: it can reorder candidates or choose among
  transitions whose conditions already matched; it cannot add executable actions.

## Transport security

Remote LLM endpoints must use HTTPS. Plain HTTP is accepted only for loopback development endpoints (localhost, 127.0.0.1 or ::1). URLs with embedded credentials, query strings or fragments are rejected. This prevents sending bearer-authenticated OT context over plaintext remote HTTP; it does not validate the provider's certificate trust configuration beyond the standard HTTPS client behavior.


The Python API `verify_transfer_audit(path)` verifies the chain and returns a status plus the current head hash. Hash chaining detects edits and reordering within the retained file, but cannot detect deletion of the entire file or prove who created it.


Existing unchained transfer-log files created by earlier versions do not satisfy the new verifier; retain them as historical evidence and start a new file when upgrading.


## Untrusted model output

A provider response is treated as untrusted input, not as an instruction or
an authoritative decision. Both LLM paths require a complete JSON object
with an exact schema; wrappers, duplicate keys, extra fields, malformed JSON,
invalid Unicode, and content exceeding the response bound are rejected.
Assessment priorities must be a unique permutation of the engine-provided
technique IDs, and rationale keys must match that same allowlist. Scenario
selection must name an already-matched transition ID. The model cannot add
techniques, transitions, or executable actions.

Rationales are plain display text only. Control characters and ANSI color
sequences are removed, HTML-like tags are stripped, whitespace is collapsed,
and text is length-bounded before it is included in reports. This is output
hygiene, not semantic truth validation: operators must still treat model
rationales as advisory and potentially inaccurate. Any schema or parsing
failure retains the deterministic plan or first YAML-matched transition.


## CVSS v4.0 vector preservation

CVE source records may carry source-attributed fields such as
vendor_cvss_v4_0 and vendor_cvss_v4_0_vector. The knowledge reviewer
validates the vector prefix, mandatory Base metrics, metric order, duplicate
metrics and allowed values, including Supplemental Safety S:X, S:N and S:P,
and Environmental Safety values MSI:S and MSA:S. The numeric score is
retained as published; the validator does not recalculate it.

Under the FIRST specification (https://www.first.org/cvss/v4.0/specification-document),
an omitted Supplemental Safety metric has the value Not Defined (S:X). That omission must not be interpreted as proof that
the vulnerability has no safety consequences. Preserve the publisher's exact
vector; do not synthesize a vector or infer S:N from a missing metric.
NVD's CVE API often expands a compact CNA vector by appending every omitted
Threat, Environmental and Supplemental metric as explicit Not Defined (`X`),
including `S:X`. That expansion is a serialization of the same assessment,
not an independent NVD score. Retain the publisher's compact vector unless
the publisher itself published the expanded form.
