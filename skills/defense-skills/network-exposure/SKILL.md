---
name: network-exposure
description: Perform bounded operator-approved TCP reachability checks without payloads or exploitation
domain: cybersecurity
subdomain: network-security
tags:
- network
- tcp
- authorized-assessment
version: "1.0"
license: MIT
---

# Network exposure

Use this skill only for bounded, operator-authorized TCP reachability checks. An open port is an observation, not a vulnerability verdict.

## Tools

Call `plan_operator_workflow` to create exact target/port questions without connecting. Call `decide_operator_workflow` once per candidate after the operator approves or rejects it. Call `execute_approved_operator_workflow` with the unchanged structured scope to execute one approved objective.

## Steps

1. Require a structured scope containing the operator-written `targets`, `allowed_ports`, time/concurrency ceilings, and `active_check_targets`.
2. Reject hostnames when the operator requested literal IP/CIDR-only scope; never expand a target from a result.
3. Plan first, obtain a separate decision for each exact target and port, then execute only the approved candidate with its short-lived authorization.
4. Report reachability, timeouts, and truncation. State that no payload, banner, authentication, fuzzing, brute force, service fingerprinting, or vulnerability confirmation occurred.
5. For OT/ICS, medical, vehicle, or other safety-sensitive domains, prefer passive/offline evidence and stop if the explicit active check is absent.
