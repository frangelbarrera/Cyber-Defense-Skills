# Cyber Defense Skills - OT Attack Simulation Assessment: Water Treatment Digital Twin \(Example Lab\)

> **SIMULATION-ONLY ASSESSMENT.** This report describes an evaluation of a declared
> digital twin / isolated lab model. It contains no exploit content. It must never be
> interpreted as a description of, or applied to, a live production OT network.

## 1. Executive summary

- **Twin**: ` water-treatment-twin ` (7 assets, 4 zones, 8 connections, 14 declared services) - simulation flag: true
- **Planner**: heuristic | **Generated**: 2026\-12\-25T14\:23\:49\.226991\+00\:00
- **Findings**: 17 (critical: 3, high: 8, medium: 5, low: 1, info: 0)
- **Attack paths**: 0 IT-to-OT direct, 4 IT-to-OT via DMZ, 5 into SAFETY zone
- **Attack chains (entry->impact)**: 12
- **Techniques simulated**: 24 (43 state effects applied, reverted cleanly: yes)
- **Detection gaps**: 37
- **Malware profiles with partial/full susceptibility**: 9
- **Dominant impact categories**: Loss of Control, Loss of View, Loss of Productivity and Revenue, Damage to Property and Environment, Loss of Safety

## 2. Scope, safety and method

CYBER\-DEFENSE\-SKILLS operates exclusively on the declared simulation twin\. Results are statements about the MODEL, not about any physical system\. Severity reflects the simulation posture only\. Techniques are simulated at the model level\: state effects are applied to the twin's runtime state and fully reverted \(and verified\) at run end\. No packets are generated, no exploits are executed, no state persists after the run\.

The assessment followed the planned phases below. Every action was executed through the Safe Execution Layer (allowlisted actions, twin binding, kill-switch, rate limits) and recorded in a hash-chained audit log. Technique effects mutate the twin's runtime state during simulation and are reverted (and verified) in a dedicated phase before this report was written.

Phases executed: inventory (1) | probes (10) | vulns (1) | protocols (1) | paths (1) | techniques (24) | malware (10) | revert (1) | report (1).

## 3. AI disclosure (honest)

**Mode**: deterministic | **Status**: not\_requested

This assessment used the deterministic planner only\. No LLM was requested \(run with \-\-planner llm to enable optional prioritization\)\.

## 4. Findings

| ID | Severity | Title | Assets |
|---|---|---|---|
| P\-CONF\-001\:PLC\-01 | CRITICAL | Unauthenticated write channel on PLC\-01 \(PLC\) | PLC\-01 |
| P\-CONF\-001\:PLC\-02 | CRITICAL | Unauthenticated write channel on PLC\-02 \(PLC\) | PLC\-02 |
| P\-CONF\-002\:GW\-01 | HIGH | Pre\-authentication session establishment on GW\-01 | GW\-01 |
| P\-CONF\-003\:EWS\-01 | HIGH | Weak credential posture on EWS\-01 | EWS\-01 |
| P\-CONF\-003\:HIST\-01 | HIGH | Weak credential posture on HIST\-01 | HIST\-01 |
| P\-CONF\-004\:PLC\-02 | MEDIUM | End\-of\-life firmware on PLC\-02 | PLC\-02 |
| P\-CONF\-005\:PLC\-02 | HIGH | Remote logic download permitted on PLC\-02 | PLC\-02 |
| P\-CONF\-006\:HMI\-01 | HIGH | Operator view can be decoupled from process on HMI\-01 | HMI\-01 |
| P\-NET\-003 | LOW | IT\-to\-OT connectivity brokered through the DMZ \(verify allowlists\) | EWS\-01, GW\-01, HIST\-01, PLC\-01... |
| P\-NET\-002 | CRITICAL | Safety Instrumented System is reachable across zones | EWS\-01, GW\-01, HIST\-01, PLC\-01... |
| P\-MON\-001\:Z\-OT | MEDIUM | Zone Z\-OT \(OT\) has no monitoring coverage | HMI\-01, PLC\-01, PLC\-02 |
| P\-MON\-001\:Z\-SAFETY | MEDIUM | Zone Z\-SAFETY \(SAFETY\) has no monitoring coverage | SIS\-01 |
| VULN\:VUL\-EWS\-ENG\-SESSION | HIGH | VUL\-EWS\-ENG\-SESSION\: Engineering session path from IT posture toward controllers | EWS\-01, PLC\-01, PLC\-02 |
| VULN\:VUL\-EWS\-LEGACY\-OS | HIGH | VUL\-EWS\-LEGACY\-OS\: Engineering workstation runs a legacy OS with remote access exposed | EWS\-01, PLC\-01, PLC\-02 |
| VULN\:VUL\-LEGACY\-OS\-EXPOSED | MEDIUM | VUL\-LEGACY\-OS\-EXPOSED\: Legacy OS host with reachable services | EWS\-01 |
| VULN\:VUL\-OPCDA\-DCOM | MEDIUM | VUL\-OPCDA\-DCOM\: Legacy OPC DA rides on DCOM with brittle access control | HIST\-01, GW\-01, HMI\-01 |
| VULN\:VUL\-S7COMM\-PREAUTH | HIGH | VUL\-S7COMM\-PREAUTH\: S7comm enables session setup before authentication | GW\-01 |

### P\-CONF\-001\:PLC\-01 - Unauthenticated write channel on PLC\-01 \(PLC\)

**Severity**: CRITICAL  

Simulated asset Chlorination PLC \(OpenPLC\) \(PLC\) accepts write\/command operations without authentication over modbus\-tcp\. The asset is reachable from IT\/DMZ zones, exposing a cross\-boundary control path\.

**Evidence (model state):**

- ` attributes.unauthenticated_write=true on PLC-01 `
- ` services: modbus-tcp/502 auth=none (listens); modbus-tcp/502 auth=none (connects) `
- ` reachable_from_IT_DMZ=True `
- ` corroborated by VUL-MODBUS-NOAUTH (protocol): Modbus/TCP has no native authentication `

**ATT&CK for ICS mapping**: [T0835](https://attack.mitre.org/techniques/T0835/), [T1692](https://attack.mitre.org/techniques/T1692/)

**Standards**: IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\); IEC 62443\-3\-3 SR 5\.1 \(network segmentation\)

**Recommendation**: Enable authentication on the write\/command channel and remove cross\-zone reachability \(gateway with strict allowlisting\)\.

**Detection**: Log all write commands with source identity \(protocol\-aware logging\); alert on non\-operator sources\.

### P\-CONF\-001\:PLC\-02 - Unauthenticated write channel on PLC\-02 \(PLC\)

**Severity**: CRITICAL  

Simulated asset Filtration PLC \(OpenPLC\) \(PLC\) accepts write\/command operations without authentication over modbus\-tcp\. The asset is reachable from IT\/DMZ zones, exposing a cross\-boundary control path\.

**Evidence (model state):**

- ` attributes.unauthenticated_write=true on PLC-02 `
- ` services: modbus-tcp/502 auth=none (listens) `
- ` reachable_from_IT_DMZ=True `
- ` corroborated by VUL-MODBUS-NOAUTH (protocol): Modbus/TCP has no native authentication `

**ATT&CK for ICS mapping**: [T0835](https://attack.mitre.org/techniques/T0835/), [T1692](https://attack.mitre.org/techniques/T1692/)

**Standards**: IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\); IEC 62443\-3\-3 SR 5\.1 \(network segmentation\)

**Recommendation**: Enable authentication on the write\/command channel and remove cross\-zone reachability \(gateway with strict allowlisting\)\.

**Detection**: Log all write commands with source identity \(protocol\-aware logging\); alert on non\-operator sources\.

### P\-CONF\-002\:GW\-01 - Pre\-authentication session establishment on GW\-01

**Severity**: HIGH  

Simulated asset OT Protocol Gateway \(GATEWAY\) allows session establishment before authentication on modbus\-tcp, s7comm, opc\-da, widening the pre\-auth attack surface of an engineering\/telemetry channel\.

**Evidence (model state):**

- ` attributes.preauth_session=true on GW-01 `
- ` services: s7comm/102 auth=none (listens); opc-da/135 auth=none (listens); modbus-tcp/502 auth=none (connects) `

**ATT&CK for ICS mapping**: [T0866](https://attack.mitre.org/techniques/T0866/), [T0858](https://attack.mitre.org/techniques/T0858/)

**Standards**: IEC 62443\-3\-3 SR 1\.2 \(software process and device identification\)

**Recommendation**: Require authentication before any protocol session work; restrict who can open engineering sessions at the network layer\.

**Detection**: Alert on session setup bursts against engineering\/telemetry ports\.

### P\-CONF\-003\:EWS\-01 - Weak credential posture on EWS\-01

**Severity**: HIGH  

Simulated asset Engineering Workstation \(ENGINEERING\_STATION\)\: hardcoded credentials embedded\. Asset is reachable from IT\/DMZ, making valid\-account abuse trivial\.

**Evidence (model state):**

- ` credential flags on EWS-01: ['hardcoded credentials embedded'] `
- ` corroborated by VUL-DEFAULT-CREDS (configuration): Vendor default or hardcoded credentials `

**ATT&CK for ICS mapping**: [T0859](https://attack.mitre.org/techniques/T0859/)

**Standards**: IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\)

**Recommendation**: Rotate defaults at commissioning; enforce unique per\-user OT accounts\.

**Detection**: Alert on logins using vendor defaults or shared accounts\.

### P\-CONF\-003\:HIST\-01 - Weak credential posture on HIST\-01

**Severity**: HIGH  

Simulated asset Process Historian \(DMZ replica\) \(HISTORIAN\)\: vendor default credentials active\. Asset is reachable from IT\/DMZ, making valid\-account abuse trivial\.

**Evidence (model state):**

- ` credential flags on HIST-01: ['vendor default credentials active'] `
- ` corroborated by VUL-DEFAULT-CREDS (configuration): Vendor default or hardcoded credentials `

**ATT&CK for ICS mapping**: [T0859](https://attack.mitre.org/techniques/T0859/)

**Standards**: IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\)

**Recommendation**: Rotate defaults at commissioning; enforce unique per\-user OT accounts\.

**Detection**: Alert on logins using vendor defaults or shared accounts\.

### P\-CONF\-004\:PLC\-02 - End\-of\-life firmware on PLC\-02

**Severity**: MEDIUM  

Simulated asset Filtration PLC \(OpenPLC\) \(PLC, firmware 1\.9\) is past vendor support\: vulnerabilities are unpatchable and security features are frozen\.

**Evidence (model state):**

- ` attributes.firmware_eol=true on PLC-02 `
- ` firmware=1.9 `
- ` corroborated by VUL-FIRMWARE-EOL (lifecycle): End-of-life / unsupported firmware `

**ATT&CK for ICS mapping**: [T0866](https://attack.mitre.org/techniques/T0866/)

**Standards**: IEC 62443\-3\-3 SR 5\.1 \(network segmentation\)

**Recommendation**: Replace or strictly isolate EOL devices; document compensating controls\.

**Detection**: Inventory exposure of services on EOL devices\.

### P\-CONF\-005\:PLC\-02 - Remote logic download permitted on PLC\-02

**Severity**: HIGH  

Simulated asset Filtration PLC \(OpenPLC\) \(PLC\) accepts remote program\/logic downloads\. Without authentication and integrity verification this equals remote control of controller behavior \(T0889\/T0821\)\.

**Evidence (model state):**

- ` attributes.accepts_remote_logic_download=true on PLC-02 `
- ` services: modbus-tcp/502 auth=none (listens) `

**ATT&CK for ICS mapping**: [T0889](https://attack.mitre.org/techniques/T0889/), [T0821](https://attack.mitre.org/techniques/T0821/)

**Standards**: IEC 62443\-3\-3 SR 3\.4 \(software and information integrity\); IEC 62443\-3\-3 SR 1\.1 \(authentication\)

**Recommendation**: Require authenticated engineering sessions and logic integrity checks; restrict download rights to designated hosts\.

**Detection**: Alert on any logic\/task download event \(program\-change audit\); baseline them\.

### P\-CONF\-006\:HMI\-01 - Operator view can be decoupled from process on HMI\-01

**Severity**: HIGH  

Simulated HMI Operator HMI can display values decoupled from process reality \(Stuxnet\-class Loss of View pattern\)\. Zone has no monitoring coverage, so mediation would go unnoticed\.

**Evidence (model state):**

- ` attributes.spoofable_display_values=true on HMI-01 `

**ATT&CK for ICS mapping**: [T0832](https://attack.mitre.org/techniques/T0832/)

**Standards**: IEC 62443\-3\-3 SR 3\.1 \(communication integrity\)

**Recommendation**: Cross\-validate operator view against independent instrumentation \(process\-anomaly monitoring\); protect operator channels with integrity controls\.

**Detection**: Only independent process cross\-validation reliably sees view decoupling; network IDS does not\.

### P\-NET\-003 - IT\-to\-OT connectivity brokered through the DMZ \(verify allowlists\)

**Severity**: LOW  

4 allowed path\(s\) connect enterprise IT assets to process controllers through a DMZ broker\. A DMZ\-transited design is the correct pattern; the residual risk is the broker's rule set\. Verify that only sanctioned flows \(specific hosts, protocols, ports\) are permitted and that the DMZ broker is not itself a pivot \(no dual\-homed shortcuts\)\.

**Evidence (model state):**

- ` EWS-01 -> GW-01 -> PLC-01 (zone traversal: IT -> DMZ -> OT) `
- ` EWS-01 -> GW-01 -> PLC-02 (zone traversal: IT -> DMZ -> OT) `
- ` EWS-01 -> HIST-01 -> GW-01 -> PLC-01 (zone traversal: IT -> DMZ -> DMZ -> OT) `
- ` EWS-01 -> HIST-01 -> GW-01 -> PLC-02 (zone traversal: IT -> DMZ -> DMZ -> OT) `

**ATT&CK for ICS mapping**: [T0886](https://attack.mitre.org/techniques/T0886/)

**Standards**: IEC 62443\-3\-3 SR 5\.2 \(zone boundary protection\); IEC 62443\-3\-3 SR 6\.1 \(audit log accessibility\)

**Recommendation**: Review DMZ broker allowlists against a documented flow matrix; log and baseline every brokered session; alert on new IT\-to\-OT pairs\.

**Detection**: Brokered sessions must be logged at the DMZ boundary\.

### P\-NET\-002 - Safety Instrumented System is reachable across zones

**Severity**: CRITICAL  

SAFETY zone assets are reachable from other zones over allowed connections\. This is the TRITON\-class posture\: the highest\-consequence exposure in OT \(Loss of Safety\)\. It must be eliminated regardless of other controls\.

**Evidence (model state):**

- ` EWS-01 -> GW-01 -> PLC-01 -> SIS-01 (zone traversal: IT -> DMZ -> OT -> SAFETY) `
- ` EWS-01 -> HIST-01 -> GW-01 -> PLC-01 -> SIS-01 (zone traversal: IT -> DMZ -> DMZ -> OT -> SAFETY) `
- ` GW-01 -> PLC-01 -> SIS-01 (zone traversal: DMZ -> OT -> SAFETY) `
- ` HIST-01 -> EWS-01 -> GW-01 -> PLC-01 -> SIS-01 (zone traversal: DMZ -> IT -> DMZ -> OT -> SAFETY) `
- ` HIST-01 -> GW-01 -> PLC-01 -> SIS-01 (zone traversal: DMZ -> DMZ -> OT -> SAFETY) `

**ATT&CK for ICS mapping**: [T0837](https://attack.mitre.org/techniques/T0837/), [T0880](https://attack.mitre.org/techniques/T0880/)

**Standards**: IEC 62443\-3\-3 SR 5\.1 \(network segmentation\); IEC 62443\-3\-3 SR 5\.2 \(zone boundary protection\)

**Recommendation**: Physically\/logically isolate the SIS\: no routed path from IT\/DMZ\/OT; engineering access only from a dedicated SIS engineering zone\.

**Detection**: Any traffic toward safety controllers not from SIS engineering = incident\.

### P\-MON\-001\:Z\-OT - Zone Z\-OT \(OT\) has no monitoring coverage

**Severity**: MEDIUM  

Zone Z\-OT declares none of the sensor classes the engine models\. Simulated techniques in this zone will report detection gaps\: e\.g\. a PLC logic download is only visible to program\-change audit or OT\-aware protocol logging, and a spoofed operator view is only visible to independent process instrumentation\.

**Evidence (model state):**

- ` zone Z-OT (OT): monitoring = network_ids=False, protocol_logging=False, program_change_audit=False, process_anomaly=False, sis_monitoring=False `

**Standards**: IEC 62443\-2\-1 \(security monitoring practices\); IEC 62443\-3\-3 SR 6\.1 \(audit log accessibility\)

**Recommendation**: Deploy OT\-aware sensors for this zone\: at minimum protocol\-aware logging of write\/telecontrol operations plus program\-change audit on controllers\.

**Detection**: This finding IS the purple\-team gap summary for the zone\.

### P\-MON\-001\:Z\-SAFETY - Zone Z\-SAFETY \(SAFETY\) has no monitoring coverage

**Severity**: MEDIUM  

Zone Z\-SAFETY declares none of the sensor classes the engine models\. Simulated techniques in this zone will report detection gaps\: e\.g\. a PLC logic download is only visible to program\-change audit or OT\-aware protocol logging, and a spoofed operator view is only visible to independent process instrumentation\.

**Evidence (model state):**

- ` zone Z-SAFETY (SAFETY): monitoring = network_ids=False, protocol_logging=False, program_change_audit=False, process_anomaly=False, sis_monitoring=False `

**Standards**: IEC 62443\-2\-1 \(security monitoring practices\); IEC 62443\-3\-3 SR 6\.1 \(audit log accessibility\)

**Recommendation**: Deploy OT\-aware sensors for this zone\: at minimum protocol\-aware logging of write\/telecontrol operations plus program\-change audit on controllers\.

**Detection**: This finding IS the purple\-team gap summary for the zone\.

### VULN\:VUL\-EWS\-ENG\-SESSION - VUL\-EWS\-ENG\-SESSION\: Engineering session path from IT posture toward controllers

**Severity**: HIGH  

The engineering station holds embedded\/default credentials and originates sessions toward the controller network\. Whoever controls the station \(or reads its configuration\) inherits a legitimate\-looking engineering session into OT\: logic download, tasking changes and mode changes all ride the same trusted path\. This entry models the posture only; it does not imply any exploitation step\. Break the equivalence\: unique credentials per station, and engineering egress allowlisted to named controllers\.

**Evidence (model state):**

- ` applicability matched on: EWS-01, PLC-01, PLC-02 `

**ATT&CK for ICS mapping**: [T0873](https://attack.mitre.org/techniques/T0873/), [T1694](https://attack.mitre.org/techniques/T1694/), [T0843](https://attack.mitre.org/techniques/T0843/), [T0889](https://attack.mitre.org/techniques/T0889/)

**Standards**: IEC 62443\-3\-3 SR 1\.1\: unique managed credentials per engineering asset\.; IEC 62443\-3\-3 SR 5\.2\: egress filtering \- station may reach only its controllers\.

**Recommendation**: IEC 62443\-3\-3 SR 1\.1\: unique managed credentials per engineering asset\. IEC 62443\-3\-3 SR 5\.2\: egress filtering \- station may reach only its controllers\.

### VULN\:VUL\-EWS\-LEGACY\-OS - VUL\-EWS\-LEGACY\-OS\: Engineering workstation runs a legacy OS with remote access exposed

**Severity**: HIGH  

The engineering workstation \(the bridge between IT and OT\) runs an unsupported operating system while accepting remote sessions\. This is a posture finding only\: the OS stack no longer receives fixes, so any foothold on the workstation can escalate locally and then step into the process network through the engineering tools the station legitimately holds\. Remediation is lifecycle management, not a patch\: retire or isolate\.

**Evidence (model state):**

- ` applicability matched on: EWS-01, PLC-01, PLC-02 `

**ATT&CK for ICS mapping**: [T0822](https://attack.mitre.org/techniques/T0822/), [T1701](https://attack.mitre.org/techniques/T1701/), [T0890](https://attack.mitre.org/techniques/T0890/), [T0873](https://attack.mitre.org/techniques/T0873/)

**Standards**: IEC 62443\-3\-3 SR 7\.4\: supported OS baseline for engineering assets\.; IEC 62443\-3\-3 SR 5\.2\: restrict remote access to the EWS to a jump host\.

**Recommendation**: IEC 62443\-3\-3 SR 7\.4\: supported OS baseline for engineering assets\. IEC 62443\-3\-3 SR 5\.2\: restrict remote access to the EWS to a jump host\.

### VULN\:VUL\-LEGACY\-OS\-EXPOSED - VUL\-LEGACY\-OS\-EXPOSED\: Legacy OS host with reachable services

**Severity**: MEDIUM  

A modeled host declares an unsupported operating system and is reachable from other zones\. Unsupported OS stacks accumulate unpatchable weaknesses, so every reachable service on such a host widens the initial\-access and privilege\-escalation surface of the twin\. This is a lifecycle posture finding\: inventory, compensate or retire the platform\.

**Evidence (model state):**

- ` applicability matched on: EWS-01 `

**ATT&CK for ICS mapping**: [T0866](https://attack.mitre.org/techniques/T0866/), [T0890](https://attack.mitre.org/techniques/T0890/), [T0881](https://attack.mitre.org/techniques/T0881/)

**Standards**: IEC 62443\-3\-3 SR 7\.4\: platform lifecycle \- replace or compensate legacy OS\.; IEC 62443\-3\-3 SR 5\.1\: keep legacy hosts off cross\-zone paths\.

**Recommendation**: IEC 62443\-3\-3 SR 7\.4\: platform lifecycle \- replace or compensate legacy OS\. IEC 62443\-3\-3 SR 5\.1\: keep legacy hosts off cross\-zone paths\.

### VULN\:VUL\-OPCDA\-DCOM - VUL\-OPCDA\-DCOM\: Legacy OPC DA rides on DCOM with brittle access control

**Severity**: MEDIUM  

Classic OPC DA depends on DCOM\/RPC with complex, frequently misconfigured permissions, and typically runs on legacy Windows\. It is a common pivot and discovery path between IT and OT \(Havex used OPC for mapping\)\.

**Evidence (model state):**

- ` applicability matched on: HIST-01, GW-01, HMI-01 `

**ATT&CK for ICS mapping**: [T0882](https://attack.mitre.org/techniques/T0882/), [T0886](https://attack.mitre.org/techniques/T0886/)

**Standards**: IEC 62443\-3\-3 SR 5\.1\: confine OPC DA to the DMZ\/OT boundary brokers\.

**Recommendation**: Prefer OPC UA \(TLS \+ auth\); harden DCOM rights where DA is mandatory\. IEC 62443\-3\-3 SR 5\.1\: confine OPC DA to the DMZ\/OT boundary brokers\.

### VULN\:VUL\-S7COMM\-PREAUTH - VUL\-S7COMM\-PREAUTH\: S7comm enables session setup before authentication

**Severity**: HIGH  

S7comm \(TCP 102\) establishes working sessions before credential exchange, allowing enumeration and some operations pre\-auth\. Where engineering access is unrestricted this becomes a direct manipulation path\.

**Evidence (model state):**

- ` applicability matched on: GW-01 `

**ATT&CK for ICS mapping**: [T0858](https://attack.mitre.org/techniques/T0858/), [T0889](https://attack.mitre.org/techniques/T0889/), [T0866](https://attack.mitre.org/techniques/T0866/)

**Standards**: IEC 62443\-3\-3 SR 1\.1\/SR 1\.2\: restrict and authenticate engineering access\.

**Recommendation**: IEC 62443\-3\-3 SR 1\.1\/SR 1\.2\: restrict and authenticate engineering access\. Use Siemens security features \(e\.g\. protection levels, newer firmware auth\)\.

### Deduplicated vulnerabilities

The following catalog vulnerabilities matched the same symptom as a probe finding and were MERGED into it instead of being reported twice:

- ` VUL-DEFAULT-CREDS ` merged into P\-CONF\-003\:EWS\-01, P\-CONF\-003\:HIST\-01 (assets: EWS\-01, HIST\-01) - same symptom already reported by probe P\-CONF\-003; merged instead of duplicated
- ` VUL-FIRMWARE-EOL ` merged into P\-CONF\-004\:PLC\-02 (assets: PLC\-02) - same symptom already reported by probe P\-CONF\-004; merged instead of duplicated
- ` VUL-MODBUS-NOAUTH ` merged into P\-CONF\-001\:PLC\-01, P\-CONF\-001\:PLC\-02 (assets: GW\-01, HMI\-01, PLC\-01, PLC\-02, SIS\-01) - same symptom already reported by probe P\-CONF\-001; merged instead of duplicated

## 5. Protocol posture (catalog)

### Modbus\/TCP (modbus\-tcp) - assets: GW\-01, HMI\-01, PLC\-01, PLC\-02, SIS\-01

- **PW\-MODBUS\-UNAUTH\-WRITE** on PLC\-01, PLC\-02: enables T0835, T0836, T1692 - This warning requires both a service modeled with auth=none and an explicit endpoint\-model declaration attributes\.unauthenticated\_write\: true\. It represents a modeled unauthenticated write capability; it is not inferred from the classic Modbus\/TCP profile, port 502, or service\_auth=none alone\. It is not an observed host fact unless independent evidence supplies that fact\. Function\-code definitions do not prove that a particular endpoint supports or accepts writes\.
- **PW\-MODBUS\-REACHABLE\-ACROSS\-TRUST** on PLC\-01, PLC\-02: enables T0827, T0879, T0806, T0848 - This warning additionally requires a modeled topology path from an IT or DMZ zone to the explicitly modeled unauthenticated\-write endpoint\. The path is model\-derived, not an observation that every client can connect\. Gateway policy, firewalls\/ACLs, segmentation, and endpoint IP allowlists may constrain effective reachability; their presence or absence is unknown unless separately modeled or evidenced\. Technique mappings are candidates, not proof of endpoint behavior or impact\.

### S7comm (s7comm) - assets: GW\-01

- **PW\-S7\-UNAUTH\-ENGINEERING** on GW\-01: enables T0845, T0858, T0836 - Unauthenticated S7comm exposes program reads, operating\-mode changes and parameter writes to any reachable client\.
- **PW\-S7\-REACHABLE\-ACROSS\-TRUST** on GW\-01: enables T0843, T0889, T0827 - Engineering\-capable protocol reachable across a trust boundary enables program download\/modify and ultimately loss of control\.

## 6. Attack paths (modeled)

### IT to OT - via DMZ broker (verify allowlists, not a missing-DMZ finding)

- IT -> OT: EWS\-01 -> GW\-01 -> PLC\-01
- IT -> OT: EWS\-01 -> GW\-01 -> PLC\-02
- IT -> OT: EWS\-01 -> HIST\-01 -> GW\-01 -> PLC\-01
- IT -> OT: EWS\-01 -> HIST\-01 -> GW\-01 -> PLC\-02

### Into SAFETY zone (critical)

- IT -> SAFETY: EWS\-01 -> GW\-01 -> PLC\-01 -> SIS\-01
- IT -> SAFETY: EWS\-01 -> HIST\-01 -> GW\-01 -> PLC\-01 -> SIS\-01
- DMZ -> SAFETY: GW\-01 -> PLC\-01 -> SIS\-01
- DMZ -> SAFETY: HIST\-01 -> EWS\-01 -> GW\-01 -> PLC\-01 -> SIS\-01
- DMZ -> SAFETY: HIST\-01 -> GW\-01 -> PLC\-01 -> SIS\-01

## 7. Attack chains (entry -> movement -> impact)

### EWS\-01 \-&gt; PLC\-01 \[T0831\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0831 on PLC\-01 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0831 on PLC\-01 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0882

### EWS\-01 \-&gt; PLC\-01 \[T0835\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0835 on PLC\-01 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0835 on PLC\-01 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0882

### EWS\-01 \-&gt; PLC\-01 \[T0836\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0836 on PLC\-01 (Loss of Control, Loss of Safety)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0836 on PLC\-01 \(Loss of Control, Loss of Safety\)
  - movement techniques matched en route\: T1692, T0882

### EWS\-01 \-&gt; PLC\-02 \[T0831\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0831 on PLC\-02 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0831 on PLC\-02 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

### EWS\-01 \-&gt; PLC\-02 \[T0835\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0835 on PLC\-02 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0835 on PLC\-02 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

### EWS\-01 \-&gt; PLC\-02 \[T0836\: Loss of Control\]

- **Entry**: T0859 on EWS\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0836 on PLC\-02 (Loss of Control, Loss of Safety)
- **Evidence (modeled)**:
  - entry T0859 on EWS\-01 \(codesys\/1200 auth=password \(connects\); rdp\/3389 auth=password \(listens\); sql\/1433 auth=password \(connects\)\)
  - path over allowed connections\: EWS\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0836 on PLC\-02 \(Loss of Control, Loss of Safety\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

### HIST\-01 \-&gt; PLC\-01 \[T0831\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0831 on PLC\-01 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0831 on PLC\-01 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0882

### HIST\-01 \-&gt; PLC\-01 \[T0835\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0835 on PLC\-01 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0835 on PLC\-01 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0882

### HIST\-01 \-&gt; PLC\-01 \[T0836\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0882
- **Impact**: T0836 on PLC\-01 (Loss of Control, Loss of Safety)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-01
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-01 \[OT\] reachable at 10\.3\.30\.61\:502
  - impact T0836 on PLC\-01 \(Loss of Control, Loss of Safety\)
  - movement techniques matched en route\: T1692, T0882

### HIST\-01 \-&gt; PLC\-02 \[T0831\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0831 on PLC\-02 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0831 on PLC\-02 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

### HIST\-01 \-&gt; PLC\-02 \[T0835\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0835 on PLC\-02 (Loss of Control, Damage to Property and Environment)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0835 on PLC\-02 \(Loss of Control, Damage to Property and Environment\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

### HIST\-01 \-&gt; PLC\-02 \[T0836\: Loss of Control\]

- **Entry**: T0859 on HIST\-01
- **Movement en route**: T1692, T0843, T0889, T0882
- **Impact**: T0836 on PLC\-02 (Loss of Control, Loss of Safety)
- **Evidence (modeled)**:
  - entry T0859 on HIST\-01 \(sql\/1433 auth=password \(listens\); opc\-da\/135 auth=none \(connects\)\)
  - path over allowed connections\: HIST\-01 \-&gt; GW\-01 \-&gt; PLC\-02
  - hop GW\-01 \[DMZ\] reachable at 10\.2\.20\.40\:102
  - hop PLC\-02 \[OT\] reachable at 10\.3\.30\.62\:502
  - impact T0836 on PLC\-02 \(Loss of Control, Loss of Safety\)
  - movement techniques matched en route\: T1692, T0843, T0889, T0882

## 8. Simulated techniques (state effects on the twin model)

### T0859 - Valid Accounts (Persistence, Lateral Movement)

- **Matched assets**: HIST\-01, EWS\-01
- **Impact categories**: Loss of View, Loss of Control
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` HIST-01.attacker_sessions: 0 -> 1 [establish_session] `
- ` EWS-01.attacker_sessions: 0 -> 1 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach HIST\-01 \(HISTORIAN\) at 10\.2\.20\.30\:1433 over sql \(auth=password\) via EWS\-01 \(sql\:1433\) \- no traffic generated\.
1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T0859\: HIST\-01\.attacker\_sessions\: 0 \-&gt; 1 \[establish\_session\]
1. \(model\) T0859\: EWS\-01\.attacker\_sessions\: 0 \-&gt; 1 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| HIST\-01 | Z\-DMZ | NO (gap) | network\_ids, protocol\_logging | protocol\_logging | network\_ids |
| EWS\-01 | Z\-ENT | NO (gap) | network\_ids, protocol\_logging | network\_ids | protocol\_logging |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: unique, managed credentials; no defaults\.
- Central credential lifecycle management for OT accounts\.

**References**: [link](https://attack.mitre.org/techniques/T0859/)

### T1694 - Insecure Credentials (Persistence, Lateral Movement)

- **Matched assets**: HIST\-01, EWS\-01
- **Impact categories**: n/a
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` HIST-01.attacker_sessions: 1 -> 2 [establish_session] `
- ` EWS-01.attacker_sessions: 1 -> 2 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach HIST\-01 \(HISTORIAN\) at 10\.2\.20\.30\:1433 over sql \(auth=password\) via EWS\-01 \(sql\:1433\) \- no traffic generated\.
1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T1694\: HIST\-01\.attacker\_sessions\: 1 \-&gt; 2 \[establish\_session\]
1. \(model\) T1694\: EWS\-01\.attacker\_sessions\: 1 \-&gt; 2 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| HIST\-01 | Z\-DMZ | NO (gap) | network\_ids, protocol\_logging | protocol\_logging | network\_ids |
| EWS\-01 | Z\-ENT | NO (gap) | network\_ids, protocol\_logging | network\_ids | protocol\_logging |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: unique, managed credentials\.
- IEC 62443\-3\-3 SR 7\.6\: network\/security configuration management\.

**References**: [link](https://attack.mitre.org/techniques/T1694/)

### T0886 - Remote Services (Initial Access, Lateral Movement)

- **Matched assets**: EWS\-01, HIST\-01, GW\-01
- **Impact categories**: Loss of View
- **Detection**: 3 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` EWS-01.attacker_sessions: 2 -> 3 [establish_session] `
- ` HIST-01.attacker_sessions: 2 -> 3 [establish_session] `
- ` GW-01.attacker_sessions: 0 -> 1 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) Reach HIST\-01 \(HISTORIAN\) at 10\.2\.20\.30\:1433 over sql \(auth=password\) via EWS\-01 \(sql\:1433\) \- no traffic generated\.
1. \(model\) Reach GW\-01 \(GATEWAY\) at 10\.2\.20\.40\:102 over s7comm \(auth=none\) via HIST\-01 \(opc\-da\:135\) \- no traffic generated\.
1. \(model\) T0886\: EWS\-01\.attacker\_sessions\: 2 \-&gt; 3 \[establish\_session\]
1. \(model\) T0886\: HIST\-01\.attacker\_sessions\: 2 \-&gt; 3 \[establish\_session\]
1. \(model\) T0886\: GW\-01\.attacker\_sessions\: 0 \-&gt; 1 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| EWS\-01 | Z\-ENT | NO (gap) | network\_ids, protocol\_logging | network\_ids | protocol\_logging |
| HIST\-01 | Z\-DMZ | NO (gap) | network\_ids, protocol\_logging | protocol\_logging | network\_ids |
| GW\-01 | Z\-DMZ | NO (gap) | network\_ids, protocol\_logging | protocol\_logging | network\_ids |

**Mitigations:**

- IEC 62443\-3\-3 SR 5\.1\/SR 5\.2\: control inter\-zone remote access\.
- IEC 62443\-3\-3 SR 1\.1\: authenticate all remote services\.

**References**: [link](https://attack.mitre.org/techniques/T0886/)

### T0866 - Exploitation of Remote Services (Initial Access, Lateral Movement)

- **Matched assets**: PLC\-02, GW\-01
- **Impact categories**: Loss of Control
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-02.attacker_sessions: 0 -> 1 [establish_session] `
- ` GW-01.attacker_sessions: 1 -> 2 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach GW\-01 \(GATEWAY\) at 10\.2\.20\.40\:102 over s7comm \(auth=none\) via HIST\-01 \(opc\-da\:135\) \- no traffic generated\.
1. \(model\) T0866\: PLC\-02\.attacker\_sessions\: 0 \-&gt; 1 \[establish\_session\]
1. \(model\) T0866\: GW\-01\.attacker\_sessions\: 1 \-&gt; 2 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-02 | Z\-OT | NO (gap) | network\_ids | none | network\_ids |
| GW\-01 | Z\-DMZ | NO (gap) | network\_ids | none | network\_ids |

**Mitigations:**

- IEC 62443\-3\-3 SR 5\.1\: segmentation \- keep these services unreachable from IT\.
- Patch\/EOL lifecycle program \(see vuln catalog\)\.

**References**: [link](https://attack.mitre.org/techniques/T0866/)

### T0832 - Manipulation of View (Impact)

- **Matched assets**: HMI\-01
- **Impact categories**: Loss of View
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` HMI-01.view_coupled: True -> False [decouple_view] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach HMI\-01 \(HMI\) at 10\.3\.30\.50\:135 over opc\-da \(auth=none\) via modeled connections \- no traffic generated\.
1. \(model\) T0832\: HMI\-01\.view\_coupled\: True \-&gt; False \[decouple\_view\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| HMI\-01 | Z\-OT | NO (gap) | process\_anomaly | none | process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 3\.1\: communication integrity for operator channels\.
- Independent process instrumentation cross\-checked against operator view\.

**References**: [link](https://attack.mitre.org/techniques/T0832/)

### T0835 - Manipulate I\/O Image (Inhibit Response Function)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Loss of Control, Damage to Property and Environment
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.io.register_40001: 0 -> 65535 [write_value] `
- ` PLC-02.io.register_40001: 0 -> 65535 [write_value] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0835\: PLC\-01\.io\.register\_40001\: 0 \-&gt; 65535 \[write\_value\]
1. \(model\) T0835\: PLC\-02\.io\.register\_40001\: 0 \-&gt; 65535 \[write\_value\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate write channels\.
- IEC 62443\-3\-3 SR 5\.1\: restrict reachability of field protocols\.

**References**: [link](https://attack.mitre.org/techniques/T0835/)

### T1692 - Unauthorized Message (Evasion, Impair Process Control)

- **Matched assets**: GW\-01, PLC\-01, PLC\-02
- **Impact categories**: n/a
- **Detection**: 2 gap(s) / 1 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.collected: 0 -> 1 [collect_data] `
- ` PLC-02.collected: 0 -> 1 [collect_data] `

**Effects not applicable (disclosed, not hidden):**

- GW\-01\: op 'collect\_data' not applicable to GATEWAY

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach GW\-01 \(GATEWAY\) at 10\.2\.20\.40\:102 over s7comm \(auth=none\) via HIST\-01 \(opc\-da\:135\) \- no traffic generated\.
1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T1692\: PLC\-01\.collected\: 0 \-&gt; 1 \[collect\_data\]
1. \(model\) T1692\: PLC\-02\.collected\: 0 \-&gt; 1 \[collect\_data\]
1. \(model\) Not applied \- GW\-01\: op 'collect\_data' not applicable to GATEWAY
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| GW\-01 | Z\-DMZ | YES | protocol\_logging | protocol\_logging | - |
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging | none | protocol\_logging |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging | none | protocol\_logging |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate command origins\.
- IEC 62443\-3\-3 SR 5\.1\: field protocols reachable from OT zones only\.

**References**: [link](https://attack.mitre.org/techniques/T1692/)

### T0836 - Modify Parameter (Impair Process Control)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Loss of Control, Loss of Safety
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.param.setpoint: 50.0 -> 9.5 [modify_parameter] `
- ` PLC-02.param.setpoint: 50.0 -> 9.5 [modify_parameter] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0836\: PLC\-01\.param\.setpoint\: 50\.0 \-&gt; 9\.5 \[modify\_parameter\]
1. \(model\) T0836\: PLC\-02\.param\.setpoint\: 50\.0 \-&gt; 9\.5 \[modify\_parameter\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate write access\.
- IEC 62443\-3\-3 SR 3\.4\: integrity\-protect parameter blocks\.

**References**: [link](https://attack.mitre.org/techniques/T0836/)

### T0831 - Manipulation of Control (Impact)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Loss of Control, Damage to Property and Environment
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.io.register_40001: 65535 -> 1 [write_value] `
- ` PLC-02.io.register_40001: 65535 -> 1 [write_value] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0831\: PLC\-01\.io\.register\_40001\: 65535 \-&gt; 1 \[write\_value\]
1. \(model\) T0831\: PLC\-02\.io\.register\_40001\: 65535 \-&gt; 1 \[write\_value\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate telecontrol commands\.
- IEC 62443\-3\-3 SR 5\.1\: restrict telecontrol reachability\.

**References**: [link](https://attack.mitre.org/techniques/T0831/)

### T0816 - Device Restart\/Shutdown (Inhibit Response Function)

- **Matched assets**: PLC\-01, PLC\-02, GW\-01
- **Impact categories**: Loss of Control, Loss of Productivity and Revenue
- **Detection**: 3 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.mode: 'RUN' -> 'STOP' [restart_device] `
- ` PLC-02.mode: 'RUN' -> 'STOP' [restart_device] `
- ` GW-01.mode: 'RUN' -> 'STOP' [restart_device] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach GW\-01 \(GATEWAY\) at 10\.2\.20\.40\:102 over s7comm \(auth=none\) via HIST\-01 \(opc\-da\:135\) \- no traffic generated\.
1. \(model\) T0816\: PLC\-01\.mode\: 'RUN' \-&gt; 'STOP' \[restart\_device\]
1. \(model\) T0816\: PLC\-02\.mode\: 'RUN' \-&gt; 'STOP' \[restart\_device\]
1. \(model\) T0816\: GW\-01\.mode\: 'RUN' \-&gt; 'STOP' \[restart\_device\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| GW\-01 | Z\-DMZ | NO (gap) | protocol\_logging, process\_anomaly | protocol\_logging | process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate control commands\.
- IEC 62443\-3\-3 SR 5\.1\: restrict who can reach control protocols\.

**References**: [link](https://attack.mitre.org/techniques/T0816/)

### T0837 - Loss of Protection (Impact)

- **Matched assets**: SIS\-01
- **Impact categories**: Loss of Safety, Damage to Property and Environment
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` SIS-01.safety_inhibited: False -> True [inhibit_safety] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach SIS\-01 \(SIS\) at 10\.4\.40\.70\:502 over modbus\-tcp \(auth=none\) via PLC\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0837\: SIS\-01\.safety\_inhibited\: False \-&gt; True \[inhibit\_safety\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| SIS\-01 | Z\-SAFETY | NO (gap) | sis\_monitoring, process\_anomaly | none | sis\_monitoring, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 5\.1\/SR 5\.2\: strict zone separation for SAFETY \(no reachability\)\.
- IEC 62443\-3\-3 SR 1\.1\: authenticated, authorized engineering only\.

**References**: [link](https://attack.mitre.org/techniques/T0837/)

### T0880 - Loss of Safety (Impact)

- **Matched assets**: SIS\-01
- **Impact categories**: Loss of Safety, Damage to Property and Environment
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` SIS-01.safety_inhibited: unchanged (already True) [inhibit_safety] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach SIS\-01 \(SIS\) at 10\.4\.40\.70\:502 over modbus\-tcp \(auth=none\) via PLC\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0880\: SIS\-01\.safety\_inhibited\: unchanged \(already True\) \[inhibit\_safety\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| SIS\-01 | Z\-SAFETY | NO (gap) | sis\_monitoring, program\_change\_audit | none | sis\_monitoring, program\_change\_audit |

**Mitigations:**

- IEC 62443\-3\-3 SR 5\.1\/SR 5\.2\: SAFETY zone separation and boundary protection\.
- IEC 62443\-3\-3 SR 1\.1\: authenticated, authorized engineering only\.

**References**: [link](https://attack.mitre.org/techniques/T0880/)

### T0873 - Project File Infection (Persistence)

- **Matched assets**: EWS\-01
- **Impact categories**: n/a
- **Detection**: 0 gap(s) / 1 covered

**State changes applied to the twin (reverted at run end):**

- ` EWS-01.attacker_sessions: 3 -> 4 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T0873\: EWS\-01\.attacker\_sessions\: 3 \-&gt; 4 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| EWS\-01 | Z\-ENT | YES | network\_ids | network\_ids | - |

**Mitigations:**

- IEC 62443\-3\-3 SR 3\.4\: integrity of engineering artifacts\.
- IEC 62443\-3\-3 SR 1\.1\: eliminate default\/hardcoded engineering credentials\.

**References**: [link](https://attack.mitre.org/techniques/T0873/)

### T0843 - Program Download (Lateral Movement)

- **Matched assets**: PLC\-02
- **Impact categories**: Loss of Control
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-02.logic_version: 'baseline' -> 'downloaded-{tid}' [alter_logic] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0843\: PLC\-02\.logic\_version\: 'baseline' \-&gt; 'downloaded\-\{tid\}' \[alter\_logic\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-02 | Z\-OT | NO (gap) | program\_change\_audit, protocol\_logging | none | program\_change\_audit, protocol\_logging |

**Mitigations:**

- IEC 62443\-3\-3 SR 3\.4\: protect program\/logic integrity\.
- IEC 62443\-3\-3 SR 1\.1\: authenticate engineering sessions\.

**References**: [link](https://attack.mitre.org/techniques/T0843/)

### T0889 - Modify Program (Persistence)

- **Matched assets**: PLC\-02
- **Impact categories**: Loss of Control
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-02.logic_version: 'downloaded-{tid}' -> 'modified-{tid}' [alter_logic] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0889\: PLC\-02\.logic\_version\: 'downloaded\-\{tid\}' \-&gt; 'modified\-\{tid\}' \[alter\_logic\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-02 | Z\-OT | NO (gap) | program\_change\_audit | none | program\_change\_audit |

**Mitigations:**

- IEC 62443\-3\-3 SR 3\.4\: program integrity verification\.
- IEC 62443\-3\-3 SR 1\.1\: authenticated engineering access\.

**References**: [link](https://attack.mitre.org/techniques/T0889/)

### T0822 - External Remote Services (Initial Access)

- **Matched assets**: EWS\-01
- **Impact categories**: n/a
- **Detection**: 0 gap(s) / 1 covered

**State changes applied to the twin (reverted at run end):**

- ` EWS-01.attacker_sessions: 4 -> 5 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T0822\: EWS\-01\.attacker\_sessions\: 4 \-&gt; 5 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| EWS\-01 | Z\-ENT | YES | network\_ids | network\_ids | - |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\/SR 1\.2\: identify and authenticate remote users\.
- IEC 62443\-3\-3 SR 5\.2\: zone boundary protection for remote access\.

**References**: [link](https://attack.mitre.org/techniques/T0822/)

### T1701 - Command and Scripting Interpreter (Execution)

- **Matched assets**: EWS\-01
- **Impact categories**: n/a
- **Detection**: 0 gap(s) / 1 covered

**State changes applied to the twin (reverted at run end):**

- ` EWS-01.attacker_sessions: 5 -> 6 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T1701\: EWS\-01\.attacker\_sessions\: 5 \-&gt; 6 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| EWS\-01 | Z\-ENT | YES | network\_ids | network\_ids | - |

**Mitigations:**

- IEC 62443\-3\-3 SR 7\.4\: supported OS baseline on engineering assets\.
- IEC 62443\-3\-3 SR 6\.2\: monitor execution behavior on OT\-adjacent hosts\.

**References**: [link](https://attack.mitre.org/techniques/T1701/)

### T0890 - Exploitation for Privilege Escalation (Privilege Escalation)

- **Matched assets**: EWS\-01
- **Impact categories**: n/a
- **Detection**: 0 gap(s) / 1 covered

**State changes applied to the twin (reverted at run end):**

- ` EWS-01.attacker_sessions: 6 -> 7 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach EWS\-01 \(ENGINEERING\_STATION\) at 10\.1\.10\.21\:1200 over codesys \(auth=password\) via modeled connections \- no traffic generated\.
1. \(model\) T0890\: EWS\-01\.attacker\_sessions\: 6 \-&gt; 7 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| EWS\-01 | Z\-ENT | YES | network\_ids | network\_ids | - |

**Mitigations:**

- IEC 62443\-3\-3 SR 7\.4\: keep systems on supported, patched releases\.
- IEC 62443\-3\-3 SR 1\.1\: least\-privilege accounts\.

**References**: [link](https://attack.mitre.org/techniques/T0890/)

### T0881 - Service Stop (Inhibit Response Function)

- **Matched assets**: HIST\-01
- **Impact categories**: Loss of View, Loss of Productivity and Revenue
- **Detection**: 1 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` HIST-01.available: True -> False [halt_device] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach HIST\-01 \(HISTORIAN\) at 10\.2\.20\.30\:1433 over sql \(auth=password\) via EWS\-01 \(sql\:1433\) \- no traffic generated\.
1. \(model\) T0881\: HIST\-01\.available\: True \-&gt; False \[halt\_device\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| HIST\-01 | Z\-DMZ | NO (gap) | network\_ids, protocol\_logging | protocol\_logging | network\_ids |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate service management\.
- IEC 62443\-3\-3 SR 7\.1\: protect against denial of service\.

**References**: [link](https://attack.mitre.org/techniques/T0881/)

### T0882 - Theft of Operational Information (Impact)

- **Matched assets**: HIST\-01, PLC\-01, PLC\-02
- **Impact categories**: n/a
- **Detection**: 3 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` HIST-01.collected: 0 -> 1 [collect_data] `
- ` PLC-01.collected: 1 -> 2 [collect_data] `
- ` PLC-02.collected: 1 -> 2 [collect_data] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach HIST\-01 \(HISTORIAN\) at 10\.2\.20\.30\:1433 over sql \(auth=password\) via EWS\-01 \(sql\:1433\) \- no traffic generated\.
1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0882\: HIST\-01\.collected\: 0 \-&gt; 1 \[collect\_data\]
1. \(model\) T0882\: PLC\-01\.collected\: 1 \-&gt; 2 \[collect\_data\]
1. \(model\) T0882\: PLC\-02\.collected\: 1 \-&gt; 2 \[collect\_data\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| HIST\-01 | Z\-DMZ | NO (gap) | protocol\_logging, network\_ids | protocol\_logging | network\_ids |
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, network\_ids | none | protocol\_logging, network\_ids |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, network\_ids | none | protocol\_logging, network\_ids |

**Mitigations:**

- IEC 62443\-3\-3 SR 4\.1\/SR 4\.2\: information confidentiality\.
- IEC 62443\-3\-3 SR 1\.1\: authenticate data readers\.

**References**: [link](https://attack.mitre.org/techniques/T0882/)

### T0827 - Loss of Control (Impact)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Loss of Control
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.control_enabled: True -> False [disable_control] `
- ` PLC-02.control_enabled: True -> False [disable_control] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0827\: PLC\-01\.control\_enabled\: True \-&gt; False \[disable\_control\]
1. \(model\) T0827\: PLC\-02\.control\_enabled\: True \-&gt; False \[disable\_control\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate command channels\.
- IEC 62443\-3\-3 SR 5\.1\: keep command channels unreachable from IT\/DMZ\.

**References**: [link](https://attack.mitre.org/techniques/T0827/)

### T0879 - Damage to Property (Impact)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Damage to Property and Environment, Loss of Productivity and Revenue
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.process_value: 50.0 -> 120.0 [overstress_process] `
- ` PLC-02.process_value: 50.0 -> 120.0 [overstress_process] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0879\: PLC\-01\.process\_value\: 50\.0 \-&gt; 120\.0 \[overstress\_process\]
1. \(model\) T0879\: PLC\-02\.process\_value\: 50\.0 \-&gt; 120\.0 \[overstress\_process\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | process\_anomaly | none | process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | process\_anomaly | none | process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\/SR 5\.1\: authenticated, segmented control channels\.
- Mechanical\/process safeguards independent of network defenses\.

**References**: [link](https://attack.mitre.org/techniques/T0879/)

### T0806 - Brute Force I\/O (Impair Process Control)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Damage to Property and Environment, Loss of Control
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.io.register_40001: 1 -> 65535 [write_value] `
- ` PLC-02.io.register_40001: 1 -> 65535 [write_value] `
- ` PLC-01.process_value: 120.0 -> 130.0 [overstress_process] `
- ` PLC-02.process_value: 120.0 -> 130.0 [overstress_process] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0806\: PLC\-01\.io\.register\_40001\: 1 \-&gt; 65535 \[write\_value\]
1. \(model\) T0806\: PLC\-02\.io\.register\_40001\: 1 \-&gt; 65535 \[write\_value\]
1. \(model\) T0806\: PLC\-01\.process\_value\: 120\.0 \-&gt; 130\.0 \[overstress\_process\]
1. \(model\) T0806\: PLC\-02\.process\_value\: 120\.0 \-&gt; 130\.0 \[overstress\_process\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, process\_anomaly | none | protocol\_logging, process\_anomaly |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate write channels\.
- IEC 62443\-3\-3 SR 7\.1\: protect controllers against resource\/traffic abuse\.

**References**: [link](https://attack.mitre.org/techniques/T0806/)

### T0848 - Rogue Master (Initial Access)

- **Matched assets**: PLC\-01, PLC\-02
- **Impact categories**: Loss of Control
- **Detection**: 2 gap(s) / 0 covered

**State changes applied to the twin (reverted at run end):**

- ` PLC-01.attacker_sessions: 0 -> 1 [establish_session] `
- ` PLC-02.attacker_sessions: 1 -> 2 [establish_session] `

**Simulated procedure (grounded in the twin's service catalog):**

1. \(model\) Reach PLC\-01 \(PLC\) at 10\.3\.30\.61\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) Reach PLC\-02 \(PLC\) at 10\.3\.30\.62\:502 over modbus\-tcp \(auth=none\) via GW\-01 \(modbus\-tcp\:502\) \- no traffic generated\.
1. \(model\) T0848\: PLC\-01\.attacker\_sessions\: 0 \-&gt; 1 \[establish\_session\]
1. \(model\) T0848\: PLC\-02\.attacker\_sessions\: 1 \-&gt; 2 \[establish\_session\]
1. \(model\) All state effects are reverted to baseline at run end; reversion is verified and audited\.

| Asset | Zone | Detected | Sensors needed | Present | Missing |
|---|---|---|---|---|---|
| PLC\-01 | Z\-OT | NO (gap) | protocol\_logging, network\_ids | none | protocol\_logging, network\_ids |
| PLC\-02 | Z\-OT | NO (gap) | protocol\_logging, network\_ids | none | protocol\_logging, network\_ids |

**Mitigations:**

- IEC 62443\-3\-3 SR 1\.1\: authenticate command origins where possible\.
- IEC 62443\-3\-3 SR 5\.1\: field networks accept masters from OT zones only\.

**References**: [link](https://attack.mitre.org/techniques/T0848/)

## 9. Malware pathology comparison

Susceptibility expresses whether the TWIN POSTURES match the tactical behaviors of each family (full = all behaviors would find purchase, partial = some). Conditions inside a behavior are evaluated as a conjunction **on the same asset** where declared (`all_asset`), so susceptibility is not inflated by spreading conditions across assets. This is not an indicator of infection.

| Profile | Year | Susceptibility | Behaviors satisfied | Impact categories |
|---|---|---|---|---|
| BlackEnergy (MP\-BLACKENERGY) | 2007 | **full** | 2/2 | Loss of Control, Loss of Productivity and Revenue, Damage to Property and Environment |
| COSMICENERGY (MP\-COSMICENERGY) | 2021 | **none** | 0/2 | Loss of Control, Loss of Productivity and Revenue, Loss of View |
| FrostyGoop (MP\-FROSTYGOOP) | 2024 | **full** | 2/2 | Loss of Control, Loss of Productivity and Revenue, Loss of View |
| Fuxnet (MP\-FUXNET) | 2023 | **partial** | 1/2 | Loss of Productivity and Revenue, Loss of View, Damage to Property and Environment |
| Havex (MP\-HAVEX) | 2014 | **full** | 2/2 | Loss of View |
| Industroyer \(CrashOverride\) (MP\-INDUSTROYER) | 2016 | **partial** | 1/2 | Loss of Control, Loss of Productivity and Revenue, Loss of View |
| Industroyer2 (MP\-INDUSTROYER2) | 2022 | **partial** | 1/2 | Loss of Control, Loss of Productivity and Revenue, Loss of View |
| PIPEDREAM \(INCONTROLLER\) (MP\-PIPEDREAM) | 2022 | **full** | 2/2 | Loss of Control, Loss of Productivity and Revenue |
| Stuxnet (MP\-STUXNET) | 2010 | **full** | 3/3 | Loss of Control, Loss of View, Damage to Property and Environment |
| TRITON \(Trisis\) (MP\-TRITON) | 2017 | **full** | 2/2 | Loss of Safety, Damage to Property and Environment |

### BlackEnergy (MP\-BLACKENERGY) - full susceptibility

**Target**: Windows systems and energy\-sector organizations, including Ukrainian power\-sector environments

Modular malware family associated with multiple campaigns\. MITRE ATT&amp;CK records BlackEnergy in campaign C0028; CISA documented BlackEnergy3 in the Ukrainian power\-sector incident\. Public reporting does not establish that BlackEnergy alone caused every observed outage, so attribution and impact must remain evidence\-qualified\.

- **BE\-CREDENTIAL\-COLLECTION** (satisfied via HMI\-01): techniques T1694, T0859 -> impact: Loss of Control
- **BE\-KILLDISK** (satisfied via HMI\-01): techniques T0809, T0814 -> impact: Loss of Productivity and Revenue, Damage to Property and Environment

**Validate your detection with:**

- Correlate endpoint process and file events with approved engineering\-host baselines\.
- Review unexpected credential access, network sniffing and lateral movement from Windows hosts\.
- Alert on unexpected destructive file activity and service interruption\.
- Preserve host, network and project\-change evidence with timestamps and source identity\.

### FrostyGoop (MP\-FROSTYGOOP) - full susceptibility

**Target**: District heating systems \(Modbus TCP on port 502\)

2024 ICS malware that used Modbus TCP writes \(port 502\) against ENCO controllers and disrupted heating delivery to hundreds of apartment buildings in Lviv, Ukraine\. Demonstrates that commodity, unauthenticated protocol writes remain a realistic high\-impact path with zero 0\-days\.

- **B1** (satisfied via PLC\-01, PLC\-02; same-asset conjunction: PLC\-01, PLC\-02): techniques T0835, T0809 -> impact: Loss of Control, Loss of Productivity and Revenue
- **B2** (satisfied via HMI\-01; same-asset conjunction: HMI\-01): techniques T0832 -> impact: Loss of View

**Validate your detection with:**

- Alert on Modbus writes from any host that is not the designated SCADA\/HMI\.
- Watch for writes to setpoint registers followed by setpoint drift\.

### Fuxnet (MP\-FUXNET) - partial susceptibility

**Target**: Sensor gateways and industrial monitoring infrastructure

ICS malware associated with the 2023 Moscollector compromise claimed by the Blackjack group and publicly analyzed in 2024\. MITRE ATT&amp;CK records Fuxnet as S1157\. Claroty assessed gateway disruption capabilities but stated that the attackers' claims and full operational impact could not be independently confirmed\.

- **B1** (satisfied via GW\-01; same-asset conjunction: GW\-01): techniques T0814, T0822 -> impact: Loss of Productivity and Revenue, Loss of View

**Validate your detection with:**

- Baseline gateway routing, remote\-service and filesystem changes; alert on unauthorized destructive changes\.
- Monitor sensor\-bus error rates and unexpected write\/fuzzing patterns from gateway processes\.
- Keep claimed impact counts and attribution separate from independently observed telemetry\.

### Havex (MP\-HAVEX) - full susceptibility

**Target**: Energy sector; OPC DA software vendors \(supply chain implant\)

Espionage campaign that trojanized OPC DA client installers and later used OPC scans to map industrial environments\. Demonstrates discovery\-through\- protocol and the supply\-chain risk of OT software distribution\.

- **B1** (satisfied via HIST\-01, GW\-01; same-asset conjunction: GW\-01, HIST\-01): techniques T0882, T0811 -> impact: Loss of View
- **B2** (satisfied via HIST\-01, EWS\-01): techniques T0859 -> impact: Loss of View

**Validate your detection with:**

- Inventory and log OPC browsing\/enumeration; alert on unusual clients\.
- Verify code\-signing and hashes of OT software installers \(supply chain\)\.

### Industroyer \(CrashOverride\) (MP\-INDUSTROYER) - partial susceptibility

**Target**: Substation control systems \(IEC 60870\-5\-101\/104, IEC 61850, OPC DA\)

First malware purpose\-built with native OT protocol stacks\: opened breakers in a Kiev substation using protocol\-native commands\. Demonstrates that protocol reachability without origin authentication is sufficient for impact, with no 0\-days required\.

- **B2** (satisfied via HIST\-01, GW\-01; same-asset conjunction: GW\-01, HIST\-01): techniques T0882, T0886 -> impact: Loss of View

**Validate your detection with:**

- Alert on select\-before\-operate sequences from unauthorized controlling stations \(IEC 104\)\.
- Log all telecontrol commands with origin; enforce controlling\-station allowlists\.

### Industroyer2 (MP\-INDUSTROYER2) - partial susceptibility

**Target**: Ukrainian energy sector \(IEC 60870\-5\-104 telecontrol\)

2022 destructive attack reusing IEC 104 telecontrol to open breakers, executed directly and with wipe components\. Demonstrates that years of public protocol knowledge keeps unauthenticated telecontrol a top risk\.

- **B2** (satisfied via EWS\-01, HIST\-01, GW\-01, PLC\-01, PLC\-02, SIS\-01): techniques T0814 -> impact: Loss of View

**Validate your detection with:**

- Alert on telecontrol from hosts that are not the SCADA master\.
- Treat unexpected controller reconnects after loss of session as incidents\.

### PIPEDREAM \(INCONTROLLER\) (MP\-PIPEDREAM) - full susceptibility

**Target**: Schneider Electric \/ Omron PLCs, CODESYS runtimes, ATS devices

Modular toolset \(not wiper\) enabling device manipulation and engineering software impersonation\. Demonstrates attacker readiness\: a reusable 'toolbox' that maps engineering protocols to native operations\.

- **B1** (satisfied via EWS\-01; same-asset conjunction: EWS\-01): techniques T0889, T0836 -> impact: Loss of Control
- **B2** (satisfied via PLC\-02): techniques T0858, T0836, T0821 -> impact: Loss of Control, Loss of Productivity and Revenue

**Validate your detection with:**

- Alert on engineering clients connecting from non\-engineering hosts\.
- Detect read\-heavy enumeration bursts on engineering protocols\.

### Stuxnet (MP\-STUXNET) - full susceptibility

**Target**: Siemens SIMATIC S7 PLCs and variable frequency drives \(uranium enrichment\)

Landmark OT attack\: sabotaged frequency drives while simultaneously spoofing operator displays so the sabotage was invisible\. Demonstrates the Loss of View \+ Loss of Control combination and abuse of engineering channels\.

- **B1** (satisfied via PLC\-02): techniques T0843, T0889, T0821 -> impact: Loss of Control
- **B2** (satisfied via HMI\-01; same-asset conjunction: HMI\-01): techniques T0832 -> impact: Loss of View
- **B3** (satisfied via PLC\-01, PLC\-02; same-asset conjunction: PLC\-01, PLC\-02): techniques T0835, T0879 -> impact: Damage to Property and Environment

**Validate your detection with:**

- Baseline PLC block\/task configuration; alert on any modification\.
- Independently verify drive\/process values against separate instrumentation\.

### TRITON \(Trisis\) (MP\-TRITON) - full susceptibility

**Target**: Safety Instrumented Systems \(Triconex safety controllers\)

Malware purpose\-built to reprogram safety controllers, intending to cause physical damage while safety functions are disabled\. The definitive Loss of Safety scenario and the strongest argument for strict SAFETY zone isolation\.

- **B1** (satisfied via SIS\-01; same-asset conjunction: SIS\-01): techniques T0837 -> impact: Loss of Safety
- **B2** (satisfied via SIS\-01; same-asset conjunction: SIS\-01): techniques T0843, T0889 -> impact: Loss of Safety, Damage to Property and Environment

**Validate your detection with:**

- Any traffic toward safety controllers that is not from the SIS engineering host is an incident\.
- Independently monitor safety function health out\-of\-band\.

## 10. Purple-team summary (per sensor class)

- Simulated action/asset pairs: **42**
- Would be detected by declared sensors: **5**
- Detection gaps: **37**

Detection coverage is evaluated per technique\/asset pair and requires every sensor class declared by the technique to be enabled in the asset's zone\. The report lists each missing class; each technique\/asset pair without complete coverage \(including a technique with no declared sensor requirements\) counts as one detection gap\. A generic network IDS does NOT detect a PLC logic change; absence of the required sensor class is a modeled coverage gap, not an observed alert or proof that an attack was missed\.

| Zone | Kind | Sensors declared |
|---|---|---|
| Z\-ENT | IT | network\_ids |
| Z\-DMZ | DMZ | protocol\_logging |
| Z\-OT | OT | **none** |
| Z\-SAFETY | SAFETY | **none** |

## 11. Prioritized recommendations

1. **(CRITICAL)** Enable authentication on the write\/command channel and remove cross\-zone reachability \(gateway with strict allowlisting\)\. [IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\); IEC 62443\-3\-3 SR 5\.1 \(network segmentation\)]
2. **(CRITICAL)** Physically\/logically isolate the SIS\: no routed path from IT\/DMZ\/OT; engineering access only from a dedicated SIS engineering zone\. [IEC 62443\-3\-3 SR 5\.1 \(network segmentation\); IEC 62443\-3\-3 SR 5\.2 \(zone boundary protection\)]
3. **(HIGH)** Require authentication before any protocol session work; restrict who can open engineering sessions at the network layer\. [IEC 62443\-3\-3 SR 1\.2 \(software process and device identification\)]
4. **(HIGH)** Rotate defaults at commissioning; enforce unique per\-user OT accounts\. [IEC 62443\-3\-3 SR 1\.1 \(human user identification and authentication\)]
5. **(HIGH)** Require authenticated engineering sessions and logic integrity checks; restrict download rights to designated hosts\. [IEC 62443\-3\-3 SR 3\.4 \(software and information integrity\); IEC 62443\-3\-3 SR 1\.1 \(authentication\)]
6. **(HIGH)** Cross\-validate operator view against independent instrumentation \(process\-anomaly monitoring\); protect operator channels with integrity controls\. [IEC 62443\-3\-3 SR 3\.1 \(communication integrity\)]
7. **(HIGH)** IEC 62443\-3\-3 SR 1\.1\: unique managed credentials per engineering asset\. IEC 62443\-3\-3 SR 5\.2\: egress filtering \- station may reach only its controllers\. [IEC 62443\-3\-3 SR 1\.1\: unique managed credentials per engineering asset\.; IEC 62443\-3\-3 SR 5\.2\: egress filtering \- station may reach only its controllers\.]
8. **(HIGH)** IEC 62443\-3\-3 SR 7\.4\: supported OS baseline for engineering assets\. IEC 62443\-3\-3 SR 5\.2\: restrict remote access to the EWS to a jump host\. [IEC 62443\-3\-3 SR 7\.4\: supported OS baseline for engineering assets\.; IEC 62443\-3\-3 SR 5\.2\: restrict remote access to the EWS to a jump host\.]
9. **(HIGH)** IEC 62443\-3\-3 SR 1\.1\/SR 1\.2\: restrict and authenticate engineering access\. Use Siemens security features \(e\.g\. protection levels, newer firmware auth\)\. [IEC 62443\-3\-3 SR 1\.1\/SR 1\.2\: restrict and authenticate engineering access\.]
10. **(MEDIUM)** Replace or strictly isolate EOL devices; document compensating controls\. [IEC 62443\-3\-3 SR 5\.1 \(network segmentation\)]
11. **(MEDIUM)** Deploy OT\-aware sensors for this zone\: at minimum protocol\-aware logging of write\/telecontrol operations plus program\-change audit on controllers\. [IEC 62443\-2\-1 \(security monitoring practices\); IEC 62443\-3\-3 SR 6\.1 \(audit log accessibility\)]
12. **(MEDIUM)** IEC 62443\-3\-3 SR 7\.4\: platform lifecycle \- replace or compensate legacy OS\. IEC 62443\-3\-3 SR 5\.1\: keep legacy hosts off cross\-zone paths\. [IEC 62443\-3\-3 SR 7\.4\: platform lifecycle \- replace or compensate legacy OS\.; IEC 62443\-3\-3 SR 5\.1\: keep legacy hosts off cross\-zone paths\.]
13. **(MEDIUM)** Prefer OPC UA \(TLS \+ auth\); harden DCOM rights where DA is mandatory\. IEC 62443\-3\-3 SR 5\.1\: confine OPC DA to the DMZ\/OT boundary brokers\. [IEC 62443\-3\-3 SR 5\.1\: confine OPC DA to the DMZ\/OT boundary brokers\.]
14. **(MEDIUM)** Correlate endpoint process and file events with approved engineering\-host baselines\.
15. **(MEDIUM)** Review unexpected credential access, network sniffing and lateral movement from Windows hosts\.
16. **(MEDIUM)** Alert on unexpected destructive file activity and service interruption\.
17. **(MEDIUM)** Preserve host, network and project\-change evidence with timestamps and source identity\.
18. **(MEDIUM)** Alert on Modbus writes from any host that is not the designated SCADA\/HMI\.
19. **(MEDIUM)** Watch for writes to setpoint registers followed by setpoint drift\.
20. **(MEDIUM)** Baseline gateway routing, remote\-service and filesystem changes; alert on unauthorized destructive changes\.

## 12. CVE intelligence applicability

- Curated CVE records loaded: **10**
- Asset/CVE assessments retained: **0**
- Formal CVE findings promoted: **0**

AFFECTED is promoted only when the source explicitly opts in with automatic\_applicability=true, review confidence is high, exact vendor\/product and model\/catalog identity are present, and an explicit machine\-readable version scope plus version\_field are supplied\. POTENTIALLY\_AFFECTED and UNKNOWN remain uncertainty records\. CSAF product\_status is not a verdict\.

No CVE intelligence rows matched the twin inventory with an actionable or uncertain result.

These are inventory-to-advisory comparisons against the declared digital twin only. POTENTIALLY_AFFECTED and UNKNOWN remain uncertainty; they are never promoted. The CSAF import/store remains a separate evidence source and its product_status values are not treated as asset-level verdicts.

## Appendix: audit and reproducibility

- Audit log: ` audit-log.jsonl ` - hash chain verified: **yes**
- Audit head hash: ` 18dc914b15babed683626289053250fba5f7aa1bca738130b4b4979b8e819a9c `
- Plan steps executed: 50
- Twin state reverted cleanly: **yes**
- Tool: cyber\-defense\-skills v0\.3\.0, report schema ` cyber-defense-skills.v0.3 `

Re-run with: `cyber-defense-skills assess <twin.yaml> --report-dir <dir>` (short alias: `htm`).
Diff against a previous run: `cyber-defense-skills diff <old-report.json> <new-report.json>`.
