# Standards Mapping

How Cyber Defense Skills concepts map to the standards it
references. This mapping drives the "Standards" lines in findings and the
recommendations sections.

## MITRE ATT&CK for ICS

The knowledge base's `attack-techniques/` entries mirror MITRE ATT&CK for
ICS techniques. Since v0.3 every ID, name and tactic is verified against
the **official STIX bundle** (github.com/mitre/cti, `ics-attack`), and
revoked/deprecated IDs (T0812 Change Program State, T0855 Unauthorized
Command Message, T0856 Manipulate I/O Values) have been replaced by their
current counterparts (T0889 Modify Program, T1692 Unauthorized Message,
T0835 Manipulate I/O Image). The engine evaluates *preconditions* (twin
postures), applies *typed state effects* to the twin runtime model and
evaluates *detection sensors* per technique. Coverage in v0.3 (49 techniques, tactics per the current matrix). Rows
list each technique under every tactic its KB entry declares (the
`tactic:` field may be multi-valued):

| Tactic | Techniques in KB (v0.3) |
|---|---|
| Initial Access | T0822 External Remote Services, T0848 Rogue Master, T0866 Exploitation of Remote Services, T0886 Remote Services |
| Lateral Movement (also) | T0843 Program Download, T0859 Valid Accounts, T0866 Exploitation of Remote Services, T0886 Remote Services, T1694 Insecure Credentials |
| Execution | T0821 Modify Controller Tasking, T0858 Change Operating Mode, T1701 Command and Scripting Interpreter |
| Persistence | T0859 Valid Accounts, T0873 Project File Infection, T0889 Modify Program, T1694 Insecure Credentials |
| Privilege Escalation | T0890 Exploitation for Privilege Escalation |
| Evasion | T0851 Rootkit, T0858 Change Operating Mode, T1692 Unauthorized Message |
| Discovery | T0840 Network Connection Enumeration, T0846 Remote System Discovery, T0888 Remote System Information Discovery |
| Lateral Movement | T0843 Program Download |
| Collection | T0801 Monitor Process State, T0802 Automated Collection, T0811 Data from Information Repositories, T0830 Adversary-in-the-Middle, T0845 Program Upload, T0852 Screen Capture, T0861 Point & Tag Identification, T0868 Detect Operating Mode, T0877 I/O Image |
| Command and Control | T0869 Standard Application Layer Protocol |
| Inhibit Response Function | T0809 Data Destruction, T0814 Denial of Service, T0816 Device Restart/Shutdown, T0835 Manipulate I/O Image, T0838 Modify Alarm Settings, T0851 Rootkit, T0878 Alarm Suppression, T0881 Service Stop, T1691 Block Operational Technology Message, T1693 Modify Firmware, T1695 Block Communications |
| Impair Process Control | T0806 Brute Force I/O, T0836 Modify Parameter, T1692 Unauthorized Message, T1693 Modify Firmware |
| Impact | T0815 Denial of View, T0826 Loss of Availability, T0827 Loss of Control, T0831 Manipulation of Control, T0832 Manipulation of View, T0837 Loss of Protection, T0879 Damage to Property, T0880 Loss of Safety, T0882 Theft of Operational Information |

Deliberately excluded (no twin-expressible precondition): phishing/USB/
supply-chain access, host-level evasion beyond the modeled Rootkit entry,
wireless and passive sniffing. See the [product scope and safety boundaries](product-charter.md)
for the current operating limits.

Verify IDs/names against <https://attack.mitre.org/matrices/ics/> (or the
STIX bundle) when contributing; the KB stores reference URLs for every
entry.

## IEC 62443

Findings and mitigations cite **IEC 62443-3-3 SRs (System Requirements -
system level)**. `CR` (Component Requirements) belongs to IEC 62443-4-2 and
is cited only when explicitly referencing that part. The SRs appearing in
the v0.3 knowledge base:

| SR (62443-3-3) | Meaning | Where it appears |
|---|---|---|
| SR 1.1 | Human user identification & authentication | unauthenticated writes, default credentials, logic download |
| SR 1.2 | Software process & device identification | pre-auth sessions, unauthorized command messages |
| SR 2.1 | Authorization enforcement | loss of control chains |
| SR 3.1 | Communication integrity | adversary-in-the-middle / manipulation of view |
| SR 3.4 | Software & information integrity | logic download, parameter modification |
| SR 5.1 | Network segmentation | IT-to-OT paths, safety reachability, protocol exposure |
| SR 5.2 | Zone boundary protection | safety zone isolation |
| SR 6.1 | Audit log accessibility | monitoring coverage probe |
| SR 7.1 | Denial of service protection | DoS technique mitigation |

Zone/zone-boundary concepts (62443-3-2) are the backbone of the path
analysis: `IT -> OT` paths (direct vs DMZ-brokered) and `* -> SAFETY`
reachability map directly to zone/conduit design flaws.

## Detection sensor classes (purple-team model)

| Sensor class | Observes | Cannot observe |
|---|---|---|
| `network_ids` | scans, floods, cross-zone sessions, mediation | PLC logic downloads, setpoint changes, view spoofing |
| `protocol_logging` | function codes, writes, telecontrol, mode changes | view spoofing (values still consistent on the wire) |
| `program_change_audit` | logic downloads, tasking/program-state changes | network-level reconnaissance |
| `process_anomaly` | setpoint drift, envelope violations, view decoupling (via cross-validation) | pure network activity |
| `sis_monitoring` | safety inhibit/bypass, SIS health | everything else |

## NIST SP 800-82 Rev. 3

Recommendations align with the publication's control families where
applicable: AC (account management - default credentials), SC (network
segmentation), SI (integrity - logic download), AU (logging - detection
coverage), CP/contingency (device restart/shutdown impact chains). The v0.3
reports mention 800-82 explicitly for lifecycle findings (EOL firmware,
legacy OS).

## Impact taxonomy (domain)

The five impact categories used throughout reports are OT-domain terms, not
standards: Loss of View, Loss of Control, Loss of Safety, Loss of Productivity
and Revenue, Damage to Property and Environment. They follow the terminology
used in public analyses of Stuxnet (Loss of View + Loss of Control), TRITON
(Loss of Safety) and Industroyer/FrostyGoop (Loss of Productivity and
Revenue).

## Malware pathology sources (profiles)

| Profile | Primary public sources |
|---|---|
| Stuxnet (2010) | MITRE ATT&CK S0029; Symantec "W32.Stuxnet Dossier" |
| Industroyer (2016) | MITRE ATT&CK S0608; ESET Industroyer report |
| Industroyer2 (2022) | ESET "Industroyer2: Industroyer reloaded" |
| TRITON (2017) | MITRE ATT&CK S0609; Mandiant TRITON report |
| PIPEDREAM/INCONTROLLER (2022) | Claroty Team82 analysis; Dragos reporting |
| FrostyGoop (2024) | Dragos FROSTYGOOP report; ESET reporting |
| Havex (2014) | MITRE ATT&CK S0093; Energetic Bear reporting |
