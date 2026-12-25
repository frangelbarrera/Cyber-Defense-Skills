# Third-party notices

This repository may integrate or redistribute selected documentation, metadata, or code from third-party projects. Each component remains subject to its original license. No third-party project endorses CYBER-DEFENSE-SKILLS.

## ARTEX

- Project: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
- Source snapshot used for architectural study: isolated reference clone under `/home/ubuntu/reference-repos/ARTEX`
- License: GNU Affero General Public License v3.0 (AGPL-3.0)
- Local license text: [`licenses/AGPL-3.0-ARTEX.txt`](licenses/AGPL-3.0-ARTEX.txt)
- Relevant architectural ideas studied: planner/worker separation, task and asset graphs, evidence-bound findings, sandboxed execution, egress controls, approval gates, budgets, and audit trails.
- Integration status: architectural study only unless a future change identifies a copied or adapted file explicitly. Any derivative ARTEX code must preserve AGPL-3.0 notices, provide corresponding source under AGPL-3.0, and document modifications.

## Cybersecurity Skills

- Project: [Razor25000/CybersecuritySkills](https://github.com/Razor25000/CybersecuritySkills)
- Higher-star upstream library studied: [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
- License: Apache License 2.0
- Local license text: [`licenses/Apache-2.0-CybersecuritySkills.txt`](licenses/Apache-2.0-CybersecuritySkills.txt)
- Relevant architectural ideas studied: agentskills.io-compatible frontmatter, progressive disclosure, executable skill scripts, framework mappings, indexes, and structural tests.
- Integration status: CYBER-DEFENSE-SKILLS's existing `skills/defense-skills` files are original project documentation. Any imported Apache-2.0 skill or script must retain its copyright and license notice, identify modifications, and be listed here.

## No blanket permission

A repository license does not make every operational procedure safe or suitable for automatic execution. Imported skills require review for scope, authorization, data handling, sandboxing, and whether a procedure is defensive, lab-only, or dual-use before being exposed to an AI agent.
