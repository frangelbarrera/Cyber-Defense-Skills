# defense-skills integration

`defense-skills` is the documentation brand for the repository's defensive MCP skill set. It is not a rename of the GitHub repository, PyPI package, or npm package.

## Install and connect

```bash
python -m pip install "cyber-defense-skills[mcp]"
cyber-defense-skills-mcp --workspace .
```

Connect the local stdio server to an MCP-capable client. The client must preserve structured arguments and must not convert operator scope into free-form prompt text.

## Capability contract

The current server provides CVE metadata lookup, bounded operator-supplied file inspection, offline evidence ingestion, evidence assessment, curated knowledge retrieval, and an explicitly approved TCP-connect workflow. Network operations require the local operator policy, a structured scope, exact target/port approval, audit preflight, and where required a short-lived signed authorization.

The server does not provide exploitation, malware execution, arbitrary shell access, password testing, write-capable remediation, general host vulnerability scanning, a complete antivirus engine, secret exfiltration, or universal adapters for industrial, camera, drone, cloud, or medical systems. Connector catalog entries are descriptive and are not live integrations.

See each specialist's `SKILL.md` for the exact tool sequence and limitations.

The MCP tool `list_skill_catalog` exposes bounded frontmatter metadata for local
`SKILL.md` files. It is a discovery operation only: it does not execute skill
scripts, invoke external tools, expand operator scope, or grant authorization.
