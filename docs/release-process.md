# Release process

Releases are made from the public source repository:

<https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS>

The current project is Alpha. A beta release must not be announced until the exact source tree, package contents, installation path and safety boundary have been reviewed.

## Required release gates

1. Start from a clean, reviewed commit on `main`; do not include internal audit reports, agent traces, raw research snapshots, credentials or local runtime data.
2. Update `pyproject.toml`, `CHANGELOG.md`, README and SECURITY.md together. The documented active-discovery contract must match the registered MCP tools.
3. Run the full supported test suite, lint, type and packaging checks. Record failures as failures; never describe an unrun check as passing.
4. Build both sdist and wheel in a clean environment and inspect their file lists. Verify that no internal reports, raw research, audit logs, policy files or secrets are included.
5. Install the wheel and sdist into clean Python environments and exercise every declared console entry point without contacting an external target.
6. Generate an SBOM and checksums. Future public releases should add trusted publishing, provenance/attestation and a reviewed release environment before publication.
7. Tag only the validated commit. PyPI and NPM publication are separate actions and require their own clean-install tests.

## Active discovery release invariant

A release must state clearly that active discovery is bounded TCP-connect discovery requiring explicit operator approval. It must not be described as scanning without qualification, autonomous defense, exploitation, vulnerability confirmation or universal system coverage.

## Rollback

After a tag is created, preserve the tag and publish a reviewed corrective release. Do not rewrite shared remote history.
