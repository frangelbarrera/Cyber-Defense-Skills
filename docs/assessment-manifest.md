# Offline assessment reproducibility manifest

The read-only assessment command emits an `assessment_manifest` inside its JSON
evidence report. Use `--manifest-output` to also write the manifest as a
separate JSON artifact:

```bash
python -m scripts.run_read_only_assessment \
  --twin twin/labs/minimal_lab.yaml \
  --telemetry-jsonl lab-export.jsonl \
  --telemetry-format normalized-jsonl \
  --detection-rules detection-rules.json \
  --output assessment-report.json \
  --manifest-output assessment-manifest.json
```

## What it records

The versioned `cyber-defense-skills.assessment-manifest` records:

- Engine name and version, Python version, and a valid `GITHUB_SHA` when the
  assessment is run in an environment that provides one.
- UTC manifest-generation time and execution settings: offline/read-only mode,
  protocol, telemetry format, and whether telemetry was supplied.
- For each supplied input (twin definition, optional offline telemetry, and
  optional detection rules): its role, basename, exact byte count, and SHA-256.

Full local paths and input contents are not included. Telemetry bytes are
fingerprinted, not copied into the manifest. The tool fingerprints inputs
before and after the assessment and refuses to emit a report manifest if an
input changed during the run. Output paths must be distinct and must not
overwrite assessment inputs.

## Digest and verification

`manifest_sha256` is SHA-256 over the canonical JSON representation of the
manifest with the `manifest_sha256` member omitted (UTF-8, sorted object keys,
compact separators, and no non-finite JSON numbers). The library helper
`engine.assessment_manifest.verify_manifest_digest` verifies this self-digest.

The digest detects accidental changes to the manifest. It does **not**
authenticate its author, sign the report, or prevent someone from changing
the manifest and recalculating its digest. Use an independently controlled
signature or transparency/attestation system if an authenticated chain of
custody is required.

## Complete report integrity

Each new assessment JSON report also includes an `assessment_report_integrity`
block. Its SHA-256 covers the complete report object (including findings,
detection correlation and the embedded manifest) with only that integrity block
omitted. Canonicalization uses UTF-8 JSON, sorted object keys, compact
separators and rejects non-finite values. The versioned canonicalization label
is `json-utf8-sorted-keys-compact-v1`.

The offline verifier validates this report digest whenever it is present.
Legacy reports without the block remain verifiable for their manifest and
inputs, but the verifier labels their report-integrity status
`NOT_PRESENT`. A standalone manifest contains no assessment-result body and
therefore cannot carry the report digest.

Like the manifest digest, the report digest detects accidental modification;
it is not a digital signature and does not authenticate the author. An actor
able to rewrite the report can also recalculate its digest.

### Offline verification CLI

Use the verifier on another machine after transferring the report or standalone
manifest and the original input files:

```bash
cyber-defense-skills-verify-assessment assessment-report.json \
  --twin twin/labs/minimal_lab.yaml \
  --telemetry-jsonl lab-export.jsonl \
  --detection-rules detection-rules.json
```

The command also accepts the standalone file produced by `--manifest-output`.
For complete reports produced by current versions, it first verifies the
`assessment_report_integrity` digest; older reports without this field are
marked `NOT_PRESENT`. It then checks the manifest self-digest and fingerprints every declared input
and compares its byte count and SHA-256. Exactly the declared roles must be
supplied: the twin is required, and telemetry/rules are required only when the
manifest declares them. Input files may be relocated or renamed; the verifier
reports the stored and supplied basenames but binds integrity to bytes rather
than the local filesystem path. It rejects symlinked input/artifact files and
duplicate JSON object keys.

A successful verification confirms that the supplied bytes match the
self-consistent manifest. It does not independently prove who created the
report, where the files originated, or that the source evidence was truthful.

## Reproducing an assessment

The manifest is an input fingerprint, not a self-contained replay bundle. To
reconstruct a run, retain the original input files separately and confirm that
their byte sizes and SHA-256 values match the manifest. Re-run with the same
engine version/source revision, Python version, protocol, telemetry format and
other command-line settings. A matching manifest digest alone does not prove
that an assessment was reproduced.

This command consumes only a declared simulation twin and optional local
telemetry/rules files. It does not fetch sources, contact a SIEM, open network
connections, or interact with OT/ICS equipment. It remains a read-only,
simulation-only assessment. The manifest does not claim that telemetry is
complete or authentic, nor that the results describe a physical system.
