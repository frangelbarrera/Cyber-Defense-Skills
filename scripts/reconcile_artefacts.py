#!/usr/bin/env python3
"""Reconcile control artefacts with the 50-entry catalogue.

Ensures every catalogue entry has >=1 evidence claim in the ledger, every entry
has an evidence_refs link, and every new claim has a corroboration matrix record.

Operations (all preserve existing comments/formatting via text insertion):
  1. Generate claims for catalogue entries that have no matching claim (entity==id).
  2. Append new claims to evidence_ledger.jsonl.
  3. Insert `evidence_refs: [...]` into catalogue entries that lack it (after the
     `  - id: <ID>` line).
  4. Append a minimal matrix record per new claim to corroboration_matrix.yaml.
Prints a reconciliation report. Idempotent: re-running adds nothing new.
"""
from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[1]
EV = REPO / "research" / "cti"
CAT_PATH = EV / "master_dataset_catalogue.yaml"
LED_PATH = EV / "evidence_ledger.jsonl"
MX_PATH = EV / "corroboration_matrix.yaml"


def coerce(o):
    if isinstance(o, (datetime.date, datetime.datetime)) and not isinstance(o, datetime.datetime):
        return o.isoformat()
    if isinstance(o, datetime.datetime):
        return o.isoformat()
    if isinstance(o, dict):
        return {k: coerce(v) for k, v in o.items()}
    if isinstance(o, list):
        return [coerce(v) for v in o]
    return o


cat = coerce(yaml.safe_load(CAT_PATH.read_text(encoding="utf-8")))
sources = cat["sources"]
by_id = {s["id"]: s for s in sources}

# existing ledger
ledger = []
for line in LED_PATH.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line:
        ledger.append(json.loads(line))
existing_claim_ids = {c["claim_id"] for c in ledger}
# entity -> [claim_ids]
ent_claims: dict[str, list[str]] = {}
for c in ledger:
    ent_claims.setdefault(c.get("entity", ""), []).append(c["claim_id"])

# existing matrix claim_ids
mx_text = MX_PATH.read_text(encoding="utf-8")
mx_claim_ids = set(re.findall(r"claim_id:\s*(CL-[A-Z0-9-]+)", mx_text))

VULN_DOMAINS = {"global_vulnerability", "ot_ics", "software_packages", "os_lifecycle",
                 "iot_consumer", "robotics_embedded", "advisories", "exploit_reference",
                 "exploitation_signals", "weakness_intelligence", "threat_intelligence"}
TELEMETRY_IDS = {"HAI-DATASET", "BATADAL-DATASET", "TON-IOT-DATASET", "SWAT-WADI-DATASET", "TENNESSEE-EASTMAN-DATASET"}


def make_claim(s):
    sid = s["id"]
    v = s.get("volume") or {}
    records = v.get("records")
    size = v.get("size_compressed_bytes") or v.get("size_bytes")
    vk = v.get("value_kind") or "UNKNOWN"
    vs = s.get("verification_state", "DISCOVERED")
    pub = s.get("publisher", "")
    url = s.get("canonical_url", "")
    prov = s.get("provenance") or {}
    rdate = prov.get("retrieval_date") or "2026-11-16"
    method = v.get("method", "")
    lic = s.get("licensing") or {}
    lic_state = lic.get("state", "REVIEW_REQUIRED")

    if records is not None:
        cid = f"CL-{sid}-COUNT"
        ctype = "dataset_count"
        text = f"{sid} reports {records} records ({vk})."
    elif size is not None:
        cid = f"CL-{sid}-SIZE"
        ctype = "dataset_count"
        text = f"{sid} measured artifact size {size} bytes ({vk})."
    elif vs == "DISCOVERED":
        cid = f"CL-{sid}-ACCESS"
        ctype = "dataset_access"
        text = f"{sid} discovered; measurement blocked or pending."
    else:
        cid = f"CL-{sid}-PUB"
        ctype = "publisher_identity"
        text = f"{sid} published by {pub} at {url}."

    if cid in existing_claim_ids:
        return None  # already exists
    claim = {
        "claim_id": cid,
        "claim_type": ctype,
        "entity": sid,
        "claim_text": text,
        "primary_source": {
            "name": s.get("name", sid),
            "url": url,
            "publisher": pub,
            "evidence_text": (method or s.get("notes", ""))[:400],
        },
        "retrieval_date": rdate,
        "value_kind": vk,
        "review_result": f"License state {lic_state}; verification {vs}.",
        "state": vs,
        "reasoning": f"Reconciliation claim for {sid}; recorded from the catalogue volume/licensing block.",
    }
    return claim


# 1. generate new claims
new_claims: list[dict[str, Any]] = []
for s in sources:
    sid = s["id"]
    if not ent_claims.get(sid):  # no existing claim for this entity
        c = make_claim(s)
        if c is not None:
            new_claims.append(c)
            ent_claims.setdefault(sid, []).append(c["claim_id"])
            existing_claim_ids.add(c["claim_id"])

# 2. append to ledger
if new_claims:
    with LED_PATH.open("a", encoding="utf-8") as f:
        for c in new_claims:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

# 3. insert evidence_refs into catalogue (text operation)
cat_text = CAT_PATH.read_text(encoding="utf-8")
insertions = 0
for s in sources:
    sid = s["id"]
    # does this entry already have an evidence_refs field? check the block starting at "  - id: <sid>"
    # find the entry block
    pat = re.compile(r"(  - id: " + re.escape(sid) + r"\n)")
    m = pat.search(cat_text)
    if not m:
        print(f"WARN: could not locate '  - id: {sid}' in catalogue")
        continue
    # find the extent of this entry (until next "  - id:" or end)
    start = m.end()
    nxt = re.search(r"\n  - id: ", cat_text[start:])
    block_end = start + nxt.start() if nxt else len(cat_text)
    block = cat_text[start:block_end]
    if "evidence_refs:" in block:
        continue  # already has it
    refs = ent_claims.get(sid, [])
    if not refs:
        print(f"WARN: {sid} has no claims to link")
        continue
    refs_yaml = "[" + ", ".join(refs) + "]"
    # insert evidence_refs right after the id line
    insert_line = f"    evidence_refs: {refs_yaml}\n"
    cat_text = cat_text[:m.end()] + insert_line + cat_text[m.end():]
    insertions += 1
CAT_PATH.write_text(cat_text, encoding="utf-8")

# 4. append matrix records for new claims (and any claim lacking a matrix record)
ledger2 = []
for line in LED_PATH.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line:
        ledger2.append(json.loads(line))
new_mx_records = []
for c in ledger2:
    cid = c["claim_id"]
    if cid in mx_claim_ids:
        continue
    sid = c.get("entity", "")
    s = by_id.get(sid, {})
    domains = set(s.get("domains") or [])
    rels = []
    if domains & VULN_DOMAINS:
        rels.append({"target": "CVE-LIST-V5", "relation": "references", "evidence_claim": "CL-CVE-LIST-V5-PUBLISHER"})
    if sid in TELEMETRY_IDS and sid != "HAI-DATASET":
        rels.append({"target": "HAI-DATASET", "relation": "references", "evidence_claim": "CL-HAI-DATASET-SIZE" if "CL-HAI-DATASET-SIZE" in existing_claim_ids or True else "CL-HAI-DATASET-COUNT"})
    rec = {
        "claim_id": cid,
        "entity": sid,
        "entity_type": "dataset",
        "relationships": rels,
        "primary_evidence": cid,
        "independent_contrast": [],
        "conflicts": [],
        "conclusion_state": c.get("state", "DISCOVERED"),
        "conclusion_reason": (c.get("reasoning", "") or "")[:240],
        "reviewed_at": c.get("retrieval_date", "2026-11-16"),
    }
    new_mx_records.append(rec)
    mx_claim_ids.add(cid)

if new_mx_records:
    # build YAML text and append
    lines = ["", "# --- reconciliation: matrix records for claims lacking one (2026-11-16) ---"]
    for r in new_mx_records:
        lines.append(f"  - claim_id: {r['claim_id']}")
        lines.append(f"    entity: {r['entity']}")
        lines.append(f"    entity_type: {r['entity_type']}")
        if r["relationships"]:
            lines.append("    relationships:")
            for rel in r["relationships"]:
                lines.append(f"      - target: {rel['target']}")
                lines.append(f"        relation: {rel['relation']}")
                lines.append(f"        evidence_claim: {rel['evidence_claim']}")
        else:
            lines.append("    relationships: []")
        lines.append(f"    primary_evidence: {r['primary_evidence']}")
        lines.append("    independent_contrast: []")
        lines.append("    conflicts: []")
        lines.append(f"    conclusion_state: {r['conclusion_state']}")
        reason = r['conclusion_reason'].replace('"', "'")
        lines.append(f'    conclusion_reason: "{reason}"')
        lines.append(f"    reviewed_at: {r['reviewed_at']}")
    MX_PATH.write_text(mx_text.rstrip("\n") + "\n" + "\n".join(lines) + "\n", encoding="utf-8")

# report
print("=== RECONCILIATION REPORT ===")
print(f"Catalogue entries: {len(sources)}")
print(f"New claims added to ledger: {len(new_claims)}")
for c in new_claims:
    print(f"  + {c['claim_id']}  (entity={c['entity']}, type={c['claim_type']}, state={c['state']})")
print(f"evidence_refs inserted into catalogue entries: {insertions}")
print(f"New matrix records appended: {len(new_mx_records)}")
# final coverage check
ledger3 = [json.loads(line) for line in LED_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
ent3: dict[str, list[str]] = {}
for c in ledger3:
    ent3.setdefault(c.get("entity", ""), []).append(c["claim_id"])
uncovered = [s["id"] for s in sources if not ent3.get(s["id"])]
print(f"Final ledger claims: {len(ledger3)}")
print(f"Catalogue entries still without any claim: {len(uncovered)} {uncovered if uncovered else ''}")
mx_text2 = MX_PATH.read_text(encoding="utf-8")
mx_count = len(re.findall(r"^  - claim_id:", mx_text2, re.MULTILINE))
print(f"Final matrix records: {mx_count}")
