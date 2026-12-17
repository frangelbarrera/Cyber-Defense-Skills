#!/usr/bin/env python3
"""Analyze sources.jsonl + claims.jsonl license/provenance fields."""
import json
import re
from pathlib import Path
from typing import Any

SOURCES = str(Path(__file__).resolve().parents[1] / "intelligence-corpus/normalized/andromeda-evolution/sources.jsonl")
CLAIMS = str(Path(__file__).resolve().parents[1] / "intelligence-corpus/normalized/andromeda-evolution/claims.jsonl")

VAGUE_PUB_PATTERNS = [
    r"\bUNKNOWN\b", r"\bunknown\b", r"entidad editorial exacta", r"publisher varies",
    r"\bvarios\b", r"\bvaries\b", r"\bn/?a\b", r"\bN/?A\b",
]

def load_jsonl(path):
    recs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            recs.append(json.loads(line))
    return recs

def main():
    sources = load_jsonl(SOURCES)
    print(f"=== SOURCES: {len(sources)} records ===")
    # license disposition distribution
    from collections import Counter
    disp = Counter[Any]()
    review_status = Counter[Any]()
    spdx_present = 0
    publisher_vague = []
    publisher_missing = []
    access_methods = Counter[Any]()
    for s in sources:
        lic = s.get("license") or {}
        d = lic.get("disposition")
        disp[d] += 1
        if lic.get("spdx_id"):
            spdx_present += 1
        rev = s.get("review") or {}
        review_status[rev.get("status")] += 1
        am = s.get("access_method")
        access_methods[am] += 1
        pub = s.get("publisher") or {}
        pname = pub.get("name") or ""
        if not pname:
            publisher_missing.append(s.get("source_id"))
            continue
        is_vague = False
        for pat in VAGUE_PUB_PATTERNS:
            if re.search(pat, pname):
                is_vague = True
                break
        if is_vague:
            publisher_vague.append((s.get("source_id"), pname))
    print(f"license.disposition counts: {dict(disp)}")
    print(f"review.status counts: {dict(review_status)}")
    print(f"records with spdx_id present: {spdx_present}")
    print(f"access_method counts: {dict(access_methods)}")
    print(f"records with MISSING publisher.name: {len(publisher_missing)} -> {publisher_missing}")
    print(f"records with VAGUE publisher (UNKNOWN/varies/etc): {len(publisher_vague)}")
    for sid, pn in publisher_vague:
        print(f"  - {sid}: {pn[:120]}")

    # Check for ACCEPTED_FOR_QUERY / ACCEPTED_FOR_INGESTION in any field (promotion)
    print("\n=== PROMOTION CHECK (should be 0) ===")
    promoted = []
    for s in sources:
        blob = json.dumps(s)
        if "ACCEPTED_FOR_QUERY" in blob or "ACCEPTED_FOR_INGESTION" in blob:
            promoted.append(s.get("source_id"))
    print(f"records containing ACCEPTED_FOR_QUERY/ACCEPTED_FOR_INGESTION: {len(promoted)}")
    for p in promoted:
        print(f"  - {p}")

    # Firmware-related records
    print("\n=== FIRMWARE-CORPUS RECORDS ===")
    fw_records = []
    for s in sources:
        blob = json.dumps(s).lower()
        if "firmware" in blob and ("corpus" in blob or "image" in blob or "redistribut" in blob):
            fw_records.append(s)
    print(f"firmware-corpus-ish source records: {len(fw_records)}")
    for s in fw_records:
        lic = s.get("license") or {}
        print(f"  - {s.get('source_id')} | name={(s.get('name') or '')[:70]} | disposition={lic.get('disposition')} | notes={(lic.get('notes') or '')[:160]}")

    # Toolchain/script records
    print("\n=== TOOLCHAIN/SCRIPT RECORDS ===")
    tc_records = []
    for s in sources:
        blob = json.dumps(s).lower()
        if "toolchain" in blob or "script" in blob:
            tc_records.append(s)
    print(f"toolchain/script-ish source records: {len(tc_records)}")
    for s in tc_records:
        rev = s.get("review") or {}
        print(f"  - {s.get('source_id')} | name={(s.get('name') or '')[:70]} | access={s.get('access_method')} | review.status={rev.get('status')}")

    # Claims analysis
    print("\n=== CLAIMS ===")
    claims = load_jsonl(CLAIMS)
    print(f"total claims: {len(claims)}")
    cstates = Counter[Any]()
    clicense = Counter[Any]()
    Counter[Any]()
    promoted_c = []
    for c in claims:
        cstates[c.get("review_state")] += 1
        q = c.get("qualifiers") or {}
        src_native = q.get("source_native") or {}
        rev_result = src_native.get("review_result")
        if rev_result:
            # extract license token
            m = re.search(r"License state\s*([A-Z_]+)", rev_result)
            if m:
                clicense[m.group(1)] += 1
        blob = json.dumps(c)
        if "ACCEPTED_FOR_QUERY" in blob or "ACCEPTED_FOR_INGESTION" in blob:
            promoted_c.append(c.get("claim_id"))
    print(f"review_state counts: {dict(cstates)}")
    print(f"source_native.review_result license-state tokens: {dict(clicense)}")
    print(f"claims with ACCEPTED_FOR_QUERY/INGESTION: {len(promoted_c)} -> {promoted_c[:20]}")

if __name__ == "__main__":
    main()
