#!/usr/bin/env python3
"""Parse-only: walk cached Red Hat 2024 RHSA JSONs, extract CVEs + CSAF CPE (Tier 1), write jsonl + summary."""
import collections
import json
import re
from pathlib import Path
from typing import Any

SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/redhat-csaf/2024"
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"

def extract_cpes(obj):
    cpes = []
    def walk(o):
        if isinstance(o, dict):
            h = o.get("product_identification_helper")
            if h and h.get("cpe"):
                cpes.append(h["cpe"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return cpes

def extract_cves(vs):
    cves = set()
    for v in vs or []:
        if v.get("cve"):
            cves.add(v["cve"])
        for i in (v.get("ids") or []):
            t = i.get("text") or ""
            if t.startswith("CVE"):
                cves.add(t)
    return sorted(cves)

records = []
n_with_cpe = 0
n_with_cve = 0
all_cves = set()
total_cpe_mentions = 0
cpe_set = set()
cpe_vendor_freq = collections.Counter[Any]()
cat_freq = collections.Counter[Any]()
sev_freq = collections.Counter[Any]()
files = sorted(SCRATCH.glob("rhsa-2024_*.json"))
for pf in files:
    if pf.stat().st_size < 50:
        continue
    try:
        d = json.loads(pf.read_text())
    except Exception:  # noqa: S112 -- malformed rows are deliberately skipped while aggregating curated inputs
        continue
    doc = d.get("document", {})
    cat = doc.get("category", "?")
    cat_freq[cat] += 1
    sev_raw = doc.get("aggregate_severity", "?")
    sev = sev_raw.get("text", "?") if isinstance(sev_raw, dict) else str(sev_raw)
    sev_freq[sev] += 1
    cves = extract_cves(d.get("vulnerabilities", []))
    cpes = extract_cpes(d.get("product_tree", {}))
    for c in cves:
        all_cves.add(c)
    total_cpe_mentions += len(cpes)
    for c in cpes:
        cpe_set.add(c)
        m = re.match(r"cpe:/[a-z]:([^:]+)", c) or re.match(r"cpe:2\.3:[a-z]:([^:]+)", c)
        if m:
            cpe_vendor_freq[m.group(1)] += 1
    if cpes:
        n_with_cpe += 1
    if cves:
        n_with_cve += 1
    records.append({"rhsa": pf.stem, "title": (doc.get("title") or "")[:120],
                    "category": cat, "severity": sev, "cves": cves, "n_cves": len(cves),
                    "cpes": cpes, "n_cpes": len(cpes)})

OUT = EV / "redhat_csaf_2024_parsed.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(records)
print("=== Red Hat CSAF Tier 1 measurement (2024 RHSAs) ===")
print(f"Advisories parsed: {n}/{len(files)}")
print(f"With CVE(s): {n_with_cve}/{n} ({100*n_with_cve/n:.1f}%) | distinct CVEs: {len(all_cves)}")
print(f"Tier 1 (CSAF CPE field): {n_with_cpe}/{n} ({100*n_with_cpe/n:.1f}%) advisories with >=1 CPE")
print(f"CPE mentions: {total_cpe_mentions:,} | distinct CPEs: {len(cpe_set)} | CPEs/adv mean={total_cpe_mentions/n:.2f}")
print(f"Categories: {dict(cat_freq)}")
print(f"Severities: {dict(sev_freq)}")
print(f"Distinct CPE vendors: {len(cpe_vendor_freq)} | top: {cpe_vendor_freq.most_common(6)}")
print(f"Sample CPEs: {sorted(cpe_set)[:4]}")
old_fmt = sum(1 for c in cpe_set if c.startswith("cpe:/"))
new_fmt = sum(1 for c in cpe_set if c.startswith("cpe:2.3"))
print(f"CPE format: cpe:/ (2.2)={old_fmt} | cpe:2.3={new_fmt}")
print(f"\nWROTE {OUT} ({n} records)")
# dump distinct CVEs for Tier 3 cross-link
CVE_OUT = EV / "redhat_csaf_2024_cves.txt"
CVE_OUT.write_text("\n".join(sorted(all_cves)) + "\n", encoding="utf-8")
print(f"WROTE {CVE_OUT} ({len(all_cves)} distinct CVEs)")
