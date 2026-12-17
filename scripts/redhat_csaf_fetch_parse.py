#!/usr/bin/env python3
"""Block 11: Red Hat CSAF Tier 1 CPE measurement — fetch all 2024 RHSAs, parse CSAF CPE field.
Red Hat populates product_identification_helper.cpe (unlike Cisco 0% / CISA ICS 0.07%).
Fetches 2,924 RHSAs from security.access.redhat.com/data/csaf/v2/advisories/2024/ in parallel,
parses each for CVEs + CSAF CPE (Tier 1), writes per-advisory jsonl + summary."""
import collections
import json
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
BASE = "https://security.access.redhat.com/data/csaf/v2/advisories/2024/"
SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/redhat-csaf/2024"
SCRATCH.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
LISTING = Path(__file__).resolve().parents[1] / "tmp-clones/redhat-csaf/listings/2024.html"

# extract RHSA urls from listing
rhsas = sorted(set(re.findall(r'href="(rhsa-2024_[0-9]+\.json)"', LISTING.read_text())))
print(f"RHSA-2024 files in listing: {len(rhsas)}", flush=True)

def fetch_one(fn):
    out = SCRATCH / fn
    if out.exists() and out.stat().st_size > 50:
        return fn, True, out.stat().st_size
    url = BASE + fn
    for _a in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                data = r.read(_MAX_DOWNLOAD_BYTES + 1)
                if len(data) > _MAX_DOWNLOAD_BYTES:
                    raise SystemExit(
                        f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
            out.write_bytes(data)
            return fn, True, len(data)
        except Exception:
            time.sleep(2)
    return fn, False, 0

# Phase 1: parallel fetch (16 workers, 0.15s pacing)
t0 = time.time()
done = 0
fail = 0
with ThreadPoolExecutor(max_workers=16) as ex:
    futs = {}
    for fn in rhsas:
        futs[ex.submit(fetch_one, fn)] = fn
        time.sleep(0.15)  # pace submissions
    for fu in as_completed(futs):
        fn, ok, sz = fu.result()
        done += 1
        if not ok:
            fail += 1
        if done % 200 == 0:
            print(f"  fetched {done}/{len(rhsas)} fail={fail} ({(time.time()-t0):.0f}s)", flush=True)
print(f"Phase 1 fetch: {done} done, {fail} fail, {time.time()-t0:.0f}s", flush=True)

# Phase 2: parse all fetched RHSAs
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
for fn in rhsas:
    pf = SCRATCH / fn
    if not pf.exists() or pf.stat().st_size < 50:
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
    vs = d.get("vulnerabilities", [])
    cves = extract_cves(vs)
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
    records.append({"rhsa": fn.replace(".json",""), "title": (doc.get("title") or "")[:120],
                    "category": cat, "severity": sev, "cves": cves, "n_cves": len(cves),
                    "cpes": cpes, "n_cpes": len(cpes)})

OUT = EV / "redhat_csaf_2024_parsed.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(records)
print("\n=== Red Hat CSAF Tier 1 measurement (2024 RHSAs) ===", flush=True)
print(f"Advisories parsed: {n}/{len(rhsas)}", flush=True)
print(f"With CVE(s): {n_with_cve}/{n} ({100*n_with_cve/n:.1f}%) | distinct CVEs: {len(all_cves)}", flush=True)
print(f"Tier 1 (CSAF CPE field): {n_with_cpe}/{n} ({100*n_with_cpe/n:.1f}%) advisories with >=1 CPE", flush=True)
print(f"CPE mentions: {total_cpe_mentions:,} | distinct CPEs: {len(cpe_set)} | CPEs/adv mean={total_cpe_mentions/n:.1f}", flush=True)
print(f"Categories: {dict(cat_freq)}", flush=True)
print(f"Severities: {dict(sev_freq)}", flush=True)
print(f"Distinct CPE vendors: {len(cpe_vendor_freq)} | top:", cpe_vendor_freq.most_common(8), flush=True)
print(f"Sample CPEs: {sorted(cpe_set)[:5]}", flush=True)
# cpe format breakdown
old_fmt = sum(1 for c in cpe_set if c.startswith("cpe:/"))
new_fmt = sum(1 for c in cpe_set if c.startswith("cpe:2.3"))
print(f"CPE format: cpe:/ (2.2)={old_fmt} | cpe:2.3={new_fmt}", flush=True)
print(f"\nWROTE {OUT} ({n} records)", flush=True)
