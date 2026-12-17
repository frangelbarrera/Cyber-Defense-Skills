#!/usr/bin/env python3
"""Block 12 Siemens: SLOW sample-fetch (150 stratified advisories, 4s pacing, single-threaded).
The WAF 429'd after 874 parallel reqs at 5/s; this paces at 0.25 req/s to stay under the limit.
Sample = every 6th entry from the 874-entry feed (stratified across the full corpus)."""
import collections
import json
import re
import time
import urllib.request
from pathlib import Path
from typing import Any

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/siemens-csaf"
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
FEED = SCRATCH / "ssa-feed-tlp-white.json"

feed = json.loads(FEED.read_text(encoding="utf-8"))
entries = feed.get("feed", {}).get("entry", [])
urls = []
for e in entries:
    eid = e.get("id", "?")
    for link in e.get("link", []) or []:
        h = link.get("href", "") if isinstance(link, dict) else str(link)
        if h.endswith(".json") and "sha512" not in h and ".asc" not in h:
            urls.append((eid, h))
            break
# stratified sample: every 6th entry -> ~146
sample = urls[::6]
print(f"Feed: {len(urls)} advisories | sample (every 6th): {len(sample)}", flush=True)

def fetch_one(eid, url):
    out = SCRATCH / f"{eid}.json"
    if out.exists() and out.stat().st_size > 50:
        return eid, True, out.stat().st_size, "cached"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            data = r.read(_MAX_DOWNLOAD_BYTES + 1)
            if len(data) > _MAX_DOWNLOAD_BYTES:
                raise SystemExit(
                    f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
        out.write_bytes(data)
        return eid, True, len(data), "fetched"
    except Exception as e:
        return eid, False, 0, str(e)[:60]

t0 = time.time()
ok = 0
fail = 0
c429 = 0
for i, (eid, url) in enumerate(sample):
    eid_, o, sz, st = fetch_one(eid, url)
    if o:
        ok += 1
    else:
        fail += 1
        if "429" in st:
            c429 += 1
    if (i+1) % 25 == 0:
        print(f"  {i+1}/{len(sample)} ok={ok} fail={fail} 429={c429} ({time.time()-t0:.0f}s)", flush=True)
    if c429 >= 3:  # WAF re-triggered; abort to avoid prolonged ban
        print(f"  ABORT: 429 re-triggered at {i+1}", flush=True)
        break
    time.sleep(4)
print(f"Fetch done: ok={ok} fail={fail} 429={c429} {time.time()-t0:.0f}s", flush=True)

# Parse fetched sample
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
n_cpe = 0
n_cve = 0
all_cves = set()
total_cpe = 0
cpe_set = set()
cpe_vendor_freq = collections.Counter[Any]()
cat_freq = collections.Counter[Any]()
sev_freq = collections.Counter[Any]()
for eid, _ in sample:
    pf = SCRATCH / f"{eid}.json"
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
    cves = extract_cves(d.get("vulnerabilities", []))
    cpes = extract_cpes(d.get("product_tree", {}))
    for c in cves:
        all_cves.add(c)
    total_cpe += len(cpes)
    for c in cpes:
        cpe_set.add(c)
        m = re.match(r"cpe:/[a-z]:([^:]+)", c) or re.match(r"cpe:2\.3:[a-z]:([^:]+)", c)
        if m:
            cpe_vendor_freq[m.group(1)] += 1
    if cpes:
        n_cpe += 1
    if cves:
        n_cve += 1
    records.append({"ssa": eid, "title": (doc.get("title") or "")[:120], "category": cat,
                    "severity": sev, "cves": cves, "n_cves": len(cves), "cpes": cpes, "n_cpes": len(cpes)})

OUT = EV / "siemens_csaf_sample_parsed.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
CVE_OUT = EV / "siemens_csaf_sample_cves.txt"
CVE_OUT.write_text("\n".join(sorted(all_cves)) + "\n", encoding="utf-8")

n = len(records)
print(f"\n=== Siemens ProductCERT CSAF Tier 1 (sample {n}/{len(sample)}) ===", flush=True)
print(f"With CVE(s): {n_cve}/{n} ({100*n_cve/n:.1f}%) | distinct CVEs: {len(all_cves)}", flush=True)
print(f"Tier 1 (CSAF CPE field): {n_cpe}/{n} ({100*n_cpe/n:.1f}%) advisories with >=1 CPE", flush=True)
print(f"CPE mentions: {total_cpe:,} | distinct CPEs: {len(cpe_set)} | CPEs/adv mean={total_cpe/n:.2f}", flush=True)
print(f"Categories: {dict(cat_freq)}", flush=True)
print(f"Severities: {dict(sev_freq)}", flush=True)
print(f"Distinct CPE vendors: {len(cpe_vendor_freq)} | top: {cpe_vendor_freq.most_common(10)}", flush=True)
print(f"Sample CPEs: {sorted(cpe_set)[:5]}", flush=True)
old_fmt = sum(1 for c in cpe_set if c.startswith("cpe:/"))
new_fmt = sum(1 for c in cpe_set if c.startswith("cpe:2.3"))
print(f"CPE format: cpe:/ (2.2)={old_fmt} | cpe:2.3={new_fmt}", flush=True)
print(f"\nWROTE {OUT} ({n}) + {CVE_OUT} ({len(all_cves)} CVEs)", flush=True)
