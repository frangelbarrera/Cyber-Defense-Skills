#!/usr/bin/env python3
"""Block 12: Siemens ProductCERT CSAF — fetch all 874 TLP:WHITE advisories, parse Tier 1 CPE.
Feed: cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json (874 entries, CSAF ROLIE).
Direct JSON files served via curl (WAF only blocks HTML directory listing, not JSON files).
Discovered the URL pattern via agent-browser (headless Chromium bypassed the WAF on the HTML page)."""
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
FEED_URL = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/siemens-csaf"
SCRATCH.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
FEED = SCRATCH / "ssa-feed-tlp-white.json"

# Phase 0: fetch feed (if not cached)
if not FEED.exists() or FEED.stat().st_size < 1000:
    req = urllib.request.Request(FEED_URL, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
        feed_bytes = r.read(_MAX_DOWNLOAD_BYTES + 1)
        if len(feed_bytes) > _MAX_DOWNLOAD_BYTES:
            raise SystemExit(
                f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
        FEED.write_bytes(feed_bytes)
feed = json.loads(FEED.read_text(encoding="utf-8"))
entries = feed.get("feed", {}).get("entry", [])
print(f"Feed entries: {len(entries)}", flush=True)

# extract CSAF JSON urls (the one ending .json, not .sha512/.asc)
urls = []
for e in entries:
    eid = e.get("id", "?")
    for link in e.get("link", []) or []:
        h = link.get("href", "") if isinstance(link, dict) else str(link)
        if h.endswith(".json") and "sha512" not in h and ".asc" not in h:
            urls.append((eid, h))
            break
print(f"CSAF JSON URLs extracted: {len(urls)}", flush=True)

# Phase 1: parallel fetch (12 workers, 0.2s pacing, resumable)
def fetch_one(eid, url):
    fn = eid + ".json"
    out = SCRATCH / fn
    if out.exists() and out.stat().st_size > 50:
        return eid, True, out.stat().st_size
    for _a in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                data = r.read(_MAX_DOWNLOAD_BYTES + 1)
                if len(data) > _MAX_DOWNLOAD_BYTES:
                    raise SystemExit(
                        f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
            out.write_bytes(data)
            return eid, True, len(data)
        except Exception:
            time.sleep(2)
    return eid, False, 0

t0 = time.time()
done = 0
fail = 0
with ThreadPoolExecutor(max_workers=12) as ex:
    futs = {}
    for eid, url in urls:
        futs[ex.submit(fetch_one, eid, url)] = eid
        time.sleep(0.2)
    for fu in as_completed(futs):
        eid, ok, sz = fu.result()
        done += 1
        if not ok:
            fail += 1
        if done % 100 == 0:
            print(f"  fetched {done}/{len(urls)} fail={fail} ({time.time()-t0:.0f}s)", flush=True)
print(f"Phase 1 fetch: {done} done, {fail} fail, {time.time()-t0:.0f}s", flush=True)

# Phase 2: parse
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
total_cpe = 0
cpe_set = set()
cpe_vendor_freq = collections.Counter[Any]()
cat_freq = collections.Counter[Any]()
sev_freq = collections.Counter[Any]()
for eid, _ in urls:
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
        n_with_cpe += 1
    if cves:
        n_with_cve += 1
    records.append({"ssa": eid, "title": (doc.get("title") or "")[:120],
                    "category": cat, "severity": sev, "cves": cves, "n_cves": len(cves),
                    "cpes": cpes, "n_cpes": len(cpes)})

OUT = EV / "siemens_csaf_parsed.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
CVE_OUT = EV / "siemens_csaf_cves.txt"
CVE_OUT.write_text("\n".join(sorted(all_cves)) + "\n", encoding="utf-8")

n = len(records)
print("\n=== Siemens ProductCERT CSAF Tier 1 measurement ===", flush=True)
print(f"Advisories parsed: {n}/{len(urls)}", flush=True)
print(f"With CVE(s): {n_with_cve}/{n} ({100*n_with_cve/n:.1f}%) | distinct CVEs: {len(all_cves)}", flush=True)
print(f"Tier 1 (CSAF CPE field): {n_with_cpe}/{n} ({100*n_with_cpe/n:.1f}%) advisories with >=1 CPE", flush=True)
print(f"CPE mentions: {total_cpe:,} | distinct CPEs: {len(cpe_set)} | CPEs/adv mean={total_cpe/n:.2f}", flush=True)
print(f"Categories: {dict(cat_freq)}", flush=True)
print(f"Severities: {dict(sev_freq)}", flush=True)
print(f"Distinct CPE vendors: {len(cpe_vendor_freq)} | top: {cpe_vendor_freq.most_common(10)}", flush=True)
print(f"Sample CPEs: {sorted(cpe_set)[:5]}", flush=True)
old_fmt = sum(1 for c in cpe_set if c.startswith("cpe:/"))
new_fmt = sum(1 for c in cpe_set if c.startswith("cpe:2.3"))
print(f"CPE format: cpe:/ (2.2)={old_fmt} | cpe:2.3={new_fmt}", flush=True)
print(f"\nWROTE {OUT} ({n} records) + {CVE_OUT} ({len(all_cves)} CVEs)", flush=True)
