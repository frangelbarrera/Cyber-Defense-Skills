#!/usr/bin/env python3
"""Tier 3 NVD CPE cross-link for CISA ICS CSAF CVEs (2022-2025 prefix subset).
NVD 2.0 REST API anonymous (5 req/30s, no key). Resumable. Background-safe.
Fetches 16 quarterly ranges (2022-2025), cross-links the 6,324 CISA ICS CVEs."""
import collections
import json
import statistics
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

YEARS = ["2022","2023","2024","2025"]
RANGE = "2022_2025"
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "Mozilla/5.0 (X11; Linux x86_64) andromeda-research"
PAGES = Path(__file__).resolve().parents[1] / f"tmp-clones/nvd-cisa-{RANGE}/pages"
PAGES.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
CISA_CVES = Path(__file__).resolve().parents[1] / f"tmp-clones/nvd-cisa-{RANGE}/cisa_ics_cves.txt"

QUARTERS = []
for y in YEARS:
    for q, (ms, me) in enumerate([("01-01","03-31"),("04-01","06-30"),("07-01","09-30"),("10-01","12-31")], 1):
        QUARTERS.append((f"{y}q{q}", f"{y}-{ms}T00:00:00.000", f"{y}-{me}T23:59:59.999"))

def fetch(url, retries=4):
    for a in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                return json.loads(r.read(_MAX_DOWNLOAD_BYTES + 1).decode("utf-8"))
        except Exception as e:
            print(f"  retry {a+1}: {e}", flush=True)
            time.sleep(30)
    return None

def page_url(start, end, idx):
    q = urllib.parse.urlencode({"pubStartDate": start, "pubEndDate": end,
                                "resultsPerPage": 2000, "startIndex": idx * 2000})
    return f"{BASE}?{q}"

total_pages = 0
for qname, start, end in QUARTERS:
    p0 = PAGES / f"{qname}_p0.json"
    if p0.exists() and p0.stat().st_size > 100:
        cnt = json.loads(p0.read_text(encoding="utf-8"))
    else:
        cnt = fetch(page_url(start, end, 0))
        if not cnt:
            print(f"{qname}: count fetch FAILED", flush=True)
            continue
        p0.write_text(json.dumps(cnt), encoding="utf-8")
        time.sleep(7)
    total = cnt.get("totalResults", 0)
    npages = (total + 1999) // 2000
    total_pages += 1
    print(f"{qname}: {total} CVEs / {npages} pages", flush=True)
    for i in range(1, npages):
        pf = PAGES / f"{qname}_p{i}.json"
        if pf.exists() and pf.stat().st_size > 100:
            total_pages += 1
            continue
        pg = fetch(page_url(start, end, i))
        if pg:
            pf.write_text(json.dumps(pg), encoding="utf-8")
            total_pages += 1
            if i % 5 == 0:
                print(f"  {qname} page {i+1}/{npages}", flush=True)
        time.sleep(7)
print(f"pages present: {total_pages}", flush=True)

cve_to_cpes = {}
for pf in sorted(PAGES.glob("*.json")):
    try:
        d = json.loads(pf.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"SKIP {pf.name}: {e}")
        continue
    for v in d.get("vulnerabilities", []) or []:
        cve = v.get("cve", {})
        cid = cve.get("id")
        if not cid:
            continue
        fetched_cpes = []
        for cfg in cve.get("configurations", []) or []:
            for node in cfg.get("nodes", []) or []:
                for cm in node.get("cpeMatch", []) or []:
                    c = cm.get("criteria")
                    if c and c not in fetched_cpes:
                        fetched_cpes.append(c)
        cve_to_cpes[cid] = fetched_cpes
print(f"NVD CVE->CPE dict: {len(cve_to_cpes)} CVEs", flush=True)

cisa_cves = [line.strip() for line in CISA_CVES.read_text().splitlines() if line.strip()]
records = []
in_nvd = 0
with_cpe = 0
total_cpes = 0
ics_vendor_cpes = 0
cpe_vendor_freq = collections.Counter[Any]()
cpe_per_cve = []
for cve in cisa_cves:
    cpes: list[str] | None = cve_to_cpes.get(cve)
    if cpes is None:
        records.append({"cve": cve, "in_nvd": False, "cpes": [], "n_cpes": 0})
        cpe_per_cve.append(0)
        continue
    in_nvd += 1
    ccount = len(cpes)
    cpe_per_cve.append(ccount)
    total_cpes += ccount
    if ccount > 0:
        with_cpe += 1
    for c in cpes:
        parts = c.split(":")
        if len(parts) >= 5:
            cpe_vendor_freq[parts[3]] += 1
    records.append({"cve": cve, "in_nvd": True, "cpes": cpes, "n_cpes": ccount})

OUT = EV / "cisa_ics_2022_2025_cpe_crosslink.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(cisa_cves)
print(f"\n=== Tier 3 cross-link ({n} CISA ICS CVEs 2022-2025 -> NVD) ===", flush=True)
print(f"In NVD: {in_nvd}/{n} ({100*in_nvd/n:.1f}%) | with CPE: {with_cpe}/{n} ({100*with_cpe/n:.1f}%) | no CPE (in NVD): {in_nvd-with_cpe} | not in NVD: {n-in_nvd}", flush=True)
print(f"Total CPE mentions: {total_cpes:,} | CPEs/CVE mean={statistics.mean(cpe_per_cve):.1f} median={statistics.median(cpe_per_cve)} max={max(cpe_per_cve)}", flush=True)
print(f"distinct CPE vendors: {len(cpe_vendor_freq)}", flush=True)
print("Top 15 CPE vendors (CISA ICS cross-link):", flush=True)
for v, c in cpe_vendor_freq.most_common(15):
    print(f"  {c:6d}  {v}", flush=True)
print(f"\nWROTE {OUT} ({n} records)", flush=True)
