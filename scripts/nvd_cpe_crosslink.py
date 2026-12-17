#!/usr/bin/env python3
"""Tier 3: fetch NVD 2.0 API 2025 CVEs (4 quarterly date-ranges, paginated) and
cross-link the 233 Cisco CSAF CVEs to their NVD CPE configurations.

NVD 2.0 API: anonymous, 5 req / 30s rolling (no key). date-range max 120 days
-> split 2025 into 4 quarters. resultsPerPage=2000 (max). 7s sleep between calls.
Writes each page to tmp-clones/nvd-2025/pages/, then parses locally: builds
CVE -> [cpe:2.3...] dict, filters the 233 Cisco CVEs, writes crosslink jsonl +
prints stats. Metadata-only; anonymous; defensive.
"""
import collections
import json
import statistics
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "Mozilla/5.0 (X11; Linux x86_64) andromeda-research"
PAGES = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-2025/pages"
PAGES.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
CISCO_CVES_FILE = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-2025/cisco_cves.txt"

QUARTERS = [
    ("q1", "2025-01-01T00:00:00.000", "2025-03-31T23:59:59.999"),
    ("q2", "2025-04-01T00:00:00.000", "2025-06-30T23:59:59.999"),
    ("q3", "2025-07-01T00:00:00.000", "2025-09-30T23:59:59.999"),
    ("q4", "2025-10-01T00:00:00.000", "2025-12-31T23:59:59.999"),
]

def fetch(url, retries=4):
    for a in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                return json.loads(r.read(_MAX_DOWNLOAD_BYTES + 1).decode("utf-8"))
        except Exception as e:
            print(f"  retry {a+1}: {e}")
            time.sleep(30)
    return None

def page_url(start, end, idx):
    q = urllib.parse.urlencode({
        "pubStartDate": start, "pubEndDate": end,
        "resultsPerPage": 2000, "startIndex": idx * 2000,
    })
    return f"{BASE}?{q}"

# ---- fetch all 2025 pages ----
total_pages = 0
for qname, start, end in QUARTERS:
    cnt = fetch(page_url(start, end, 0))
    if not cnt:
        print(f"{qname}: count fetch FAILED")
        continue
    total = cnt.get("totalResults", 0)
    npages = (total + 1999) // 2000
    print(f"{qname}: {total} CVEs / {npages} pages")
    # save page 0
    (PAGES / f"{qname}_p0.json").write_text(json.dumps(cnt), encoding="utf-8")
    total_pages += 1
    time.sleep(7)
    for i in range(1, npages):
        pg = fetch(page_url(start, end, i))
        if pg:
            (PAGES / f"{qname}_p{i}.json").write_text(json.dumps(pg), encoding="utf-8")
            total_pages += 1
            if i % 3 == 0:
                print(f"  {qname} page {i+1}/{npages}")
        time.sleep(7)
print(f"fetched {total_pages} pages")

# ---- parse: build CVE -> CPE list ----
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
print(f"NVD CVE->CPE dict: {len(cve_to_cpes)} CVEs")

# ---- cross-link the 233 Cisco CVEs ----
cisco_cves = [line.strip() for line in CISCO_CVES_FILE.read_text().splitlines() if line.strip()]
records = []
in_nvd = 0
with_cpe = 0
total_cpes = 0
cisco_vendor_cpes = 0
third_party_cpes = 0
cpe_vendor_freq = collections.Counter[Any]()
cpe_per_cve = []
for cve in cisco_cves:
    cpes: list[str] | None = cve_to_cpes.get(cve)
    if cpes is None:
        records.append({"cve": cve, "in_nvd": False, "cpes": [], "n_cpes": 0,
                        "cisco_cpes": 0, "third_party_cpes": 0})
        cpe_per_cve.append(0)
        continue
    in_nvd += 1
    ccount = len(cpes)
    cpe_per_cve.append(ccount)
    total_cpes += ccount
    cv = sum(1 for c in cpes if len(c.split(":")) > 3 and c.split(":")[3].lower() == "cisco")
    tpv = ccount - cv
    if ccount > 0:
        with_cpe += 1
    cisco_vendor_cpes += cv
    third_party_cpes += tpv
    for c in cpes:
        parts = c.split(":")
        if len(parts) >= 5:
            cpe_vendor_freq[parts[3]] += 1
    records.append({"cve": cve, "in_nvd": True, "cpes": cpes, "n_cpes": ccount,
                    "cisco_cpes": cv, "third_party_cpes": tpv})

OUT = EV / "cisco_csaf_2025_cpe_crosslink.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(cisco_cves)
print(f"\n=== Tier 3 cross-link results ({n} Cisco CVEs) ===")
print(f"In NVD (have a record): {in_nvd}/{n} ({100*in_nvd/n:.1f}%)")
print(f"With >=1 CPE in NVD: {with_cpe}/{n} ({100*with_cpe/n:.1f}%)")
print(f"Not in NVD: {n-in_nvd}")
print(f"Total CPE mentions (across Cisco CVEs): {total_cpes}")
print(f"CPEs per CVE (in-NVD only): mean={statistics.mean([x for x in cpe_per_cve if True]):.1f} median={statistics.median(cpe_per_cve)} max={max(cpe_per_cve)}")
print(f"Cisco-vendor CPEs (cpe:2.3:...:cisco:): {cisco_vendor_cpes} ({100*cisco_vendor_cpes/max(total_cpes,1):.1f}%)")
print(f"Third-party-vendor CPEs: {third_party_cpes} ({100*third_party_cpes/max(total_cpes,1):.1f}%)")
print(f"distinct CPE vendors: {len(cpe_vendor_freq)}")
print("Top 12 CPE vendors (by mention):")
for v, c in cpe_vendor_freq.most_common(12):
    print(f"  {c:5d}  {v}")
print(f"\nWROTE {OUT} ({n} records)")
