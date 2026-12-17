#!/usr/bin/env python3
"""Tier 3 NVD CPE cross-link for the 539 Cisco CSAF 2023+2024 CVEs.
Fetches NVD 2.0 API 2023+2024 (8 quarterly ranges, resumable) + cross-links.
Adapts scripts/nvd_cpe_crosslink.py. Metadata-only; anonymous; defensive."""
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
PAGES = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-2023-2024/pages"
PAGES.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
CISCO_CVES = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-2023-2024/cisco_cves.txt"

QUARTERS = [
    ("2023q1", "2023-01-01T00:00:00.000", "2023-03-31T23:59:59.999"),
    ("2023q2", "2023-04-01T00:00:00.000", "2023-06-30T23:59:59.999"),
    ("2023q3", "2023-07-01T00:00:00.000", "2023-09-30T23:59:59.999"),
    ("2023q4", "2023-10-01T00:00:00.000", "2023-12-31T23:59:59.999"),
    ("2024q1", "2024-01-01T00:00:00.000", "2024-03-31T23:59:59.999"),
    ("2024q2", "2024-04-01T00:00:00.000", "2024-06-30T23:59:59.999"),
    ("2024q3", "2024-07-01T00:00:00.000", "2024-09-30T23:59:59.999"),
    ("2024q4", "2024-10-01T00:00:00.000", "2024-12-31T23:59:59.999"),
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

# ---- resumable fetch ----
total_pages = 0
for qname, start, end in QUARTERS:
    # count via page 0 (or resume)
    p0 = PAGES / f"{qname}_p0.json"
    if p0.exists() and p0.stat().st_size > 100:
        cnt = json.loads(p0.read_text(encoding="utf-8"))
    else:
        cnt = fetch(page_url(start, end, 0))
        if not cnt:
            print(f"{qname}: count fetch FAILED")
            continue
        p0.write_text(json.dumps(cnt), encoding="utf-8")
        time.sleep(7)
    total = cnt.get("totalResults", 0)
    npages = (total + 1999) // 2000
    total_pages += 1
    print(f"{qname}: {total} CVEs / {npages} pages")
    for i in range(1, npages):
        pf = PAGES / f"{qname}_p{i}.json"
        if pf.exists() and pf.stat().st_size > 100:
            total_pages += 1
            continue
        pg = fetch(page_url(start, end, i))
        if pg:
            pf.write_text(json.dumps(pg), encoding="utf-8")
            total_pages += 1
            if i % 4 == 0:
                print(f"  {qname} page {i+1}/{npages}")
        time.sleep(7)
print(f"pages present: {total_pages}")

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

# ---- cross-link the 539 Cisco CVEs ----
cisco_cves = [line.strip() for line in CISCO_CVES.read_text().splitlines() if line.strip()]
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

OUT = EV / "cisco_csaf_2023_2024_cpe_crosslink.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(cisco_cves)
print(f"\n=== Tier 3 cross-link ({n} Cisco 2023+2024 CVEs -> NVD) ===")
print(f"In NVD: {in_nvd}/{n} ({100*in_nvd/n:.1f}%) | with CPE: {with_cpe}/{n} ({100*with_cpe/n:.1f}%) | no CPE: {n-in_nvd} in-NVD-no-CPE={in_nvd-with_cpe}")
print(f"Total CPE mentions: {total_cpes} | Cisco-vendor: {cisco_vendor_cpes} ({100*cisco_vendor_cpes/max(total_cpes,1):.1f}%) | third-party: {third_party_cpes} ({100*third_party_cpes/max(total_cpes,1):.1f}%)")
nonzero = [x for x in cpe_per_cve if x]
print(f"CPEs/CVE (all): mean={statistics.mean(cpe_per_cve):.1f} median={statistics.median(cpe_per_cve)} max={max(cpe_per_cve)}")
print(f"distinct CPE vendors: {len(cpe_vendor_freq)}")
print("Top 10 CPE vendors:")
for v, c in cpe_vendor_freq.most_common(10):
    print(f"  {c:6d}  {v}")
print(f"\nWROTE {OUT} ({n} records)")
