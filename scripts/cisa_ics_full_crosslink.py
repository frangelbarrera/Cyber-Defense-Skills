#!/usr/bin/env python3
"""Block 10: full-range NVD CPE cross-link for ALL 12,840 CISA ICS CSAF CVEs (1999-2026).
Fetches NVD for the years NOT covered by Block 9 (1999-2021 + 2026; Block 9 did 2022-2025),
reuses Block 9's per-CVE results for 2022-2025, merges, and cross-links the full 12,840 CVE set.
NVD 2.0 REST API anonymous (5 req/30s). Yearly ranges. Resumable. Background-safe."""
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
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-cisa-full-1999_2026"
PAGES = SCRATCH / "pages"
PAGES.mkdir(parents=True, exist_ok=True)
PARSED = EV / "cisa_ics_csaf_parsed.jsonl"
BLOCK9_XL = EV / "cisa_ics_2022_2025_cpe_crosslink.jsonl"

# Quarters to fetch: 1999-2021 + 2026 (2022-2025 reused from Block 9).
# NVD API enforces a 120-consecutive-day max on pub date ranges (121 days -> 404),
# so we use quarterly ranges (~90-92 days) like Block 9.
QUARTERS = []
for y in list(range(1999, 2022)) + [2026]:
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

# ---- Phase 1: fetch NVD for the quarters NOT in Block 9 (resumable) ----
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
    total_results = cnt.get("totalResults", 0)
    npages = (total_results + 1999) // 2000
    total_pages += 1
    print(f"{qname}: {total_results} CVEs / {npages} pages", flush=True)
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
print(f"Phase 1 done: {total_pages} pages present for {len(QUARTERS)} quarters", flush=True)

# ---- Phase 2: build CVE->CPE dict (new pages + Block 9 jsonl) ----
cve_to_cpes = {}
# (a) new NVD pages (1999-2021, 2026)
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
        cpes = []
        for cfg in cve.get("configurations", []) or []:
            for node in cfg.get("nodes", []) or []:
                for cm in node.get("cpeMatch", []) or []:
                    c = cm.get("criteria")
                    if c and c not in cpes:
                        cpes.append(c)
        cve_to_cpes[cid] = cpes
new_dict_n = len(cve_to_cpes)
print(f"Phase 2a: {new_dict_n} CVEs from new NVD pages (1999-2021, 2026)", flush=True)

# (b) Block 9 jsonl (2022-2025 records) — reconstruct cve->cpes
b9_n = 0
if BLOCK9_XL.exists():
    for line in BLOCK9_XL.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("in_nvd"):
            cve_to_cpes[r["cve"]] = r.get("cpes") or []
            b9_n += 1
        else:
            cve_to_cpes.setdefault(r["cve"], [])
print(f"Phase 2b: +{b9_n} CVEs from Block 9 (2022-2025, in-NVD) | dict total: {len(cve_to_cpes)}", flush=True)

# ---- Phase 3: cross-link all 12,840 CISA ICS CVEs ----
all_cves = set()
for line in PARSED.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    for c in json.loads(line).get("cves", []):
        if c:
            all_cves.add(c)
all_cves_sorted = sorted(all_cves)
print(f"Phase 3: cross-linking {len(all_cves_sorted)} distinct CISA ICS CVEs", flush=True)

records = []
in_nvd = 0
with_cpe = 0
total_cpes = 0
not_in_nvd = 0
cpe_per_cve = []
cpe_vendor_freq = collections.Counter[Any]()
per_prefix = collections.Counter[Any]()
per_prefix_in = collections.Counter[Any]()
per_prefix_cpe = collections.Counter[Any]()
for cve in all_cves_sorted:
    ypf = cve.split("-")[1] if "-" in cve else "?"
    per_prefix[ypf] += 1
    looked_up_cpes = cve_to_cpes.get(cve)
    if looked_up_cpes is None:
        records.append({"cve": cve, "in_nvd": False, "cpes": [], "n_cpes": 0, "year_prefix": ypf})
        cpe_per_cve.append(0)
        not_in_nvd += 1
        continue
    in_nvd += 1
    per_prefix_in[ypf] += 1
    ccount = len(looked_up_cpes)
    cpe_per_cve.append(ccount)
    total_cpes += ccount
    if ccount > 0:
        with_cpe += 1
        per_prefix_cpe[ypf] += 1
        for c in looked_up_cpes:
            parts = c.split(":")
            if len(parts) >= 5:
                cpe_vendor_freq[parts[3]] += 1
    records.append({"cve": cve, "in_nvd": True, "cpes": looked_up_cpes, "n_cpes": ccount, "year_prefix": ypf})

OUT = EV / "cisa_ics_full_1999_2026_cpe_crosslink.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(all_cves)
print(f"\n=== FULL-RANGE cross-link ({n} CISA ICS CVEs 1999-2026 -> NVD) ===", flush=True)
print(f"In NVD: {in_nvd}/{n} ({100*in_nvd/n:.1f}%) | with CPE: {with_cpe}/{n} ({100*with_cpe/n:.1f}%) | Awaiting (in-NVD no CPE): {in_nvd-with_cpe} | not in NVD: {not_in_nvd}", flush=True)
print(f"CPE mentions: {total_cpes:,} | CPEs/CVE mean={statistics.mean(cpe_per_cve):.1f} median={statistics.median(cpe_per_cve)} max={max(cpe_per_cve)} | distinct vendors: {len(cpe_vendor_freq)}", flush=True)
print("per-year-prefix (distinct CVEs | in-NVD | with-CPE):", flush=True)
for y in sorted(per_prefix):
    print(f"  {y}: {per_prefix[y]} | {per_prefix_in[y]} | {per_prefix_cpe[y]}", flush=True)
print("top 15 CPE vendors:", flush=True)
for v, c in cpe_vendor_freq.most_common(15):
    print(f"  {c:6d}  {v}", flush=True)
# ICS-vendor share
ics_vendors = {"siemens","rockwellautomation","mitsubishielectric","abb","schneider","hitachi","delta","advantech","moxa","yokogawa","honeywell","emerson","fuji","philips","omron","codesys"}
ics_cpes = sum(c for v, c in cpe_vendor_freq.items() if v in ics_vendors)
print(f"ICS-vendor CPE mentions: {ics_cpes}/{total_cpes} ({100*ics_cpes/max(total_cpes,1):.1f}%)", flush=True)
print(f"\nWROTE {OUT} ({n} records)", flush=True)
