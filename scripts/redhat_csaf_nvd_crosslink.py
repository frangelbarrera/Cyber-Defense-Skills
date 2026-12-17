#!/usr/bin/env python3
"""Block 11 Tier 3: NVD CPE cross-link for the 3,026 distinct CVEs in Red Hat 2024 RHSAs.
Builds cve->CPE dict from the 160 NVD pages (2020-2026) + fetches the ~7 pre-2020 CVEs
individually (cveId param), cross-links all Red Hat CVEs, writes jsonl + Tier 3 summary."""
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
PAGES = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-redhat-2020_2026/pages"
CVE_TXT = EV / "redhat_csaf_2024_cves.txt"

# Phase 1: build cve->CPE dict from 160 NVD pages
cve_to_cpes = {}
for pf in sorted(PAGES.glob("*.json")):
    try:
        d = json.loads(pf.read_text(encoding="utf-8"))
    except Exception:  # noqa: S112 -- malformed rows are deliberately skipped while aggregating curated inputs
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
print(f"Phase 1: {len(cve_to_cpes)} CVEs in NVD dict (2020-2026 pages)", flush=True)

# Phase 2: fetch pre-2020 Red Hat CVEs individually (cveId param)
cves = [line.strip() for line in CVE_TXT.read_text().splitlines() if line.strip()]
pre = [c for c in cves if c.split("-")[1].isdigit() and int(c.split("-")[1]) < 2020]
print(f"Phase 2: {len(pre)} pre-2020 CVEs to fetch individually", flush=True)
def fetch_cve(cve):
    url = f"{BASE}?cveId={urllib.parse.quote(cve)}"
    for _a in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                return json.loads(r.read(_MAX_DOWNLOAD_BYTES + 1).decode("utf-8"))
        except Exception:
            time.sleep(15)
    return None
for cve in pre:
    if cve in cve_to_cpes:
        continue
    d = fetch_cve(cve)
    if d:
        for v in d.get("vulnerabilities", []) or []:
            cc = v.get("cve", {})
            if cc.get("id") == cve:
                fetched_cpes = []
                for cfg in cc.get("configurations", []) or []:
                    for node in cfg.get("nodes", []) or []:
                        for cm in node.get("cpeMatch", []) or []:
                            c = cm.get("criteria")
                            if c and c not in fetched_cpes:
                                fetched_cpes.append(c)
                cve_to_cpes[cve] = fetched_cpes
    time.sleep(7)
print(f"Phase 2 done: dict now {len(cve_to_cpes)} CVEs", flush=True)

# Phase 3: cross-link all Red Hat CVEs
records = []
in_nvd = 0
with_cpe = 0
total_cpes = 0
not_in_nvd = 0
cpe_per_cve = []
per_year = collections.Counter[Any]()
per_year_cpe = collections.Counter[Any]()
for cve in cves:
    ypf = cve.split("-")[1] if "-" in cve else "?"
    per_year[ypf] += 1
    cpes: list[str] | None = cve_to_cpes.get(cve)
    if cpes is None:
        records.append({"cve": cve, "in_nvd": False, "cpes": [], "n_cpes": 0, "year_prefix": ypf})
        cpe_per_cve.append(0)
        not_in_nvd += 1
        continue
    in_nvd += 1
    ccount = len(cpes)
    cpe_per_cve.append(ccount)
    total_cpes += ccount
    if ccount > 0:
        with_cpe += 1
        per_year_cpe[ypf] += 1
    records.append({"cve": cve, "in_nvd": True, "cpes": cpes, "n_cpes": ccount, "year_prefix": ypf})

OUT = EV / "redhat_csaf_2024_nvd_crosslink.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in records:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(cves)
print(f"\n=== Red Hat CSAF Tier 3 NVD cross-link ({n} CVEs -> NVD) ===", flush=True)
print(f"In NVD: {in_nvd}/{n} ({100*in_nvd/n:.1f}%) | with CPE: {with_cpe}/{n} ({100*with_cpe/n:.1f}%) | Awaiting: {in_nvd-with_cpe} | not-in-NVD: {not_in_nvd}", flush=True)
print(f"CPE mentions: {total_cpes:,} | CPEs/CVE mean={statistics.mean(cpe_per_cve):.1f} median={statistics.median(cpe_per_cve)} max={max(cpe_per_cve)}", flush=True)
print("per-year (CVEs | with-CPE):", flush=True)
for y in sorted(per_year):
    print(f"  {y}: {per_year[y]} | {per_year_cpe[y]}", flush=True)
print(f"\nWROTE {OUT} ({n} records)", flush=True)
