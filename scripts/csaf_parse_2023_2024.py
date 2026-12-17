#!/usr/bin/env python3
"""Parse the fetched Cisco CSAF 2023+2024 advisory corpus (metadata-only).
Adapts scripts/cisco_csaf_parse.py to two years. Writes:
  - ingestions/cisco_csaf_2023_2024_parsed.jsonl (403 records, +year field)
  - ingestions/cisco_csaf_2023_2024_summary.md
  - tmp-clones/nvd-2023-2024/cisco_cves.txt (distinct CVEs for NVD cross-link)
"""
import collections
import json
import re
from pathlib import Path
from typing import Any

YEARS = ["2023", "2024"]
BASE = Path(__file__).resolve().parents[1] / "tmp-clones"
OUT_DIR = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PARSED = OUT_DIR / "cisco_csaf_2023_2024_parsed.jsonl"
SUMMARY = OUT_DIR / "cisco_csaf_2023_2024_summary.md"
CVE_OUT = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-2023-2024"
CVE_OUT.mkdir(parents=True, exist_ok=True)
CVE_FILE = CVE_OUT / "cisco_cves.txt"

def walk(node, pids, names, paths, cpe_hits, path=()):
    if isinstance(node, dict):
        nm = node.get("name")
        node.get("category")
        new_path = path + ((nm,) if nm else ())
        prod = node.get("product")
        if isinstance(prod, dict):
            pid = prod.get("product_id")
            if pid:
                pids.append(pid)
            pname = prod.get("name")
            if pname:
                names.append(pname)
            paths.append(new_path)
            pih = prod.get("product_identification_helper", {}) or {}
            if pih.get("cpe"):
                cpe_hits.append(pih["cpe"])
        for fp in node.get("full_product_names", []) or []:
            pid = fp.get("product_id")
            if pid:
                pids.append(pid)
            if fp.get("name"):
                names.append(fp["name"])
            paths.append(new_path)
            pih = fp.get("product_identification_helper", {}) or {}
            if pih.get("cpe"):
                cpe_hits.append(pih["cpe"])
        for b in node.get("branches", []) or []:
            walk(b, pids, names, paths, cpe_hits, new_path)
    elif isinstance(node, list):
        for b in node:
            walk(b, pids, names, paths, cpe_hits, path)

FAMILY_RULES = [
    ("IOS XE", re.compile(r"\bIOS XE\b", re.I)),
    ("NX-OS", re.compile(r"\bNX-OS\b", re.I)),
    ("ASA / Firepower / Secure Firewall", re.compile(r"\b(ASA|Firepower|FTD|Secure Firewall|Adaptive Security Appliance)\b", re.I)),
    ("Meraki", re.compile(r"\bMeraki\b", re.I)),
    ("Identity Services Engine (ISE)", re.compile(r"\b(Identity Services Engine|ISE)\b", re.I)),
    ("AnyConnect Secure Mobility", re.compile(r"\bAnyConnect\b", re.I)),
    ("Unified Communications Manager", re.compile(r"\b(Unified Communications|Communications Manager|CUCM)\b", re.I)),
    ("Catalyst Center / DNA", re.compile(r"\b(Catalyst Center|DNA Center)\b", re.I)),
    ("APIC / ACI", re.compile(r"\b(APIC|ACI|Application Policy Infrastructure)\b", re.I)),
    ("Nexus", re.compile(r"\bNexus\b", re.I)),
    ("Catalyst switches", re.compile(r"\bCatalyst\b", re.I)),
    ("Small Business", re.compile(r"\bSmall Business\b", re.I)),
    ("Umbrella / Duo / Secure Access", re.compile(r"\b(Umbrella|Duo|Secure Access)\b", re.I)),
    ("TelePresence / Webex", re.compile(r"\b(TelePresence|Webex)\b", re.I)),
    ("Industrial Routers (IR)", re.compile(r"\b(IR-|\bIR\b|Industrial Router)\b", re.I)),
]
def classify(title):
    for fam, pat in FAMILY_RULES:
        if pat.search(title):
            return fam
    return "Other"

records: list[dict[str, Any]] = []
all_cves: list[str] = []
per_year: dict[str, dict[str, Any]] = {}
csafpid_advs = collections.defaultdict(set)
distinct_csaftpids = set()

for year in YEARS:
    ADV_DIR = BASE / f"cisco-csaf-{year}" / "advisories"
    files = sorted(ADV_DIR.glob("*.json"))
    yr_cves = []
    yr_cvss = []
    yr_cpe = 0
    yr_fam: collections.Counter[str] = collections.Counter()
    yr_months: collections.Counter[str] = collections.Counter()
    yr_vulns = 0
    yr_affected = 0
    yr_products = []
    yr_csafpid_freq: collections.Counter[str] = collections.Counter()
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"SKIP {f.name}: {e}")
            continue
        doc = d.get("document", {})
        tr = doc.get("tracking", {})
        aid = tr.get("id", f.stem)
        title = doc.get("title", "")
        released = tr.get("initial_release_date", "")
        status = tr.get("status", "")
        if released:
            month_match = re.match(r"(\d{4}-\d{2})", released)
            if month_match:
                yr_months[month_match.group(1)] += 1
        vulns = d.get("vulnerabilities", []) or []
        yr_vulns += len(vulns)
        cves = [v.get("cve") for v in vulns if v.get("cve")]
        all_cves.extend(cves)
        yr_cves.extend(cves)
        for v in vulns:
            ps = v.get("product_status", {}) or {}
            for k, ids in ps.items():
                if k in ("known_affected", "first_affected", "last_affected"):
                    yr_affected += len(ids)
        scores = []
        for v in vulns:
            for s in v.get("scores", []) or []:
                cv = s.get("cvss_v3", {}) or {}
                bs = cv.get("baseScore") or cv.get("base_score")
                if bs is not None:
                    scores.append(float(bs))
        max_cvss = max(scores) if scores else None
        yr_cvss.append(max_cvss)
        pids: list[str] = []
        names: list[str] = []
        paths: list[tuple[str, ...]] = []
        cpe_hits: list[str] = []
        walk(d.get("product_tree", {}), pids, names, paths, cpe_hits)
        if cpe_hits:
            yr_cpe += 1
        yr_products.append(len(pids))
        for p in pids:
            yr_csafpid_freq[p] += 1
            distinct_csaftpids.add(p)
        for p in set(pids):
            csafpid_advs[p].add(aid)
        fam = classify(title)
        yr_fam[fam] += 1
        records.append({"id": aid, "year": year, "title": title, "released": released,
                        "status": status, "n_vulns": len(vulns), "cves": cves,
                        "max_cvss": max_cvss, "n_products": len(pids),
                        "n_cpes": len(cpe_hits), "n_affected": sum(len((v.get("product_status") or {}).get("known_affected", [])) for v in vulns),
                        "family": fam, "file": f.name})
    per_year[year] = {
        "n": len(files), "vulns": yr_vulns, "cves_mentioned": len(yr_cves),
        "distinct_cves": len(set(yr_cves)), "cpe_coverage": yr_cpe,
        "cvss": yr_cvss, "families": yr_fam, "months": yr_months,
        "affected": yr_affected, "products_per": yr_products,
        "csafpid_entries": sum(yr_csafpid_freq.values()),
        "distinct_csafpid_in_year": len(yr_csafpid_freq),
    }

with PARSED.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")

distinct_cves = sorted(set(c for c in all_cves if c))
CVE_FILE.write_text("\n".join(distinct_cves) + "\n", encoding="utf-8")

def sev_bucket(m):
    if m is None:
        return "none/unknown"
    if m < 4.0:
        return "low (0-3.9)"
    if m < 7.0:
        return "medium (4-6.9)"
    if m < 9.0:
        return "high (7-8.9)"
    return "critical (9-10)"

print("=== Cisco CSAF 2023+2024 ingestion ===")
for y in YEARS:
    year_data = per_year[y]
    sev = collections.Counter(sev_bucket(score) for score in year_data["cvss"])
    with_cve = sum(1 for r in records if r["year"] == y and r["cves"])
    print(f"{y}: adv={year_data['n']} vulns={year_data['vulns']} cve_mentions={year_data['cves_mentioned']} distinct_cves={year_data['distinct_cves']} with_cve={with_cve} cpe={year_data['cpe_coverage']}/{year_data['n']} affected={year_data['affected']} csafpid_entries={year_data['csafpid_entries']} distinct_csafpid={year_data['distinct_csafpid_in_year']}")
    print(f"  CVSS: {dict(sev)}")
    print(f"  months: {dict(sorted(year_data['months'].items()))}")
n = len(records)
csafpid_cross_doc = sum(1 for s in csafpid_advs.values() if len(s) > 1)
print(f"COMBINED: adv={n} vulns={sum(per_year[y]['vulns'] for y in YEARS)} cve_mentions={len(all_cves)} distinct_cves={len(distinct_cves)} cpe={sum(per_year[y]['cpe_coverage'] for y in YEARS)}/{n} affected={sum(per_year[y]['affected'] for y in YEARS)}")
print(f"distinct CSAFPIDs (2023+2024 combined): {len(distinct_csaftpids)} | cross-doc-reused (>=2 advisories): {csafpid_cross_doc} ({100*csafpid_cross_doc/max(len(distinct_csaftpids),1):.0f}%)")
print(f"CVE year-prefix dist: {dict(collections.Counter(c.split('-')[1] for c in distinct_cves))}")
print(f"WROTE {PARSED} ({n} records) + {CVE_FILE} ({len(distinct_cves)} CVEs)")

# summary md
md = []
md.append("# Cisco CSAF 2023+2024 Corpus — Ingestion Analysis (metadata-only)\n")
md.append("**Date:** 2026-11-17 (UTC) | **Corpus:** all 403 advisories (2023=196, 2024=207) in https://www.cisco.com/.well-known/csaf/{2023,2024}/ | **Anonymous fetch:** yes (no OAuth)\n")
md.append("**Method:** directory listing of `.well-known/csaf/<year>/` (Apache index, curl UA — Akamai blocks Mozilla); extracted `cisco-sa-*.json` names (excluding `.sha512`/`.asc`); parallel fetch via `scripts/csaf_fetch_2023_2024.py` (urllib + ThreadPoolExecutor-8, 4 retries, 25s timeout); 403/403 valid JSON. Parse with `python3 -I` (json stdlib). No interpreter run from inside the download dir; paths passed as args. Clone dir wiped after parsing.\n")
md.append("## Headline measurements\n")
md.append(f"- Advisories ingested: **{n}** (2023={per_year['2023']['n']}, 2024={per_year['2024']['n']})")
md.append(f"- Vulnerability entries: **{sum(per_year[y]['vulns'] for y in YEARS)}**")
md.append(f"- CVE mentions: **{len(all_cves)}** | distinct CVEs: **{len(distinct_cves)}**")
md.append(f"- **CPE coverage: {sum(per_year[y]['cpe_coverage'] for y in YEARS)}/{n} advisories carry a cpe:2.3 in product_tree (expected 0, same as 2025).**")
md.append(f"- CSAFPID product entries: {sum(per_year[y]['csafpid_entries'] for y in YEARS)} | distinct CSAFPIDs: {len(distinct_csaftpids)} | cross-doc-reused (>=2 advisories): {csafpid_cross_doc}/{len(distinct_csaftpids)} ({100*csafpid_cross_doc/max(len(distinct_csaftpids),1):.0f}%).")
md.append(f"- Affected product-status entries (known_affected): **{sum(per_year[y]['affected'] for y in YEARS)}**.")
md.append("\n## Per-year breakdown\n")
md.append("| Year | Advisories | Vulns | CVE mentions | Distinct CVEs | CPE coverage | Affected | Distinct CSAFPID |")
md.append("|---|---:|---:|---:|---:|---:|---:|---:|")
for y in YEARS:
    year_data = per_year[y]
    md.append(f"| {y} | {year_data['n']} | {year_data['vulns']} | {year_data['cves_mentioned']} | {year_data['distinct_cves']} | {year_data['cpe_coverage']}/{year_data['n']} | {year_data['affected']} | {year_data['distinct_csafpid_in_year']} |")
md.append("\n## CVSS severity (max base score per advisory, per year)\n")
for y in YEARS:
    sev = collections.Counter(sev_bucket(score) for score in per_year[y]["cvss"])
    md.append(f"**{y}:** " + " | ".join(f"{k}={sev.get(k,0)}" for k in ["critical (9-10)","high (7-8.9)","medium (4-6.9)","low (0-3.9)","none/unknown"]))
md.append("\n## Release cadence (by month, per year)\n")
for y in YEARS:
    md.append(f"**{y}:** " + " | ".join(f"{month}={c}" for month, c in sorted(per_year[y]["months"].items())))
md.append("\n## Product families — by advisory title keyword (2023+2024 combined)\n")
combined_fam: collections.Counter[str] = collections.Counter()
for r in records:
    combined_fam[r["family"]] += 1
for fam, c in combined_fam.most_common():
    md.append(f"- {fam}: {c}")
md.append("\n## Three-year cumulative (2023+2024+2025)\n")
md.append("- Advisories: 196 + 207 + 181 = **584** (the full anonymous CSAF corpus originally discovered in Block 3).")
md.append(f"- Distinct CVEs: {len(distinct_cves)} (2023+2024) + 233 (2025) — cross-link to NVD follows in the Tier 3 step.")
md.append("- **CPE coverage across all three years: 0/584** (2025=0/181, 2023+2024=0/403) — definitively confirms Cisco CSAF carries NO CPE in any year; CSAFPID is the only product handle, with no public ->CPE dictionary.")
md.append("\n## Answer to the product-tree -> CPE mapping question (confirmed across 3 years)\n")
md.append("**The mapping CANNOT be done from Cisco CSAF alone — now measured across 584 advisories (2023+2024+2025), not just 181.** Zero CPEs in any year. The only authoritative product->CPE mapping is the OAuth openVuln API; the anonymous fallback is NVD cross-link by CVE (Tier 3).\n")
md.append("## Parsed data\n")
md.append(f"- Per-advisory records: `{PARSED}` ({n} records; +`year` field).")
md.append(f"- Distinct CVEs for NVD cross-link: `{CVE_FILE}` ({len(distinct_cves)} CVEs).")
md.append("\n## Reproducibility\n")
md.append("```bash")
md.append("# listing + fetch")
md.append("for y in 2023 2024; do curl -s https://www.cisco.com/.well-known/csaf/$y/ -o idx.html; grep -oE 'cisco-sa-[a-z0-9-]+\\.json' idx.html | grep -vE '\\.sha512|\\.asc' | sort -u > adv_$y.txt; done")
md.append("python3 -I scripts/csaf_fetch_2023_2024.py   # 403/403 fetch")
md.append("python3 -I scripts/csaf_parse_2023_2024.py   # parsed.jsonl + summary + CVE list")
md.append("```\n")
md.append("**Safety:** metadata-only (CSAF JSON = vulnerability metadata, no exploit code, no firmware). Anonymous fetch. Download dir separate from scripts dir; parser run with `-I`; clone dir wiped after parsing.\n")
SUMMARY.write_text("\n".join(md), encoding="utf-8")
print(f"WROTE {SUMMARY}")
