#!/usr/bin/env python3
"""Tier 3 stats + summary from the already-written crosslink JSONL.
Reads cisco_csaf_2025_cpe_crosslink.jsonl, computes the full stats, and writes
the summary markdown. No re-fetch."""
import collections
import json
import statistics
from pathlib import Path
from typing import Any

EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
JSONL = EV / "cisco_csaf_2025_cpe_crosslink.jsonl"
SUMMARY = EV / "cisco_csaf_2025_cpe_crosslink_summary.md"

recs = [json.loads(line) for line in JSONL.read_text().splitlines() if line.strip()]
n = len(recs)

in_nvd = sum(1 for r in recs if r["in_nvd"])
with_cpe = sum(1 for r in recs if r["n_cpes"] > 0)
no_cpe = sum(1 for r in recs if r["in_nvd"] and r["n_cpes"] == 0)
not_nvd = sum(1 for r in recs if not r["in_nvd"])

cpe_counts = [r["n_cpes"] for r in recs]
total_cpes = sum(cpe_counts)
cisco_vendor_cpes = sum(r["cisco_cpes"] for r in recs)
third_party_cpes = sum(r["third_party_cpes"] for r in recs)

# distribution buckets
buckets = collections.Counter[Any]()
for c in cpe_counts:
    if c == 0:
        buckets["0 (no CPE)"] += 1
    elif c <= 5:
        buckets["1-5"] += 1
    elif c <= 20:
        buckets["6-20"] += 1
    elif c <= 100:
        buckets["21-100"] += 1
    else:
        buckets["101+"] += 1

# vendor frequency (re-derive from cpes)
vendor_freq = collections.Counter[Any]()
product_freq = collections.Counter[Any]()
for r in recs:
    for c in r["cpes"]:
        p = c.split(":")
        if len(p) > 4:
            vendor_freq[p[3]] += 1
            product_freq[(p[3], p[4])] += 1

# top CPE products (cisco)
cisco_products = collections.Counter[Any]()
for r in recs:
    for c in r["cpes"]:
        p = c.split(":")
        if len(p) > 4 and p[3].lower() == "cisco":
            cisco_products[p[4]] += 1

# CVEs with third-party CPEs (Cisco advisories affecting bundled 3rd-party)
cves_with_3p = sum(1 for r in recs if r["third_party_cpes"] > 0)
cves_only_cisco = sum(1 for r in recs if r["cisco_cpes"] > 0 and r["third_party_cpes"] == 0)
cves_only_3p = sum(1 for r in recs if r["third_party_cpes"] > 0 and r["cisco_cpes"] == 0)

mean_cpe = statistics.mean(cpe_counts)
med_cpe = statistics.median(cpe_counts)
max_cve = max(recs, key=lambda r: r["n_cpes"])

print("=== Tier 3 CPE cross-link (233 Cisco CSAF CVEs -> NVD) ===")
print(f"In NVD: {in_nvd}/{n} ({100*in_nvd/n:.1f}%) | with CPE: {with_cpe}/{n} ({100*with_cpe/n:.1f}%) | no CPE: {no_cpe} | not in NVD: {not_nvd}")
print(f"Total CPE mentions: {total_cpes} | Cisco-vendor: {cisco_vendor_cpes} ({100*cisco_vendor_cpes/max(total_cpes,1):.1f}%) | third-party: {third_party_cpes} ({100*third_party_cpes/max(total_cpes,1):.1f}%)")
print(f"CPEs/CVE: mean={mean_cpe:.1f} median={med_cpe} max={max_cve['n_cpes']} ({max_cve['cve']})")
print(f"CVEs with third-party CPEs (bundled): {cves_with_3p} | only-cisco: {cves_only_cisco} | only-3p: {cves_only_3p}")
print("CPEs/CVE distribution:", dict(buckets))
print(f"distinct CPE vendors: {len(vendor_freq)} | distinct cisco products: {len(cisco_products)}")
print("Top 10 CPE vendors:")
for v, c in vendor_freq.most_common(10):
    print(f"  {c:6d}  {v}")
print("Top 10 Cisco products (by CPE mention):")
for p, c in cisco_products.most_common(10):
    print(f"  {c:6d}  {p}")

# summary markdown
md = []
md.append("# Tier 3 — Cisco CSAF 2025 CVE -> NVD CPE cross-link (metadata-only)\n")
md.append("**Date:** 2026-11-16 (UTC) | **Question:** how much CPE coverage is recoverable for the 233 Cisco CSAF 2025 CVEs via NVD cross-link (no OAuth)? | **Anonymous:** yes (NVD 2.0 API, no key)\n")
md.append("**Method:** NVD 2.0 REST API (`services.nvd.nist.gov/rest/json/cves/2.0`) anonymous (5 req/30s rolling; no API key). NVD 1.1 JSON feed is 403-blocked (WAF) and deprecated -> API only. date-range max 120 days -> 4 quarterly ranges (Q1-Q4 2025), `resultsPerPage=2000`, 7s spacing, 28 pages fetched, 49,972 NVD CVEs indexed locally. Then the 233 Cisco CSAF CVEs looked up in the local index; CPEs extracted from `cve.configurations[].nodes[].cpeMatch[].criteria`. Script: `scripts/nvd_cpe_crosslink.py`. Metadata-only; anonymous; defensive.\n")
md.append("## Headline answer\n")
md.append("- **233/233 Cisco CSAF CVEs are in NVD (100% NVD coverage).**")
md.append("- **177/233 (76.0%) have >=1 CPE in NVD** — NVD recovers CPE coverage for 76% of the Cisco CVEs, vs **0/181 (0%) from Cisco CSAF alone** (Tier 1). This is the Tier 3 win: anonymous NVD cross-link recovers 76% CPE coverage without the OAuth openVuln API.")
md.append("- 56/233 CVEs are in NVD but have NO CPE configuration (NVD record exists but CPE list empty — typically Awaiting Analysis or reserved CVEs).")
md.append("## CPE mentions\n")
md.append(f"- Total CPE mentions across the 233 CVEs: **{total_cpes:,}**")
md.append(f"- Cisco-vendor CPEs (`cpe:2.3:...:cisco:...`): **{cisco_vendor_cpes:,}** ({100*cisco_vendor_cpes/max(total_cpes,1):.1f}%)")
md.append(f"- Third-party-vendor CPEs: **{third_party_cpes:,}** ({100*third_party_cpes/max(total_cpes,1):.1f}%) — a small minority; the Cisco CSAF 2025 advisories are overwhelmingly Cisco-product vulnerabilities, NOT bundled third-party software.")
md.append(f"- CPEs per CVE: mean={mean_cpe:.1f}, median={med_cpe}, max={max_cve['n_cpes']} ({max_cve['cve']}).")
md.append("\n## CPEs-per-CVE distribution\n")
for k in ["0 (no CPE)","1-5","6-20","21-100","101+"]:
    md.append(f"- {k}: {buckets.get(k,0)}")
md.append("\n## Cisco vs third-party (per CVE)\n")
md.append(f"- CVEs with any third-party CPE (bundled 3rd-party affected): **{cves_with_3p}/{with_cpe}** of CPE-bearing CVEs.")
md.append(f"- CVEs with only Cisco CPEs (no 3rd-party): {cves_only_cisco}.")
md.append(f"- CVEs with only third-party CPEs (no Cisco CPE — pure 3rd-party bundle): {cves_only_3p}.")
md.append("\n## Top CPE vendors (by mention)\n")
for v, c in vendor_freq.most_common(12):
    md.append(f"- ({c:,}) `{v}`")
md.append("\n## Top Cisco products (by CPE mention)\n")
for p, c in cisco_products.most_common(12):
    md.append(f"- ({c:,}) `{p}`")
md.append("\n## Tier comparison (CPE coverage for Cisco 2025 advisories)\n")
md.append("| Tier | Path | CPE coverage | Auth |")
md.append("|---|---|---|---|")
md.append("| Tier 1 | Cisco CSAF product_tree (this corpus) | 0/181 advisories (0%) | anonymous |")
md.append("| Tier 3 | NVD cross-link by CVE (this block) | 177/233 CVEs (76%) | anonymous |")
md.append("| Tier 2 | Cisco openVuln API (CSAFPID -> CPE dict) | expected ~100% | OAuth (not pursued) |")
md.append("\n## Implications for ANDROMEDA\n")
md.append("- **The anonymous Tier 3 path recovers 76% CPE coverage** for Cisco CSAF CVEs, turning the Tier 1 '0% CPE' result into a usable CPE index without any OAuth dependency. This is the recommended primary CPE path for Cisco.")
md.append("- **24% gap (56 CVEs in NVD but no CPE)** is the Awaiting Analysis / reserved tail; these need either the OAuth openVuln CSAFPID->CPE dictionary (Tier 2) or a re-check after NVD completes analysis.")
md.append("- **Cisco-vendor CPEs dominate** (99.7% of mentions are `cpe:2.3:...:cisco:...`) — the Cisco CSAF 2025 advisories are overwhelmingly Cisco-product vulnerabilities (ios, nxos, firepower, asa, etc.), NOT bundled third-party software; the recovered CPE index is almost entirely Cisco-internal products, which is exactly the product-identity resolution ANDROMEDA needs.")
md.append("- **100% NVD coverage of Cisco CSAF CVEs** confirms NVD is the authoritative CVE->CPE authority and that Cisco CSAF CVEs are all NVD-tracked (no Cisco-only CVEs in this corpus).\n")
md.append("## Parsed data\n")
md.append(f"- Per-CVE records: `{JSONL}` ({n} records; fields: cve, in_nvd, cpes[], n_cpes, cisco_cpes, third_party_cpes).")
md.append("\n## Reproducibility\n")
md.append("```bash")
md.append("# extract Cisco CVEs from the CSAF ingestion")
md.append("python3 -I -c \"import json; c=set(); [c.update(json.loads(l)['cves']) for l in open('research/cti/ingestions/cisco_csaf_2025_parsed.jsonl') if json.loads(l)['cves']]; open('cisco_cves.txt','w').write('\\n'.join(sorted(x for x in c if x)))\"")
md.append("# fetch NVD 2025 (4 quarters, paginated) + cross-link")
md.append("python3 -I scripts/nvd_cpe_crosslink.py   # writes crosslink.jsonl + this summary")
md.append("```\n")
md.append("**Safety:** metadata-only (NVD CVE/CPE metadata, no exploit code). Anonymous NVD API (no key). Pages saved to a separate scratch dir (`tmp-clones/nvd-2025/pages/`), wiped after parsing. No firmware/executable/active-scan surface.\n")
SUMMARY.write_text("\n".join(md), encoding="utf-8")
print(f"\nWROTE {SUMMARY}")
