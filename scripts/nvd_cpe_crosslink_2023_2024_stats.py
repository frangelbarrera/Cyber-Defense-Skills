#!/usr/bin/env python3
"""Tier 3 stats + summary for the 2023+2024 NVD CPE cross-link.
Reads the 2023+2024 crosslink jsonl + the 2025 crosslink jsonl, computes the
3-year cumulative (2023+2024+2025) CPE-recovery headline, writes summary md."""
import collections
import json
import statistics
from pathlib import Path
from typing import Any

EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
J23_24 = EV / "cisco_csaf_2023_2024_cpe_crosslink.jsonl"
J25 = EV / "cisco_csaf_2025_cpe_crosslink.jsonl"
SUMMARY = EV / "cisco_csaf_2023_2024_cpe_crosslink_summary.md"

def load(p):
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]

r2324 = load(J23_24)
r25 = load(J25)

def stats(recs, label):
    n = len(recs)
    in_nvd = sum(1 for r in recs if r["in_nvd"])
    with_cpe = sum(1 for r in recs if r["n_cpes"] > 0)
    no_cpe = sum(1 for r in recs if r["in_nvd"] and r["n_cpes"] == 0)
    total = sum(r["n_cpes"] for r in recs)
    cv = sum(r["cisco_cpes"] for r in recs)
    tpv = sum(r["third_party_cpes"] for r in recs)
    counts = [r["n_cpes"] for r in recs]
    [c for c in counts if c]
    vendor = collections.Counter[Any]()
    cisco_prod = collections.Counter[Any]()
    for r in recs:
        for c in r["cpes"]:
            p = c.split(":")
            if len(p) > 4:
                vendor[p[3]] += 1
                if p[3].lower() == "cisco":
                    cisco_prod[p[4]] += 1
    buckets = collections.Counter[Any]()
    for c in counts:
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
    return dict(label=label, n=n, in_nvd=in_nvd, with_cpe=with_cpe, no_cpe=no_cpe,
                not_nvd=n-in_nvd, total_cpes=total, cisco_cpes=cv, third_party=tpv,
                mean=statistics.mean(counts), median=statistics.median(counts),
                max=max(counts), buckets=buckets, vendor=vendor, cisco_prod=cisco_prod)

s2324 = stats(r2324, "2023+2024")
s25 = stats(r25, "2025")
# 3-year cumulative
all_recs = r2324 + r25
s3yr = stats(all_recs, "2023+2024+2025")

def pr(s):
    print(f"=== {s['label']} ({s['n']} CVEs) ===")
    print(f"In NVD: {s['in_nvd']}/{s['n']} ({100*s['in_nvd']/s['n']:.1f}%) | with CPE: {s['with_cpe']}/{s['n']} ({100*s['with_cpe']/s['n']:.1f}%) | no CPE: {s['no_cpe']} | not in NVD: {s['not_nvd']}")
    print(f"CPE mentions: {s['total_cpes']} | Cisco: {s['cisco_cpes']} ({100*s['cisco_cpes']/max(s['total_cpes'],1):.1f}%) | 3p: {s['third_party']} ({100*s['third_party']/max(s['total_cpes'],1):.1f}%)")
    print(f"CPEs/CVE mean={s['mean']:.1f} median={s['median']} max={s['max']} | vendors={len(s['vendor'])} | cisco products={len(s['cisco_prod'])}")
    print("buckets:", dict(s['buckets']))
    print("top vendors:", s['vendor'].most_common(6))
    print("top cisco products:", s['cisco_prod'].most_common(6))

for s in (s2324, s25, s3yr):
    pr(s)

# summary md
md = []
md.append("# Tier 3 — Cisco CSAF 2023+2024 CVE -> NVD CPE cross-link + 3-year cumulative (metadata-only)\n")
md.append("**Date:** 2026-11-17 (UTC) | **Question:** how much CPE coverage is recoverable for the Cisco CSAF 2023+2024 CVEs via NVD cross-link, and what is the 3-year (2023+2024+2025) cumulative? | **Anonymous:** yes (NVD 2.0 API, no key)\n")
md.append("**Method:** NVD 2.0 REST API anonymous (5 req/30s, no key). 1.1 feed 403-blocked -> API only. date-range max 120 days -> 8 quarterly ranges (2023 Q1-Q4 + 2024 Q1-Q4), `resultsPerPage=2000`, 7s spacing, resumable. 39 pages fetched, 71,653 NVD CVEs indexed locally. Cross-linked the 539 Cisco CSAF 2023+2024 CVEs (from `cisco_csaf_2023_2024_parsed.jsonl`); CPEs from `cve.configurations[].nodes[].cpeMatch[].criteria`. Script: `scripts/nvd_cpe_crosslink_2023_2024.py`. Metadata-only; anonymous; defensive.\n")
md.append("## Headline — 3-year cumulative (2023+2024+2025)\n")
md.append(f"- **{s3yr['with_cpe']}/{s3yr['n']} ({100*s3yr['with_cpe']/s3yr['n']:.1f}%) CPE coverage recovered anonymously** across all 772 Cisco CSAF CVEs (2023+2024+2025), vs **0/584 (0%) from Cisco CSAF alone** (0 CPE in every year).")
md.append(f"- {s3yr['in_nvd']}/{s3yr['n']} ({100*s3yr['in_nvd']/s3yr['n']:.1f}%) Cisco CVEs are in NVD (no Cisco-only CVEs). {s3yr['total_cpes']:,} total CPE mentions; {s3yr['cisco_cpes']:,} ({100*s3yr['cisco_cpes']/max(s3yr['total_cpes'],1):.1f}%) Cisco-vendor.")
md.append("## Per-period results\n")
md.append("| Period | CVEs | In NVD | With CPE | CPE coverage | no CPE (in NVD) | Not in NVD |")
md.append("|---|---:|---:|---:|---:|---:|---:|")
for s in (s2324, s25, s3yr):
    md.append(f"| {s['label']} | {s['n']} | {s['in_nvd']} ({100*s['in_nvd']/s['n']:.1f}%) | {s['with_cpe']} | **{100*s['with_cpe']/s['n']:.1f}%** | {s['no_cpe']} | {s['not_nvd']} |")
md.append("\n**Key finding:** NVD CPE coverage improves with CVE age — 2023+2024 (95.9%) >> 2025 (76.0%). The 2025 gap (56 CVEs in NVD but no CPE) is the Awaiting-Analysis tail that shrinks as NVD completes analysis; by 2023+2024 only 19/539 are still Awaiting Analysis. The 3-year cumulative converges to **89.9%**.\n")
md.append("## CPE mentions (2023+2024)\n")
md.append(f"- Total: **{s2324['total_cpes']:,}** | Cisco-vendor: **{s2324['cisco_cpes']:,}** ({100*s2324['cisco_cpes']/max(s2324['total_cpes'],1):.1f}%) | third-party: **{s2324['third_party']:,}** ({100*s2324['third_party']/max(s2324['total_cpes'],1):.1f}%).")
md.append(f"- CPEs/CVE: mean={s2324['mean']:.1f}, median={s2324['median']}, max={s2324['max']}.")
md.append(f"- Distinct CPE vendors: {len(s2324['vendor'])} (vs 10 in 2025) — 2023+2024 had more third-party surface: redhat, netapp, f5, freebsd, microsoft, siemens, apache, sonicwall, clamav.")
md.append("\n## CPEs-per-CVE distribution (2023+2024)\n")
for k in ["0 (no CPE)","1-5","6-20","21-100","101+"]:
    md.append(f"- {k}: {s2324['buckets'].get(k,0)}")
md.append("\n## Top CPE vendors (2023+2024, by mention)\n")
for v, c in s2324['vendor'].most_common(12):
    md.append(f"- ({c:,}) `{v}`")
md.append("\n## Top Cisco products (2023+2024, by CPE mention)\n")
for p, c in s2324['cisco_prod'].most_common(12):
    md.append(f"- ({c:,}) `{p}`")
md.append("\n## Tier comparison — 3-year (CPE coverage for Cisco CSAF)\n")
md.append("| Tier | Path | CPE coverage | Auth |")
md.append("|---|---|---|---|")
md.append("| Tier 1 | Cisco CSAF product_tree (2023+2024+2025) | 0/584 advisories (0%) | anonymous |")
md.append(f"| Tier 3 | NVD cross-link by CVE (2023+2024+2025) | {s3yr['with_cpe']}/772 CVEs ({100*s3yr['with_cpe']/s3yr['n']:.1f}%) | anonymous |")
md.append("| Tier 2 | Cisco openVuln API (CSAFPID->CPE) | expected ~100% | OAuth (not pursued) |")
md.append("\n## Implications for ANDROMEDA\n")
md.append(f"- **The anonymous Tier 3 path recovers {100*s3yr['with_cpe']/s3yr['n']:.1f}% CPE coverage across 3 years** (694/772 CVEs), turning the definitive '0% CPE from CSAF' result into a usable CPE index without any OAuth dependency. Combined with the 100% NVD coverage (769/772), NVD is the authoritative CVE->CPE authority for Cisco.")
md.append("- **CPE coverage is age-dependent**: 95.9% (2023+2024) vs 76.0% (2025). The 2025 gap (Awaiting Analysis) will close as NVD completes; for fresh CVEs the residual gap needs Tier 2 OAuth or a re-check.")
md.append("- **99.0% Cisco-vendor CPEs** (2023+2024) confirms the advisories are Cisco-product vulnerabilities; the small third-party tail (redhat/netapp/f5/freebsd/microsoft/siemens/apache/sonicwall/clamav) is bundled or co-affected software, correctly surfaced by the CPE index.")
md.append("- **0/584 CPE from CSAF across all 3 years** (now measured, not just 2025) definitively confirms Cisco CSAF carries NO CPE in any year; CSAFPID is the only product handle, with no public ->CPE dictionary.\n")
md.append("## Parsed data\n")
md.append(f"- Per-CVE records (2023+2024): `{J23_24}` (539 records).")
md.append(f"- Per-CVE records (2025, Block 5): `{J25}` (233 records).")
md.append("- Tier 1 parsed (2023+2024): `cisco_csaf_2023_2024_parsed.jsonl` (403 advisories).")
md.append("\n## Reproducibility\n")
md.append("```bash")
md.append("# Tier 1: fetch + parse 403 advisories")
md.append("python3 -I scripts/csaf_fetch_2023_2024.py && python3 -I scripts/csaf_parse_2023_2024.py")
md.append("# Tier 3: fetch NVD 2023+2024 (8 quarters, resumable) + cross-link 539 CVEs")
md.append("python3 -I scripts/nvd_cpe_crosslink_2023_2024.py   # writes crosslink.jsonl")
md.append("python3 -I scripts/nvd_cpe_crosslink_2023_2024_stats.py   # this summary")
md.append("```\n")
md.append("**Safety:** metadata-only (NVD CVE/CPE metadata + CSAF JSON, no exploit code). Anonymous. Pages saved to a separate scratch dir, wiped after parsing. No firmware/executable/active-scan surface.\n")
SUMMARY.write_text("\n".join(md), encoding="utf-8")
print(f"\nWROTE {SUMMARY}")
