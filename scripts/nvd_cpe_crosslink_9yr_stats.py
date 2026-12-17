#!/usr/bin/env python3
"""9-year cumulative Tier 3 stats + summary.
Reads the 2017-2022 crosslink jsonl (new) + the committed 2023-2024 + 2025 crosslinks.
Computes per-period + 9-year cumulative CPE-recovery headline, writes summary md."""
import collections
import json
import statistics
from pathlib import Path
from typing import Any

EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
PERIODS = [
    ("2017-2022", EV / "cisco_csaf_2017_2022_cpe_crosslink.jsonl"),
    ("2023-2024", EV / "cisco_csaf_2023_2024_cpe_crosslink.jsonl"),
    ("2025",      EV / "cisco_csaf_2025_cpe_crosslink.jsonl"),
]
SUMMARY = EV / "cisco_csaf_9yr_cpe_crosslink_summary.md"

def load(p):
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]

def stats(recs, label):
    n = len(recs)
    in_nvd = sum(1 for r in recs if r["in_nvd"])
    with_cpe = sum(1 for r in recs if r["n_cpes"] > 0)
    no_cpe = sum(1 for r in recs if r["in_nvd"] and r["n_cpes"] == 0)
    total = sum(r["n_cpes"] for r in recs)
    cv = sum(r["cisco_cpes"] for r in recs)
    tpv = sum(r["third_party_cpes"] for r in recs)
    counts = [r["n_cpes"] for r in recs]
    vendor = collections.Counter[Any]()
    cisco_prod = collections.Counter[Any]()
    for r in recs:
        for c in r["cpes"]:
            p = c.split(":")
            if len(p) > 4:
                vendor[p[3]] += 1
                if p[3].lower() == "cisco":
                    cisco_prod[p[4]] += 1
    return dict(label=label, n=n, in_nvd=in_nvd, with_cpe=with_cpe, no_cpe=no_cpe,
                not_nvd=n-in_nvd, total_cpes=total, cisco_cpes=cv, third_party=tpv,
                mean=statistics.mean(counts), median=statistics.median(counts),
                max=max(counts), vendor=vendor, cisco_prod=cisco_prod)

ss = []
for label, p in PERIODS:
    if p.exists():
        ss.append(stats(load(p), label))
    else:
        print(f"MISSING {p}")
# 9-year cumulative
all_recs = []
for _label, p in PERIODS:
    if p.exists():
        all_recs.extend(load(p))
s9 = stats(all_recs, "2017-2025 (9-year)")

for s in ss + [s9]:
    print(f"=== {s['label']} ({s['n']} CVEs) ===")
    print(f"In NVD: {s['in_nvd']}/{s['n']} ({100*s['in_nvd']/s['n']:.1f}%) | with CPE: {s['with_cpe']}/{s['n']} ({100*s['with_cpe']/s['n']:.1f}%) | no CPE: {s['no_cpe']} | not NVD: {s['not_nvd']}")
    print(f"CPE mentions: {s['total_cpes']:,} | Cisco: {s['cisco_cpes']:,} ({100*s['cisco_cpes']/max(s['total_cpes'],1):.1f}%) | 3p: {s['third_party']:,} ({100*s['third_party']/max(s['total_cpes'],1):.1f}%)")
    print(f"CPEs/CVE mean={s['mean']:.1f} median={s['median']} max={s['max']} | vendors={len(s['vendor'])} | cisco_products={len(s['cisco_prod'])}")

md = []
md.append("# Tier 3 — Cisco CSAF CVE -> NVD CPE cross-link: 9-year cumulative (2017-2025, metadata-only)\n")
md.append("**Date:** 2026-11-17 (UTC) | **Question:** how much CPE coverage is recoverable for the FULL Cisco CSAF corpus (2017-2025, 9 years) via NVD cross-link, anonymously? | **Anonymous:** yes (NVD 2.0 API, no key)\n")
md.append("**Method:** NVD 2.0 REST API anonymous (5 req/30s, no key). 1.1 feed 403-blocked -> API only. date-range max 120 days -> quarterly ranges per year, `resultsPerPage=2000`, 7s spacing, resumable. 2017-2022 fetched this block (`scripts/nvd_cpe_crosslink_multi.py`); 2023+2024 from Block 6; 2025 from Block 5. Cross-link CPEs from `cve.configurations[].nodes[].cpeMatch[].criteria`. Metadata-only; anonymous; defensive.\n")
md.append("## Headline — 9-year cumulative (2017-2025)\n")
md.append(f"- **{s9['with_cpe']}/{s9['n']} ({100*s9['with_cpe']/s9['n']:.1f}%) CPE coverage recovered anonymously** across all {s9['n']} Cisco CSAF CVEs (2017-2025), vs **0/2659 (0%) from Cisco CSAF alone** (0 CPE in every year).")
md.append(f"- {s9['in_nvd']}/{s9['n']} ({100*s9['in_nvd']/s9['n']:.1f}%) Cisco CVEs in NVD. {s9['total_cpes']:,} total CPE mentions; {s9['cisco_cpes']:,} ({100*s9['cisco_cpes']/max(s9['total_cpes'],1):.1f}%) Cisco-vendor; {len(s9['vendor'])} distinct vendors; {len(s9['cisco_prod'])} distinct Cisco products.")
md.append("## Per-period results\n")
md.append("| Period | CVEs | In NVD | With CPE | CPE coverage | no CPE (in NVD) | Not in NVD |")
md.append("|---|---:|---:|---:|---:|---:|---:|")
for s in ss + [s9]:
    md.append(f"| {s['label']} | {s['n']} | {s['in_nvd']} ({100*s['in_nvd']/s['n']:.1f}%) | {s['with_cpe']} | **{100*s['with_cpe']/s['n']:.1f}%** | {s['no_cpe']} | {s['not_nvd']} |")
md.append("\n**CPE coverage is age-dependent** (the definitive curve): the Awaiting-Analysis tail shrinks as NVD completes, so older periods converge to ~98%+. The freshest year (2025) sits at 76% and will rise.\n")
md.append("## 9-year CPE mentions\n")
md.append(f"- Total: **{s9['total_cpes']:,}** | Cisco-vendor: **{s9['cisco_cpes']:,}** ({100*s9['cisco_cpes']/max(s9['total_cpes'],1):.1f}%) | third-party: **{s9['third_party']:,}** ({100*s9['third_party']/max(s9['total_cpes'],1):.1f}%).")
md.append(f"- CPEs/CVE: mean={s9['mean']:.1f}, median={s9['median']}, max={s9['max']}.")
md.append(f"- {len(s9['vendor'])} distinct CPE vendors; {len(s9['cisco_prod'])} distinct Cisco products.")
md.append("\n## Top CPE vendors (9-year, by mention)\n")
for v, c in s9['vendor'].most_common(15):
    md.append(f"- ({c:,}) `{v}`")
md.append("\n## Top Cisco products (9-year, by CPE mention)\n")
for p, c in s9['cisco_prod'].most_common(15):
    md.append(f"- ({c:,}) `{p}`")
md.append("\n## Tier comparison — 9-year (CPE coverage for the FULL Cisco CSAF corpus)\n")
md.append("| Tier | Path | CPE coverage | Auth |")
md.append("|---|---|---|---|")
md.append("| Tier 1 | Cisco CSAF product_tree (2017-2025) | 0/2659 advisories (0%) | anonymous |")
md.append(f"| Tier 3 | NVD cross-link by CVE (2017-2025) | {s9['with_cpe']}/{s9['n']} CVEs ({100*s9['with_cpe']/s9['n']:.1f}%) | anonymous |")
md.append("| Tier 2 | Cisco openVuln API (CSAFPID->CPE) | expected ~100% | OAuth (not pursued) |")
md.append("\n## Implications for ANDROMEDA\n")
md.append(f"- **The anonymous Tier 3 path recovers {100*s9['with_cpe']/s9['n']:.1f}% CPE coverage across the FULL 9-year Cisco CSAF corpus** ({s9['with_cpe']}/{s9['n']} CVEs), turning the definitive '0% CPE from CSAF' result (now measured across 2659 advisories) into a usable CPE index without any OAuth dependency.")
md.append("- **0/2659 CPE from CSAF across all 9 years** (2017-2025) is now the definitive measurement — Cisco CSAF carries NO CPE in any year; CSAFPID is the only product handle, no public ->CPE dictionary.")
md.append("- **CPE coverage is age-dependent**: older periods ~98%+, fresh (2025) 76%. The residual gap is the Awaiting-Analysis tail + a few not-in-NVD; Tier 2 OAuth or a re-check closes it.")
md.append(f"- **{100*s9['cisco_cpes']/max(s9['total_cpes'],1):.1f}% Cisco-vendor CPEs** confirms the advisories are Cisco-product vulnerabilities; the third-party tail (redhat/netapp/f5/freebsd/microsoft/siemens/apache/sonicwall/clamav/vercel/...) is bundled or co-affected software.\n")
md.append("## Parsed data\n")
md.append(f"- Per-CVE records (2017-2022): `cisco_csaf_2017_2022_cpe_crosslink.jsonl` ({ss[0]['n']} records, this block).")
md.append("- Per-CVE records (2023-2024): `cisco_csaf_2023_2024_cpe_crosslink.jsonl` (539, Block 6).")
md.append("- Per-CVE records (2025): `cisco_csaf_2025_cpe_crosslink.jsonl` (233, Block 5).")
md.append("- Tier 1 parsed (2017-2022): `cisco_csaf_2017_2022_parsed.jsonl` (2075 advisories).")
md.append("\n## Reproducibility\n")
md.append("```bash")
md.append("# Tier 1: fetch + parse 2017-2022 (2075 advisories)")
md.append("python3 -I scripts/csaf_fetch.py 2017 2018 2019 2020 2021 2022")
md.append("python3 -I scripts/csaf_parse.py 2017 2018 2019 2020 2021 2022")
md.append("# Tier 3: fetch NVD 2017-2022 (24 quarters, resumable) + cross-link 2645 CVEs")
md.append("python3 -I scripts/nvd_cpe_crosslink_multi.py 2017 2018 2019 2020 2021 2022")
md.append("python3 -I scripts/nvd_cpe_crosslink_9yr_stats.py   # this 9-year summary")
md.append("```\n")
md.append("**Safety:** metadata-only (NVD CVE/CPE metadata + CSAF JSON, no exploit code). Anonymous. Pages saved to a separate scratch dir, wiped after parsing. No firmware/executable/active-scan surface.\n")
SUMMARY.write_text("\n".join(md), encoding="utf-8")
print(f"\nWROTE {SUMMARY}")
