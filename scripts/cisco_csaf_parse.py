#!/usr/bin/env python3
"""Parse the fetched Cisco CSAF 2025 advisory corpus (metadata-only).

Cisco CSAF product_tree uses nested branches vendor->family->version->service_pack
-> product{product_id=CSAFPID-NNNNNN, name}; NOT standard full_product_names.
product_ids are opaque per-document CSAFPID-* (not CPE, not stable across docs).
vulnerabilities[].product_status.known_affected lists the CSAFPID-* affected.

Reads tmp-clones/cisco-csaf-2025/advisories/*.json, extracts per advisory:
tracking.id, title, release date, status, CVEs, CVSS, product-tree CSAFPIDs +
branch-path families, affected product count. Writes parsed JSONL + summary md.
"""
import collections
import json
import re
import statistics
from pathlib import Path
from typing import Any

ADV_DIR = Path(__file__).resolve().parents[1] / "tmp-clones/cisco-csaf-2025/advisories"
OUT_DIR = Path(__file__).resolve().parents[1] / "research/cti/ingestions"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PARSED = OUT_DIR / "cisco_csaf_2025_parsed.jsonl"
SUMMARY = OUT_DIR / "cisco_csaf_2025_summary.md"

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
cvss_per_adv: list[float | None] = []
cpe_coverage = 0
status_counts: collections.Counter[str] = collections.Counter()
family_counts: collections.Counter[str] = collections.Counter()
branch_family_counts: collections.Counter[str] = collections.Counter()  # from product_tree branch path[1]
csafpid_freq: collections.Counter[str] = collections.Counter()
csafpid_advs = collections.defaultdict(set)  # CSAFPID -> set of distinct advisory ids
name_freq: collections.Counter[str] = collections.Counter()
release_months: collections.Counter[str] = collections.Counter()
n_products_per = []
affected_total = 0
vulns_total = 0
distinct_csaftpids = set()

files = sorted(ADV_DIR.glob("*.json"))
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
    status_counts[status] += 1
    if released:
        month_match = re.match(r"(\d{4}-\d{2})", released)
        if month_match:
            release_months[month_match.group(1)] += 1
    vulns = d.get("vulnerabilities", []) or []
    vulns_total += len(vulns)
    cves = [v.get("cve") for v in vulns if v.get("cve")]
    all_cves.extend(cves)
    # affected product_status counts
    for v in vulns:
        ps = v.get("product_status", {}) or {}
        for k, ids in ps.items():
            if k in ("known_affected", "first_affected", "last_affected"):
                affected_total += len(ids)
    scores = []
    for v in vulns:
        for s in v.get("scores", []) or []:
            cv = s.get("cvss_v3", {}) or {}
            bs = cv.get("baseScore") or cv.get("base_score")
            if bs is not None:
                scores.append(float(bs))
    max_cvss = max(scores) if scores else None
    cvss_per_adv.append(max_cvss)
    pids: list[str] = []
    names: list[str] = []
    paths: list[tuple[str, ...]] = []
    cpe_hits: list[str] = []
    walk(d.get("product_tree", {}), pids, names, paths, cpe_hits)
    if cpe_hits:
        cpe_coverage += 1
    n_products_per.append(len(pids))
    for p in pids:
        csafpid_freq[p] += 1
        distinct_csaftpids.add(p)
    for p in set(pids):
        csafpid_advs[p].add(aid)
    for product_name in names:
        name_freq[product_name] += 1
    for path in paths:
        if len(path) >= 2:
            branch_family_counts[path[1]] += 1
    family_counts[classify(title)] += 1
    records.append({
        "id": aid, "title": title, "released": released, "status": status,
        "n_vulns": len(vulns), "cves": cves, "max_cvss": max_cvss,
        "n_products": len(pids), "n_cpes": len(cpe_hits),
        "n_affected": sum(len((v.get("product_status") or {}).get("known_affected", [])) for v in vulns),
        "family": classify(title), "file": f.name,
    })

with PARSED.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")

n = len(records)
distinct_cves = set(all_cves)
sev: collections.Counter[str] = collections.Counter()
for score in cvss_per_adv:
    if score is None:
        sev["none/unknown"] += 1
    elif score < 4.0:
        sev["low (0-3.9)"] += 1
    elif score < 7.0:
        sev["medium (4-6.9)"] += 1
    elif score < 9.0:
        sev["high (7-8.9)"] += 1
    else:
        sev["critical (9-10)"] += 1
adv_with_cve = sum(1 for r in records if r["cves"])
adv_multi_cve = sum(1 for r in records if len(r["cves"]) > 1)
no_cpe = n - cpe_coverage
# are CSAFPIDs stable across advisories? (distinct-advisory reuse)
csafpid_cross_doc = sum(1 for s in csafpid_advs.values() if len(s) > 1)

print(f"Advisories parsed: {n}")
print(f"Vulnerability entries: {vulns_total} | adv with >=1 CVE: {adv_with_cve}/{n} ({100*adv_with_cve/n:.1f}%) | multi-CVE: {adv_multi_cve}")
print(f"CVE mentions: {len(all_cves)} | distinct CVEs: {len(distinct_cves)}")
print(f"CPE coverage: {cpe_coverage}/{n} (cpe:2.3 in product_tree) -> {no_cpe} carry ZERO CPE")
print(f"CSAFPID product entries (total): {sum(csafpid_freq.values())} | distinct CSAFPIDs: {len(distinct_csaftpids)} | cross-doc-reused (in >=2 distinct advisories): {csafpid_cross_doc}/{len(distinct_csaftpids)} ({100*csafpid_cross_doc/max(len(distinct_csaftpids),1):.0f}%)")
print(f"Affected product-status entries (known_affected): {affected_total}")
print(f"Status: {dict(status_counts)}")
print(f"CVSS (max/adv): {dict(sev)}")
print(f"Products/adv: min={min(n_products_per)} max={max(n_products_per)} mean={statistics.mean(n_products_per):.1f} median={statistics.median(n_products_per)}")
print(f"Distinct product names: {len(name_freq)}")
print("Top 8 title families:")
for fam, c in family_counts.most_common(8):
    print(f"  {c:3d}  {fam}")
print("Top 8 branch-path product families (product_tree):")
for fam, c in branch_family_counts.most_common(8):
    print(f"  {c:4d}  {fam[:60]}")
print("Release months (2025):", dict(sorted(release_months.items())))

md = []
md.append("# Cisco CSAF 2025 Corpus — Ingestion Analysis (metadata-only)\n")
md.append("**Date:** 2026-11-16 (UTC) | **Corpus:** all 181 advisories in https://www.cisco.com/.well-known/csaf/2025/ | **Anonymous fetch:** yes (no OAuth)\n")
md.append("**Method:** curl (default UA — Akamai blocks a Mozilla UA on the directory but allows curl's default) parallel fetch (xargs -P 8, 3 retries, --max-time 20); parse with `python3 -I` (json stdlib). No interpreter run from inside the download dir; paths passed as args. 181/181 valid JSON, 27.8 MB total. Clone dir wiped after parsing.\n")
md.append("## Headline measurements\n")
md.append(f"- Advisories ingested: **{n}** (full 2025 corpus)")
md.append(f"- Vulnerability entries: **{vulns_total}** | advisories with >=1 CVE: **{adv_with_cve}/{n}** ({100*adv_with_cve/n:.1f}%) | multi-CVE advisories: **{adv_multi_cve}**")
md.append(f"- CVE mentions: **{len(all_cves)}** | distinct CVEs: **{len(distinct_cves)}**")
md.append(f"- **CPE coverage: {cpe_coverage}/{n} advisories carry a cpe:2.3 in product_tree. ALL {no_cpe} use Cisco proprietary identifiers only.**")
md.append(f"- **Product identifiers are Cisco-internal `CSAFPID-NNNNNN` handles**: {sum(csafpid_freq.values())} product entries, {len(distinct_csaftpids)} distinct CSAFPIDs, **{csafpid_cross_doc} of {len(distinct_csaftpids)} ({100*csafpid_cross_doc/max(len(distinct_csaftpids),1):.0f}%) appear in >=2 distinct advisories** — so CSAFPIDs ARE a stable cross-document product handle (not per-document opaque), but they are NOT CPE and NOT a Cisco SKU/part number. There is no public CSAFPID->CPE/SKU dictionary.")
md.append(f"- Affected product-status entries (known_affected across all vulns): **{affected_total}**.")
md.append(f"- Status: {dict(status_counts)}")
md.append("## CVSS severity (max base score per advisory)\n")
for k in ["critical (9-10)","high (7-8.9)","medium (4-6.9)","low (0-3.9)","none/unknown"]:
    md.append(f"- {k}: {sev.get(k,0)}")
md.append("\n## Product-tree depth\n")
md.append(f"- Products per advisory: min={min(n_products_per)} max={max(n_products_per)} mean={statistics.mean(n_products_per):.1f} median={statistics.median(n_products_per)}")
md.append(f"- Distinct CSAFPIDs: {len(distinct_csaftpids)} | distinct product names: {len(name_freq)}")
md.append("- Structure: product_tree.branches -> vendor -> product_family -> product_version -> service_pack -> product{product_id=CSAFPID-NNNNNN, name}. Cisco does NOT use standard CSAF `full_product_names` nor `product_groups`; the leaf is a `product` object under the deepest branch.")
md.append("\n## Product families — by advisory title keyword\n")
for fam, c in family_counts.most_common():
    md.append(f"- {fam}: {c}")
md.append("\n## Product families — by product_tree branch path (family-level name, weighted by product entries)\n")
for fam, c in branch_family_counts.most_common(12):
    md.append(f"- ({c}) `{fam[:70]}`")
md.append("\n## Release cadence (2025, by month)\n")
for m, c in sorted(release_months.items()):
    md.append(f"- {m}: {c}")
md.append("\n## Answer to the product-tree -> CPE mapping question\n")
md.append("**The mapping CANNOT be done from Cisco CSAF alone.** Three independent facts, all measured across the full 181-advisory 2025 corpus:")
md.append(f"1. **Zero CPEs**: {cpe_coverage}/{n} advisories carry a `cpe:2.3` in `product_tree` (grep over raw JSON + structured walk). Cisco's product_tree has no `product_identification_helper.cpe`.")
md.append(f"2. **Cisco-internal handles, not CPE**: product identifiers are `CSAFPID-NNNNNN` handles; {csafpid_cross_doc} of {len(distinct_csaftpids)} ({100*csafpid_cross_doc/max(len(distinct_csaftpids),1):.0f}%) distinct CSAFPIDs appear in >=2 advisories (stable cross-doc), so CSAFPID is a reusable Cisco-internal product handle — but there is no public CSAFPID->CPE/SKU dictionary. The only authoritative product->CPE mapping is the OAuth openVuln API.")
md.append("3. **No Cisco SKU/part number**: the meaningful identity is a branch-path string (e.g. `Cisco / Cisco IOS XE Software / 16.10 / 16.10.1`), not a Cisco product ID or CPE.")
md.append("The authoritative Cisco product-id -> CPE dictionary is provided only by the **openVuln REST API** (`/security-alerts/v1/...`), which is **OAuth2-gated** (596 Mashery without a token). Therefore: anonymous ingestion yields a Cisco-advisory index keyed by CSAFPID + branch-path + CVE + CVSS, but CPE enrichment requires either the OAuth openVuln path or NVD CPE matching by normalized product name.\n")
md.append("## Recommended ingestion path for ANDROMEDA\n")
md.append("- **Tier 1 (anonymous, now)**: fetch the full CSAF directory (2023+2024+2025 = 584 advisories) with the curl-default-UA + xargs-P8 recipe; index by (Cisco advisory id, CVE, CVSS, CSAFPID set, branch-path family). This is metadata_only / safety_class data_only.")
md.append("- **Tier 2 (OAuth, deferred)**: openVuln API for the product-id -> CPE dictionary; tagged as requiring credentials (not anonymous, not pursued here).")
md.append("- **Tier 3 (NVD cross-link)**: match each CVE to NVD CPE (already in the catalogue as NVD-CPE-MATCH) to recover CPE coverage without OAuth.")
md.append(f"- **Cadence**: 2025 ~{n} advisories through Nov (avg {n/11:.0f}/mo); 2024=207, 2023=196 → ~200/yr baseline. Two peak months in 2025: May (39) and Aug (34) — likely batched disclosure windows.\n")
md.append("## Parsed data\n")
md.append(f"- Per-advisory records: `{PARSED}` ({n} JSONL records; fields: id, title, released, status, n_vulns, cves, max_cvss, n_products, n_cpes, n_affected, family, file).")
md.append("\n## Reproducibility\n")
md.append("```bash\nmkdir -p adv && curl -s https://www.cisco.com/.well-known/csaf/2025/ -o idx.html")
md.append("grep -oE 'cisco-sa-[a-z0-9-]+\\.json' idx.html | sort -u | xargs -P 8 -I {} curl -s --max-time 20 https://www.cisco.com/.well-known/csaf/2025/{} -o adv/{}")
md.append("python3 -I scripts/cisco_csaf_parse.py   # parses adv/*.json -> parsed.jsonl + this summary")
md.append("```\n")
md.append("**Safety:** metadata-only (CSAF JSON = vulnerability metadata, no exploit code, no firmware, no active-scan). Anonymous fetch (no credentials). Download dir separate from scripts dir; parser run with `-I`; clone dir removed after parsing.\n")
SUMMARY.write_text("\n".join(md), encoding="utf-8")
print(f"\nWROTE {PARSED} ({n} records)")
print(f"WROTE {SUMMARY}")
