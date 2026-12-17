#!/usr/bin/env python3
"""Per-CVE NVD 2.0 query for the 160 gap CVEs (75 Awaiting + 85 not-in-NVD).
Anonymous (5 req/30s). Resumable. Categorizes:
  not-in-NVD -> recovered (in NVD + has CPE) / recovered-awaiting (in NVD, no CPE) / truly-absent (404)
  awaiting    -> still-awaiting / now-has-cpe (NVD completed since bulk fetch)
Writes gap_per_cve_nvd.jsonl + prints categories."""
import collections
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "Mozilla/5.0 (X11; Linux x86_64) andromeda-research"
GAP = Path(__file__).resolve().parents[1] / "tmp-clones/nvd-gap"
OUT = Path(__file__).resolve().parents[1] / "research/cti/ingestions/cisco_csaf_gap_per_cve_nvd.jsonl"
LOG = GAP / "per_cve.log"

awaiting = [line.strip() for line in (GAP/"awaiting.txt").read_text().splitlines() if line.strip()]
notnvd = [line.strip() for line in (GAP/"notnvd.txt").read_text().splitlines() if line.strip()]
print(f"awaiting={len(awaiting)} notnvd={len(notnvd)} total={len(awaiting)+len(notnvd)}", flush=True)

# resumable: load already-done
done = {}
if OUT.exists():
    for line in OUT.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            done[r["cve"]] = r

def query_cve(cve):
    url = f"{BASE}?cveId={urllib.parse.quote(cve)}"
    for a in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                d = json.loads(r.read(_MAX_DOWNLOAD_BYTES + 1).decode("utf-8"))
            vulns = d.get("vulnerabilities", []) or []
            if not vulns:
                return {"in_nvd": False, "cpes": [], "n_cpes": 0, "status": "absent"}
            cve_obj = vulns[0].get("cve", {})
            # Awaiting Analysis = no configurations, or statuses
            cpes = []
            for cfg in cve_obj.get("configurations", []) or []:
                for node in cfg.get("nodes", []) or []:
                    for cm in node.get("cpeMatch", []) or []:
                        c = cm.get("criteria")
                        if c and c not in cpes:
                                    cpes.append(c)
            statuses = [vulns[0].get("cve",{}).get("vulnStatus","")]
            return {"in_nvd": True, "cpes": cpes, "n_cpes": len(cpes),
                    "status": statuses[0] if statuses else ""}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"in_nvd": False, "cpes": [], "n_cpes": 0, "status": "absent"}
            print(f"  {cve} HTTP {e.code} retry {a+1}", flush=True)
            time.sleep(30)
        except Exception as e:
            print(f"  {cve} retry {a+1}: {e}", flush=True)
            time.sleep(30)
    return {"in_nvd": None, "cpes": [], "n_cpes": 0, "status": "error"}

all_cves = [(c, "awaiting") for c in awaiting] + [(c, "notnvd") for c in notnvd]
fh = OUT.open("a", encoding="utf-8")
i = 0
for cve, gap_type in all_cves:
    if cve in done:
        continue
    res = query_cve(cve)
    rec = {"cve": cve, "gap_type": gap_type, **res}
    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    fh.flush()
    i += 1
    if i % 10 == 0:
        print(f"  queried {i}/{len(all_cves)-len(done)}", flush=True)
    time.sleep(6)   # 5/30s -> ~6s keeps under the rolling window
fh.close()

# categorize
recs = [json.loads(line) for line in OUT.read_text().splitlines() if line.strip()]
cat = collections.Counter[Any]()
recovered_cpes = 0
for r in recs:
    if r["gap_type"] == "notnvd":
        if r["in_nvd"] is False:
                    cat["notnvd->truly-absent"] += 1
        elif r["in_nvd"] and r["n_cpes"] > 0:
                    cat["notnvd->recovered(with CPE)"] += 1
                    recovered_cpes += r["n_cpes"]
        elif r["in_nvd"] and r["n_cpes"] == 0:
                    cat["notnvd->recovered(awaiting)"] += 1
        else:
                    cat["notnvd->error"] += 1
    else:  # awaiting
        if r["in_nvd"] and r["n_cpes"] > 0:
                    cat["awaiting->now-has-CPE"] += 1
                    recovered_cpes += r["n_cpes"]
        elif r["in_nvd"] and r["n_cpes"] == 0:
                    cat["awaiting->still-awaiting"] += 1
        elif r["in_nvd"] is False:
                    cat["awaiting->now-absent"] += 1
        else:
                    cat["awaiting->error"] += 1
print(f"\n=== per-CVE NVD re-query ({len(recs)} CVEs) ===", flush=True)
for k, v in cat.most_common():
            print(f"  {v:4d}  {k}", flush=True)
recovered_with_cpe = cat.get("notnvd->recovered(with CPE)",0) + cat.get("awaiting->now-has-CPE",0)
print(f"\nRECOVERED with CPE (anonymously, via per-CVE): {recovered_with_cpe}/{len(recs)}", flush=True)
print(f"new CPE mentions recovered: {recovered_cpes}", flush=True)
print(f"true Tier 2 OAuth target (truly-absent + still-awaiting + recovered-awaiting): {cat.get('notnvd->truly-absent',0)+cat.get('awaiting->still-awaiting',0)+cat.get('notnvd->recovered(awaiting)',0)}", flush=True)
print(f"\nWROTE {OUT}", flush=True)
