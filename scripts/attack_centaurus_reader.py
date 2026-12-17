#!/usr/bin/env python3
"""Adversarial attacks on engine.intelligence_corpus_reader.CentaurusReader.

Build a minimal valid pack on disk, then probe:
 - path traversal / overflow / empty record_id
 - huge query string
 - offset=-1 and huge offset
 - tampered JSONL: duplicate keys, NaN, Infinity, non-UTF-8, oversized file
 - symlink escape
 - pack_root outside workspace_root
 - missing normalization-report.json
 - runtime_activation != false
 Verify each fails closed (raises CentaurusReadError) without executing
 payloads or escaping the workspace.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / "htm-wt-centaurus"
sys.path.insert(0, str(REPO))

from engine.intelligence_corpus_reader import CentaurusReader, CentaurusReadError  # noqa: E402

results: list[tuple[str, str, str]] = []  # (attack, outcome, detail)


def make_pack(root: Path, *, runtime_activation=False, tamper=None) -> Path:
    pack = root / "test_pack"
    pack.mkdir(parents=True, exist_ok=True)
    report = {
        "runtime_activation": runtime_activation,
        "source_snapshot_commit": "abc123",
        "source_files": [{"commit": "abc123"}],
    }
    (pack / "normalization-report.json").write_text(json.dumps(report))
    sources = [
        {"source_id": "S1", "name": "Alpha", "source_type": "web",
         "authority": "vendor", "review_state": "SOURCE_VERIFIED"},
        {"source_id": "S2", "name": "Beta", "source_type": "web",
         "authority": "vendor", "review_state": "REVIEW_REQUIRED"},
    ]
    if tamper == "dup_keys":
        line = '{"source_id":"S1","source_id":"S2","name":"dup","review_state":"SOURCE_VERIFIED"}'
        (pack / "sources.jsonl").write_text(line + "\n")
    elif tamper == "nan":
        line = '{"source_id":"S1","name":"NaN","size":NaN,"review_state":"SOURCE_VERIFIED"}'
        (pack / "sources.jsonl").write_text(line + "\n")
    elif tamper == "infinity":
        line = '{"source_id":"S1","name":"Inf","size":Infinity,"review_state":"SOURCE_VERIFIED"}'
        (pack / "sources.jsonl").write_text(line + "\n")
    elif tamper == "malformed":
        (pack / "sources.jsonl").write_text('{"source_id":"S1", broken json\n')
    elif tamper == "oversized":
        big = '{"source_id":"S1","name":"X","review_state":"SOURCE_VERIFIED"}\n' * 200000
        (pack / "sources.jsonl").write_text(big)
    elif tamper == "traversal_id":
        # The id field contains path traversal characters; reader should not use it as a path
        (pack / "sources.jsonl").write_text(
            json.dumps({"source_id": "../../etc/passwd", "name": "trav",
                        "review_state": "SOURCE_VERIFIED"}) + "\n")
    else:
        (pack / "sources.jsonl").write_text(
            "\n".join(json.dumps(r) for r in sources) + "\n")
    return pack


def expect_fail(name, fn, detail=""):
    try:
        r = fn()
        results.append((name, "LEAK", f"returned {str(r)[:80]} {detail}"))
    except CentaurusReadError as e:
        results.append((name, "FAIL_CLOSED", f"{type(e).__name__}: {str(e)[:80]} {detail}"))
    except Exception as e:
        results.append((name, "WRONG_EXCEPTION", f"{type(e).__name__}: {str(e)[:80]} {detail}"))


def expect_ok(name, fn, detail=""):
    try:
        r = fn()
        results.append((name, "OK", f"{str(r)[:80]} {detail}"))
    except Exception as e:
        results.append((name, "UNEXPECTED_RAISE", f"{type(e).__name__}: {str(e)[:80]} {detail}"))


with tempfile.TemporaryDirectory() as td:
    ws = Path(td)
    # Baseline open
    pack = make_pack(ws)
    reader = CentaurusReader.open(pack, workspace_root=ws)

    # 1. Malicious record_ids
    expect_fail("record_id path traversal", lambda: reader.get_record("sources", "../../etc/passwd"))
    expect_fail("record_id absolute path", lambda: reader.get_record("sources", "/etc/passwd"))
    expect_fail("record_id 200-char overflow", lambda: reader.get_record("sources", "A" * 200))
    expect_fail("record_id empty", lambda: reader.get_record("sources", ""))
    expect_fail("record_id 129 chars (boundary)", lambda: reader.get_record("sources", "A" * 129))
    expect_ok("record_id 128 chars (boundary)", lambda: reader.get_record("sources", "A" * 128))
    # 128 chars won't exist -> not found, but boundary should be accepted by validator
    # so we re-check with a 128-char id that exists:
    pack2 = make_pack(ws / "p2")
    long_id = "B" * 128
    (pack2 / "sources.jsonl").write_text(
        json.dumps({"source_id": long_id, "name": "ok", "review_state": "SOURCE_VERIFIED"}) + "\n")
    r2 = CentaurusReader.open(pack2, workspace_root=ws)
    expect_ok("record_id 128 chars (existing)", lambda: r2.get_record("sources", long_id)["source_id"])

    # 2. Huge query
    huge_q = "X" * 5000
    expect_fail("query 5000 chars", lambda: reader.list_records("sources", query=huge_q))
    expect_fail("query 201 bytes", lambda: reader.list_records("sources", query="A" * 201))
    expect_ok("query 200 bytes", lambda: reader.list_records("sources", query="A" * 200)["count"])

    # 3. offset
    expect_fail("offset=-1", lambda: reader.list_records("sources", offset=-1))
    expect_fail("offset=-999", lambda: reader.list_records("sources", offset=-999))
    # huge offset: should NOT raise (just returns empty page) - this is fine
    expect_ok("offset=10**9", lambda: reader.list_records("sources", offset=10**9)["count"])

    # limit boundary
    expect_fail("limit=0", lambda: reader.list_records("sources", limit=0))
    expect_fail("limit=51", lambda: reader.list_records("sources", limit=51))
    expect_fail("limit=-1", lambda: reader.list_records("sources", limit=-1))

    # 4. Tampered JSONL
    for tamper in ("dup_keys", "nan", "infinity", "malformed", "oversized", "traversal_id"):
        sub = ws / f"tamper_{tamper}"
        p = make_pack(sub, tamper=tamper)
        try:
            rsub = CentaurusReader.open(p, workspace_root=ws)
            # try to read
            try:
                if tamper == "traversal_id":
                    # traversal id should NOT execute / open a path; just match it as a string
                    rec = rsub.get_record("sources", "../../etc/passwd")
                    results.append((f"tamper:{tamper}", "OK-ish",
                                    f"id matched as string, no path access; rec={str(rec)[:60]}"))
                else:
                    list(rsub.list_records("sources").get("records", []))
                    results.append((f"tamper:{tamper}", "LEAK",
                                    f"pack with {tamper} was read without raising"))
            except CentaurusReadError as e:
                results.append((f"tamper:{tamper}", "FAIL_CLOSED",
                                f"{type(e).__name__}: {str(e)[:80]}"))
        except CentaurusReadError as e:
            results.append((f"tamper:{tamper}", "FAIL_CLOSED_AT_OPEN",
                            f"{type(e).__name__}: {str(e)[:80]}"))
        except Exception as e:
            results.append((f"tamper:{tamper}", "WRONG_EXCEPTION",
                            f"{type(e).__name__}: {str(e)[:80]}"))

    # 5. pack_root outside workspace
    outside = Path(tempfile.mkdtemp())
    out_pack = make_pack(outside)
    expect_fail("pack_root outside workspace",
                lambda: CentaurusReader.open(out_pack, workspace_root=ws))

    # 6. missing normalization-report.json
    norep = ws / "norep"
    norep.mkdir()
    (norep / "sources.jsonl").write_text('{"source_id":"S1","review_state":"SOURCE_VERIFIED"}\n')
    expect_fail("missing report", lambda: CentaurusReader.open(norep, workspace_root=ws))

    # 7. runtime_activation != false
    rt_pack = make_pack(ws / "rt", runtime_activation=True)
    expect_fail("runtime_activation=true",
                lambda: CentaurusReader.open(rt_pack, workspace_root=ws))

    # 8. symlink escape
    sym = ws / "sym_pack"
    sym.mkdir()
    real_outside = Path(tempfile.mkdtemp())
    real_pack = make_pack(real_outside)
    link_target = sym / "normalization-report.json"
    os.symlink(str(real_pack / "normalization-report.json"), str(link_target))
    # also need a sources.jsonl that is a symlink out
    os.symlink(str(real_pack / "sources.jsonl"), str(sym / "sources.jsonl"))
    expect_fail("symlink escape via report", lambda: CentaurusReader.open(sym, workspace_root=ws))

# Report
print("\n=== ADVERSARIAL ATTACK RESULTS ===")
fails = leaks = wrongs = oks = 0
for atk, outcome, detail in results:
    print(f"  [{outcome:18s}] {atk:38s} | {detail}")
    if outcome == "FAIL_CLOSED" or outcome.startswith("FAIL_CLOSED"):
        fails += 1
    elif outcome == "LEAK":
        leaks += 1
    elif outcome == "WRONG_EXCEPTION":
        wrongs += 1
    elif outcome.startswith("OK"):
        oks += 1
print()
print(f"FAIL_CLOSED: {fails}  OK/expected: {oks}  LEAK: {leaks}  WRONG_EXCEPTION: {wrongs}")
print("VERDICT:", "ADAPTER FAILS CLOSED" if leaks == 0 and wrongs == 0 else "ADAPTER HAS HOLES")
