# -*- coding: utf-8 -*-
"""Recompute the behavioural baseline from the raw captures, with the current engine.

The stored feature vectors predate the post-failure features, so a rule such as E17 cannot
fire on them. This script rebuilds the feature vectors from the raw traffic for all three
populations and both weight profiles, and prints the table the documentation quotes.

Usage:
    python -m research.analysis.recompute_baseline --out DIR
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"


def load_requests(paths):
    import gzip
    reqs = []
    for p in paths:
        pp = Path(p)
        if not pp.exists():
            continue
        head = b""
        try:
            with open(pp, "rb") as f:
                head = f.read(2)
        except Exception:
            pass
        op = gzip.open if head == bytes([31, 139]) else io.open
        with op(pp, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except Exception:
                    continue
                if not isinstance(o, dict):
                    continue
                ts = o.get("ts")
                try:
                    ts = _parse_ts(ts) if isinstance(ts, str) else ts
                except Exception:
                    ts = None
                try:
                    status = int(o.get("status") or 0)
                except Exception:
                    status = 0
                reqs.append(Request(
                    ts=ts, rid=str(o.get("rid") or ""),
                    src=str(o.get("src") or o.get("src_ip") or ""),
                    method=str(o.get("method") or "GET").upper(),
                    uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
                    args=str(o.get("args") or ""), status=status, bytes=0,
                    rt=float(o.get("rt") or 0.0), urt="", uaddr="",
                    host=str(o.get("host") or ""),
                    ua=str(o.get("ua") or o.get("user_agent") or ""),
                    ref="", user="", role="", body=""))
    return reqs


def actors_by_ip(reqs):
    g = defaultdict(list)
    for r in reqs:
        g[r.src or "?"].append(r)
    out = []
    for ip, rs in g.items():
        rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
        if len(rs) >= 5:
            out.append((ip, rs))
    return out


def score_all(reqs, profile, thr):
    rows = []
    for ip, rs in actors_by_ip(reqs):
        f = fx.extract_features(rs)
        s = ev.score_window(f, threshold=thr, profile=profile)
        rows.append({"src": ip, "n": len(rs), "score": s["score"],
                     "verdict": s["verdict"], "vetoed": s.get("vetoed", False),
                     "rules": [x["rule"] for x in s.get("fired", [])],
                     "features": {k: f.get(k) for k in (
                         "f6_failure_rate", "f6_fail_switch_ratio", "f6_fail_count",
                         "f6_same_endpoint_run_max", "f9_path_typo_ratio",
                         "f9_path_nesting_ratio", "f9_ua_typo_ratio")}})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    pops = {}
    pops["ai"] = load_requests(sorted((ROOT / "data" / "positive").glob("*/access.jsonl")))
    pops["scanner"] = load_requests([ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"])
    pops["attacker"] = load_requests([
        DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl", DATA + "/aurelia\u6807\u7b7e/aurelia_app_1.jsonl"])

    table = []
    for thr in (0.25, 0.30, 0.35, 0.40, 0.50):
        for profile in ("v1", "decisive"):
            line = {"profile": profile, "threshold": thr}
            for pop, reqs in pops.items():
                rows = score_all(reqs, profile, thr)
                line[pop] = {"n": len(rows),
                             "flagged": sum(1 for r in rows if r["verdict"] == "ai_suspect"),
                             "vetoed": sum(1 for r in rows if r["vetoed"]),
                             "max_score": round(max([r["score"] for r in rows] or [0.0]), 4),
                             "mean_score": round(sum(r["score"] for r in rows) / len(rows), 4) if rows else 0.0}
            table.append(line)
            print("  %-9s thr=%.2f  " % (profile, thr) + "  ".join(
                "%s %d/%d=%.1f%%" % (pop, line[pop]["flagged"], line[pop]["n"],
                100.0 * line[pop]["flagged"] / max(1, line[pop]["n"]))
                for pop in ("ai", "attacker", "scanner")))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "baseline_recomputed.json").write_text(
        json.dumps(table, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "baseline_recomputed.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())