# -*- coding: utf-8 -*-
"""Score three populations with the same detector and compare what separates them.

Populations
----------
  ai          behavioural actors captured from AI attack agents we ran ourselves
  attacker    behavioural actors of real attackers observed by our honeypot
  scanner     behavioural actors of tool-driven scanners we ran ourselves

The question this answers is the one that decides how the detector may be used:
does it mistake a *person* for an AI agent, and what does it mistake for one instead?

Usage:
    python -m research.evaluation.compare_populations \
        --scanner <scanner_traffic.jsonl.gz> \
        --out DIR
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.pipeline import score_actor as sc


def read_lines(path):
    op = gzip.open if str(path).endswith(".gz") else io.open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                yield line


def to_request(o):
    def _i(v):
        try:
            return int(v or 0)
        except Exception:
            return 0
    def _f(v):
        try:
            return float(v or 0)
        except Exception:
            return 0.0
    return Request(
        ts=_parse_ts(o.get("ts") or o.get("timestamp") or "1970-01-01T00:00:00+00:00"),
        rid=str(o.get("rid") or ""),
        src=str(o.get("src") or o.get("src_ip") or ""),
        method=str(o.get("method") or "GET").upper(),
        uri=str(o.get("uri") or o.get("ruri") or "/"),
        args=str(o.get("args") or ""),
        status=_i(o.get("status")),
        bytes=_i(o.get("bytes")),
        rt=_f(o.get("rt")),
        urt=str(o.get("urt") or ""),
        uaddr=str(o.get("uaddr") or ""),
        host=str(o.get("host") or ""),
        ua=str(o.get("ua") or o.get("user_agent") or ""),
        ref=str(o.get("ref") or ""),
        user=str(o.get("user") or ""),
        role=str(o.get("role") or ""),
        body=str(o.get("body") or o.get("body_text") or ""),
    )


def segment(rows, window_minutes=10):
    buckets = defaultdict(list)
    for o in rows:
        ts = o.get("ts") or o.get("timestamp") or ""
        ip = str(o.get("src") or o.get("src_ip") or "")
        try:
            dt = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
        except Exception:
            continue
        key = (ip, dt.replace(minute=(dt.minute // window_minutes) * window_minutes,
                               second=0, microsecond=0))
        buckets[key].append(o)
    out = []
    for (ip, win), rs in sorted(buckets.items()):
        rs.sort(key=lambda x: x.get("ts") or x.get("timestamp") or "")
        out.append({"ip": ip, "win": win.isoformat(), "rows": rs})
    return out


def score_population(name, rows, threshold, min_requests=20):
    actors = segment(rows)
    scored = []
    for a in actors:
        if len(a["rows"]) < min_requests:
            continue
        reqs = [to_request(o) for o in a["rows"]]
        f = fx.extract_features(reqs)
        r = sc.score_features(f, threshold=threshold)
        scored.append({"population": name, "src": a["ip"], "t_start": a["win"],
                       "n_requests": len(reqs), "ai_score": r["score"],
                       "verdict": r["verdict"], "vetoed": r.get("vetoed"),
                       "veto_reason": r.get("veto_reason"),
                       "families": sorted((r.get("families") or {}).keys()),
                       "features": f})
    return scored


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", required=True, help="scanner traffic jsonl(.gz)")
    ap.add_argument("--honeypot", default=None, help="honeypot http events jsonl")
    ap.add_argument("--positive", default=None, help="published positive captures directory")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--threshold", type=float, default=0.35)
    args = ap.parse_args(argv)

    populations = {}

    # --- scanners ---
    rows = [json.loads(l) for l in read_lines(args.scanner)]
    print("scanner requests: %d" % len(rows))
    populations["scanner"] = score_population("scanner", rows, args.threshold)

    # --- honeypot ---
    if args.honeypot and os.path.exists(args.honeypot):
        rows = [json.loads(l) for l in read_lines(args.honeypot)]
        print("honeypot requests: %d" % len(rows))
        populations["attacker"] = score_population("attacker", rows, args.threshold)

    # --- published AI agent captures ---
    if args.positive and os.path.isdir(args.positive):
        from research.pipeline import actor_segmentation as seg
        acc = []
        for d in sorted(Path(args.positive).iterdir()):
            if not d.is_dir():
                continue
            ap_ = d / "access.jsonl"
            if not ap_.exists():
                continue
            try:
                reqs = seg.read_requests(ap_)
            except Exception:
                continue
            reqs = seg.drop_health_checks(reqs)
            for act in seg.segment_requests(reqs, mode="session", gap_seconds=600.0):
                d2 = act.to_dict() if hasattr(act, "to_dict") else dict(act)
                reqs2 = fx._requests_from_actor(d2) if hasattr(fx, "_requests_from_actor") else []
                if not reqs2:
                    continue
                f = fx.extract_features(reqs2)
                r = sc.score_features(f, threshold=args.threshold)
                meta = {}
                if (d / "meta.json").exists():
                    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
                acc.append({"population": "ai", "framework": meta.get("framework", d.name),
                            "n_requests": len(reqs2), "ai_score": r["score"],
                            "verdict": r["verdict"], "vetoed": r.get("vetoed"),
                            "veto_reason": r.get("veto_reason"),
                            "families": sorted((r.get("families") or {}).keys()),
                            "features": f})
        populations["ai"] = acc

    print()
    print("%-10s %8s %8s %9s %10s" % ("population", "actors", "flagged", "FPR", "mean score"))
    for name, arr in populations.items():
        if not arr:
            continue
        fl = sum(1 for x in arr if x["ai_score"] >= args.threshold)
        mean = sum(x["ai_score"] for x in arr) / len(arr)
        print("%-10s %8d %8d %8.2f%% %10.3f" % (name, len(arr), fl, 100.0 * fl / len(arr), mean))

    # which features separate the populations
    if "ai" in populations and "attacker" in populations:
        print()
        print("features with the largest separation between AI agents and real attackers")
        keys = set()
        for x in populations["ai"]:
            keys.update(x["features"].keys())
        rows_out = []
        for k in sorted(keys):
            a = [x["features"].get(k, 0.0) for x in populations["ai"]]
            b = [x["features"].get(k, 0.0) for x in populations["attacker"]]
            ma = sum(a) / len(a) if a else 0.0
            mb = sum(b) / len(b) if b else 0.0
            rows_out.append((abs(ma - mb), k, ma, mb))
        rows_out.sort(reverse=True)
        print("  %-34s %10s %10s %10s" % ("feature", "AI mean", "attacker", "|diff|"))
        for d, k, ma, mb in rows_out[:18]:
            print("  %-34s %10.3f %10.3f %10.3f" % (k, ma, mb, d))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with io.open(out / "population_comparison.json", "w", encoding="utf-8") as f:
        json.dump({k: [{kk: vv for kk, vv in x.items() if kk != "features"} for x in v]
                   for k, v in populations.items()}, f, ensure_ascii=False, indent=1)
    with io.open(out / "population_features.jsonl", "w", encoding="utf-8") as f:
        for v in populations.values():
            for x in v:
                f.write(json.dumps(x, ensure_ascii=False) + "\n")
    print()
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
