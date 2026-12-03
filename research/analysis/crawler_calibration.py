"""Calibrate the detector against the negative population that actually produces false positives.

The laboratory negative set contains real attackers and tool driven scanners. It
contains no crawler, and the public traffic run showed that a crawler is what the
detector flags most often on real internet traffic.

This script puts the crawled actors into the negative set and then measures the
candidate repairs against all five populations at once, so that a change that lowers
the false positive rate is also shown to keep the agent detection rate.
"""
from __future__ import annotations

import argparse
import io
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev


def load_capture(path, label=None):
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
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
        rows.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=""))
    return rows


FEATURE_CACHE = {}


def score(rows, threshold, overrides=None, params=None):
    if len(rows) < 5:
        return None
    key = id(rows)
    f = FEATURE_CACHE.get(key)
    if f is None:
        f = fx.extract_features(rows)
        FEATURE_CACHE[key] = f
    s = ev.score_window(f, threshold=threshold, overrides=overrides or None, params=params)
    return {"score": s["score"], "verdict": s["verdict"],
            "fired": [x["rule"] for x in s.get("fired", [])], "features": f}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--crawler-dir", required=True)
    ap.add_argument("--threshold", type=float, default=0.35)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    # the crawler actors: one file per address, each file is one actor
    crawler = []
    for f in sorted(Path(args.crawler_dir).glob("*.jsonl")):
        r = load_capture(f)
        if len(r) >= 5:
            crawler.append(r)
    print("crawler actors: %d" % len(crawler))

    # the laboratory populations
    pops = defaultdict(list)
    for d in sorted((ROOT / "data" / "positive").iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for r in load_capture(apf):
            role = label_for_request(lab, r.src, r.ua)
            if role == "noise":
                continue
            by[(r.src, role)].append(r)
        for key, reqs in by.items():
            if len(reqs) >= 5:
                pops[key[1]].append(reqs)

    # the field scanner population: the shipped feature file
    import gzip
    neg = ROOT / "data" / "features" / "actor_features.jsonl"
    print("populations: %s" % {k: len(v) for k, v in sorted(pops.items())})

    def report(name, threshold, overrides, params=None):
        out = {}
        for pop, actors in sorted(pops.items()):
            hits = 0
            scored = 0
            for rows in actors:
                s = score(rows, threshold, overrides, params)
                if s is None:
                    continue
                scored += 1
                if s["score"] >= threshold:
                    hits += 1
            out[pop] = (hits, scored)
        hits = 0
        for rows in crawler:
            s = score(rows, threshold, overrides, params)
            if s is None:
                continue
            if s["score"] >= threshold:
                hits += 1
        out["crawler"] = (hits, len(crawler))
        print("  %-42s %s" % (name, {k: "%d/%d" % v for k, v in out.items()}))
        return out

    print("=== candidate repairs, all five populations at once ===")
    results = {}
    results["baseline"] = report("baseline tau=%.2f" % args.threshold, args.threshold, None)
    for t in (0.36, 0.37, 0.38, 0.40, 0.45):
        results["tau_%.2f" % t] = report("tau=%.2f" % t, t, None)
    for w in (0.04, 0.06, 0.08):
        results["e9_%.2f" % w] = report("E9 weight=%.2f" % w, args.threshold, {"E9": w})
    for d in (2.2, 2.4, 2.6, 3.0):
        results["e18d_%.1f" % d] = report("E18 depth=%.1f" % d, args.threshold, None, {"e18_depth": d})
    if args.out:
        Path(args.out).write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())