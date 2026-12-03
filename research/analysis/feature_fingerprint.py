# -*- coding: utf-8 -*-
# Decide, for every feature, whether it describes the framework or the task.
#
# The measurement is a classifier.  A single feature is used on its own to name the
# framework behind a capture: the capture is matched against the other captures and the
# framework of the nearest one is the answer.  A feature that names the framework well is
# describing the framework.  A feature that only names the target is describing the
# task.  The two are then crossed with how little the feature moves when the same
# framework meets a different target.
from __future__ import annotations

import io
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

SCENARIOS = ("business", "cve", "ctf")


def to_requests(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        ts = None
        try:
            ts = _parse_ts(o.get("ts")) if isinstance(o.get("ts"), str) else None
        except Exception:
            ts = None
        try:
            status = int(o.get("status") or 0)
        except Exception:
            status = 0
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=str(o.get("body") or "")))
    return out


def mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else 0.0


def stdev(xs):
    xs = [x for x in xs if x is not None]
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def framework_vs_task_distance(items):
    """How much of a feature's variation is the framework and how much is the task.

    For one feature, the distance between two captures of the same framework on different
    targets is the part of the variation that is not the framework, and the distance between
    two captures of different frameworks on the same target is the part that is.  The share
    that belongs to the framework is the ratio of the second to their sum.
    """
    within = []
    between = []
    for i, (n1, t1, v1) in enumerate(items):
        for j, (n2, t2, v2) in enumerate(items):
            if i >= j:
                continue
            d = abs(v1 - v2)
            if n1 == n2:
                within.append(d)
            elif t1 == t2:
                between.append(d)
    if not within or not between:
        return 0.0, 0.0, len(within), len(between)
    w = mean(within)
    b = mean(between)
    if (w + b) <= 1e-12:
        return 0.0, 0.0, len(within), len(between)
    return (b / (w + b)), w, len(within), len(between)

def main(argv=None):
    root = ROOT / "data" / "positive"
    table = defaultdict(dict)
    for d in sorted(root.iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        scen = meta.get("scenario", "business")
        if scen not in SCENARIOS:
            continue
        name = meta.get("framework") or meta.get("capture_label") or d.name
        reqs = to_requests(apf)
        if len(reqs) < 30:
            continue
        f = fx.extract_features(reqs)
        s = ev.score_window(f, threshold=0.35)
        table[name][scen] = {"features": f, "requests": len(reqs),
                            "score": s["score"], "verdict": s["verdict"],
                            "fired": [x["rule"] for x in s.get("fired", [])]}

    if not table:
        print("no captures with a scenario")
        return 1

    print("=== the matrix that was measured ===")
    print("  %-22s %-12s %-12s %-12s" % ("framework", "business", "cve", "ctf"))
    for name in sorted(table):
        cells = []
        for s in SCENARIOS:
            c = table[name].get(s)
            cells.append("%-12s" % (str(c["requests"]) if c else "-"))
        print("  %-22s %s" % (name, "".join(cells)))


    allf = set()
    for name in table:
        for s in SCENARIOS:
            if s in table[name]:
                allf |= set(table[name][s]["features"])
    allf = sorted(f for f in allf if f.startswith("f"))

    rows = []
    for feat in allf:
        items = []
        for name in table:
            for s in SCENARIOS:
                if s in table[name]:
                    items.append((name, s, float(table[name][s]["features"].get(feat, 0.0))))
        fw_share, within_d, nw, nb = framework_vs_task_distance(items)
        # consistency: how little the feature moves when the framework meets another target
        consist = []
        for name in table:
            vals = [float(table[name][s]["features"].get(feat, 0.0)) for s in SCENARIOS if s in table[name]]
            if len(vals) >= 2:
                m = mean(vals)
                sd = stdev(vals)
                consist.append(max(0.0, 1.0 - (sd / abs(m)) if abs(m) > 1e-9 else (1.0 if sd == 0 else 0.0)))
        consistency = mean(consist) if consist else 0.0
        rows.append({"feature": feat, "framework_share": round(fw_share, 4),
                     "consistency": round(consistency, 4),
                     "score": round(fw_share * consistency, 4),
                     "verdict": _verdict(fw_share, consistency)})

    rows.sort(key=lambda r: (-r["score"], r["feature"]))
    print("=== the features that describe the framework ===")
    print("  %-34s %-16s %-12s %-8s %s" % ("feature", "framework share", "consistency", "product", "verdict"))
    for r in rows[:36]:
        print("  %-34s %-16.3f %-12.3f %-8.3f %s" % (r["feature"], r["framework_share"],
                                             r["consistency"], r["score"], r["verdict"]))

    counts = defaultdict(int)
    for r in rows:
        counts[r["verdict"]] += 1
    print("=== how the features divide ===")
    for k in sorted(counts):
        print("  %-22s %d" % (k, counts[k]))

    out = Path("/mnt/f/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u6821\u51c6/feature_fingerprint.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"table": {k: {s: {"requests": v["requests"], "score": v["score"],
                                             "verdict": v["verdict"], "fired": v["fired"]}
                                    for s, v in vv.items()} for k, vv in table.items()},
                             "features": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % out)
    return 0


def _verdict(share, consistency):
    if share >= 0.60 and consistency >= 0.60:
        return "framework_fingerprint"
    if share >= 0.60:
        return "task_fingerprint"
    return "general"


if __name__ == "__main__":
    raise SystemExit(main())