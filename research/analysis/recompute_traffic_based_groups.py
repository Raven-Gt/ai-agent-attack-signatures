# -*- coding: utf-8 -*-
# Recompute every population with the actor grouping taken from the traffic.
#
# An actor is one address inside one capture.  Within it, the traffic the actor made with a
# general purpose tool is delegation, and the traffic it made itself is the actor.  The
# judgement belongs to the actor, so it is computed on the traffic the actor made itself.
# A scan that only ever uses a tool is a script and is judged as one.
from __future__ import annotations

import argparse
import io
import json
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
from research.engine.actor_roles import classify_actor, split_actor
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev


def to_requests(rows):
    out = []
    for o in rows:
        ts = o.get("ts")
        try:
            ts = _parse_ts(ts) if isinstance(ts, str) else ts
        except Exception:
            ts = None
        try:
            status = int(o.get("status") or 0)
        except Exception:
            status = 0
        try:
            nbytes = int(o.get("bytes") or 0)
        except Exception:
            nbytes = 0
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=nbytes, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=str(o.get("body") or "")))
    return out


def load_rows(path):
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            pass
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", type=float, default=0.35)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    groups = defaultdict(list)
    detail = []
    for d in sorted((ROOT / "data" / "positive").iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        scenario = meta.get("scenario", "business")
        by_src = defaultdict(list)
        for r in to_requests(load_rows(apf)):
            by_src[r.src].append(r)
        for src, reqs in sorted(by_src.items()):
            info = classify_actor(reqs)
            if info["n_requests"] < 5:
                continue
            own, delegated = split_actor(reqs)
            judged = own if info["role"] == "agent" and len(own) >= 5 else reqs
            f = fx.extract_features(judged)
            s = ev.score_window(f, threshold=args.threshold)
            g = "%s/%s" % (scenario, info["role"])
            groups[g].append(s["score"] >= args.threshold)
            detail.append({"capture": d.name, "scenario": scenario, "src": src,
                          "role": info["role"], "n": info["n_requests"],
                          "n_own": info["n_own"], "n_delegated": info["n_delegated"],
                          "delegation_ratio": round(info["delegation_ratio"], 4),
                          "judged_on": len(judged), "score": round(s["score"], 4),
                          "verdict": s["verdict"],
                          "fired": [x["rule"] for x in s.get("fired", [])],
                          "user_agents": info["user_agents"]})

    print("=== populations with the traffic based grouping ===")
    for g in sorted(groups):
        v = groups[g]
        print("  %-26s %d/%d" % (g, sum(1 for x in v if x), len(v)))

    print("=== per actor ===")
    for r in detail:
        print("  %-22s %-10s %-14s own=%-6d del=%-6d ratio=%.3f judged=%-6d score=%.4f %-14s %s" % (
            r["capture"], r["scenario"], r["role"], r["n_own"], r["n_delegated"],
            r["delegation_ratio"], r["judged_on"], r["score"], r["verdict"], ",".join(r["fired"])))

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(detail, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())