"""Measure the separation of the newly added features across the populations.

The features added after the public traffic run are intent features rather than shape
features: what the request was for, not how many there were. They are measured here on
the laboratory populations and on the crawler actors taken from real traffic, because a
feature that only separates the laboratory from itself is not worth adding.
"""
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
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx

NEW = ["f13_api_spec_ratio", "f13_crawl_index_ratio", "f13_doc_intent_ratio",
       "f11_body_present_ratio", "f11_body_policy_ratio", "f11_body_generated_id_ratio"]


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
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=str(o.get("body") or "")))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--crawler-dir", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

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
        rows = []
        for line in apf.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
        by = defaultdict(list)
        for r in to_requests(rows):
            role = label_for_request(lab, r.src, r.ua)
            if role == "noise":
                continue
            by[(r.src, role)].append(r)
        for key, reqs in by.items():
            if len(reqs) < 5:
                continue
            pops[key[1]].append(fx.extract_features(reqs))

    if args.crawler_dir:
        for f in sorted(Path(args.crawler_dir).glob("*.jsonl")):
            rows = []
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
            reqs = to_requests(rows)
            if len(reqs) < 5:
                continue
            pops["crawler"].append(fx.extract_features(reqs))

    def med(rs, k):
        v = sorted(r.get(k, 0.0) for r in rs)
        return v[len(v) // 2] if v else 0.0

    print("=== \u65b0\u7279\u5f81\u5728\u516d\u4e2a\u7fa4\u4f53\u4e0a\u7684\u4e2d\u4f4d\u6570 ===")
    names = sorted(pops)
    for k in NEW:
        print("  %-32s %s" % (k, "  ".join("%-14s" % n for n in names)))
        print("  %-32s %s" % ("", "  ".join("%-14.4f" % med(pops[n], k) for n in names)))
        # how many actors are above a simple threshold
        for thr in (0.001, 0.01, 0.05):
            hit = {n: sum(1 for r in pops[n] if r.get(k, 0.0) >= thr) for n in names}
            print("      >= %-7s %s" % (thr, {n: "%d/%d" % (hit[n], len(pops[n])) for n in names}))
        print()

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps({
            "populations": {n: len(pops[n]) for n in names},
            "medians": {k: {n: med(pops[n], k) for n in names} for k in NEW},
        }, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())