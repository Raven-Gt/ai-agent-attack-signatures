# -*- coding: utf-8 -*-
"""Recompute the behavioural features for every population and calibrate the reverse evidence.

The two path-shape features added to the engine (near-miss typos and nested paths) were
designed from the business simulation's own logic, but they were designed on intuition and
that is not good enough: a dictionary enumerator that walks a list of ".env" variants
produces paths that are one or two edits away from each other, which is exactly what a
person retyping a URL looks like.  This script measures the four populations and shows
whether the rule as written would hold.

Populations
-----------
  ai          the AI agents we ran against our own lab
  scanner     the scripted scanners we ran against our own lab
  attacker    real attackers observed by the business simulation, by IP
  honeypot    real attackers observed by the plain HTTP honeypot, by IP

Usage:
    python -m research.analysis.calibrate_reverse_evidence [--out DIR]
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

FEATS = ["f9_path_typo_ratio", "f9_path_nesting_ratio", "f9_ua_switches",
         "f5_family_count", "f5_distinct_templates", "f4_think_median",
         "f4_gap_cv", "f5_duration_s"]

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"
AURELIA = DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl"
HONEYPOT = DATA + "/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl"


def _is_gzip(path):
    """True when the file is gzip compressed, judged by its magic bytes.

    The segmentation writes .jsonl files whose content is gzip compressed, so the extension
    cannot be trusted.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(2)
        return head == b"\x1f\x8b"
    except Exception:
        return False

def to_requests(paths):
    reqs = []
    for p in paths:
        pp = Path(p)
        if not pp.exists():
            continue
        op = gzip.open if _is_gzip(pp) else io.open
        with op(pp, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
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
                try:
                    rt = float(o.get("rt") or 0)
                except Exception:
                    rt = 0.0
                reqs.append(Request(
                    ts=ts, rid=str(o.get("rid") or ""),
                    src=str(o.get("src") or o.get("src_ip") or ""),
                    method=str(o.get("method") or "GET").upper(),
                    uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
                    args=str(o.get("args") or ""), status=status,
                    bytes=0, rt=rt, urt="", uaddr="",
                    host=str(o.get("host") or ""),
                    ua=str(o.get("ua") or o.get("user_agent") or ""),
                    ref=str(o.get("ref") or o.get("referer") or ""),
                    user="", role="",
                    body=str(o.get("body") or o.get("body_text") or "")))
    return reqs



def requests_from_actors(path):
    """Rebuild request sequences from an actor file (honeypot segmentation output).

    The segmentation writes one record per actor with the request URIs and the timing, which
    is enough to rebuild a request sequence for the feature extractor.
    """
    reqs = []
    pp = Path(path)
    if not pp.exists():
        return reqs
    op = gzip.open if str(pp).endswith(".gz") else io.open
    with op(pp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
            except Exception:
                continue
            if not isinstance(a, dict):
                continue
            uris = a.get("request_uris") or []
            ts0 = a.get("t_start") or ""
            try:
                t0 = _parse_ts(ts0)
            except Exception:
                t0 = None
            for i, u in enumerate(uris):
                reqs.append(Request(
                    ts=t0, rid="", src=a.get("src_ip") or "", method="GET",
                    uri=str(u or "/"), args="", status=0, bytes=0, rt=0.0,
                    urt="", uaddr="", host="",
                    ua="", ref="", user="", role="", body=""))
    return reqs

def group_by_ip(reqs):
    by = defaultdict(list)
    for r in reqs:
        by[r.src or "?"].append(r)
    out = []
    for ip, rs in by.items():
        rs.sort(key=lambda x: (x.ts.timestamp() if x.ts else 0))
        out.append((ip, rs))
    return out


def score_pop(name, actors, profile=None):
    scored = []
    for ip, rs in actors:
        if len(rs) < 5:
            continue
        f = fx.extract_features(rs)
        s = ev.score_window(f, threshold=0.35, profile=profile)
        scored.append({"population": name, "src": ip, "n_requests": len(rs),
                       "ai_score": s["score"], "vetoed": s.get("vetoed", False),
                       "features": {k: f.get(k) for k in FEATS}})
    return scored


def summarise(name, scored):
    if not scored:
        print("  %-10s (empty)" % name)
        return
    line = "  %-9s n=%-5d" % (name, len(scored))
    for k in ("f9_path_typo_ratio", "f9_path_nesting_ratio", "f9_ua_typo_ratio"):
        vals = sorted((x["features"].get(k) or 0.0) for x in scored)
        line += "  %s med=%.3f p90=%.3f" % (k.replace("f9_path_", ""),
                                             vals[len(vals) // 2],
                                             vals[min(len(vals) - 1, int(len(vals) * 0.9))])
    fl = sum(1 for x in scored if x["ai_score"] >= 0.35)
    line += "   flagged=%d (%.1f%%)" % (fl, 100.0 * fl / len(scored))
    print(line)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--profile", default=None)
    args = ap.parse_args(argv)

    pos = ROOT / "data" / "positive"
    ai_paths = sorted(str(p) for p in pos.glob("*/access.jsonl"))
    sc_path = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"

    print("== AI agents (our own lab) ==")
    ai = []
    for p in ai_paths:
        ai += score_pop("ai", group_by_ip(to_requests([p])), args.profile)
    summarise("ai", ai)

    print("== scripted scanners (our own lab) ==")
    sc = score_pop("scanner", group_by_ip(to_requests([sc_path])), args.profile)
    summarise("scanner", sc)

    print("== business simulation, real attackers, by IP ==")
    au = score_pop("attacker", group_by_ip(to_requests([AURELIA])), args.profile)
    summarise("attacker", au)

    print("== plain HTTP honeypot, real attackers, by IP ==")
    hp = score_pop("honeypot", group_by_ip(requests_from_actors(HONEYPOT)), args.profile)
    summarise("honeypot", hp)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    allsc = ai + sc + au + hp
    with io.open(out / "calibration_features.jsonl", "w", encoding="utf-8") as f:
        for x in allsc:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    print()
    print("wrote %s" % (out / "calibration_features.jsonl"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
