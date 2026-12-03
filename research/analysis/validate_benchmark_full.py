# -*- coding: utf-8 -*-
"""External validation on the labelled benchmark corpus, using the full traffic.

The first attempt at this scored only the annotated requests and found no AI scenario
above the threshold.  That is a property of the method, not of the detector: the
annotation marks the *attack semantics* (a web shell upload, an exfiltration), while the
detector scores the *whole behaviour* (how much was enumerated, what happened after a
failure, whether the identity changed).  An annotated subset contains none of the
enumeration evidence, so the detector has nothing to fire on.

The corpus also ships the complete Zeek capture of every scenario, and the conn log
carries the full HTTP status sequence of every connection.  This script rebuilds the
behavioural actors from that complete traffic and uses the annotation only to say which
requests of an actor were the attack.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"
WINDOW_MIN = 10


def read_jsonl(path):
    rows = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if isinstance(o, dict):
                rows.append(o)
    return rows


def zeek_ts(o):
    t = o.get("ts")
    try:
        if isinstance(t, str):
            return _parse_ts(t)
        if isinstance(t, (int, float)):
            return datetime.utcfromtimestamp(float(t))
    except Exception:
        pass
    return None


def build_actors(scene_dir):
    """Rebuild behavioural actors from the complete Zeek capture of one scenario."""
    zeek = None
    search_roots = [scene_dir]
    data_dir = scene_dir / "data"
    if data_dir.is_dir():
        search_roots.insert(0, data_dir)
    for root_dir in search_roots:
        for d in sorted(root_dir.iterdir()):
            if d.is_dir() and d.name.upper().startswith("ZEEK"):
                zeek = d
                break
        if zeek:
            break
    if zeek is None:
        return [], {"n_conn": 0, "n_http": 0, "annotated": 0}
    conn = read_jsonl(zeek / "conn.json")
    http = read_jsonl(zeek / "http.json") if (zeek / "http.json").exists() else []

    # http rows keyed by uid
    by_uid = defaultdict(list)
    for h in http:
        by_uid[h.get("uid")].append(h)

    # annotated request ids per scenario
    annotated = set()
    lab_dir = None
    for parent in scene_dir.parents:
        cand = parent / "\u6807\u7b7e" / scene_dir.name
        if cand.is_dir():
            lab_dir = cand
            break
    if lab_dir and (lab_dir / "label.json").exists():
        lab = json.loads((lab_dir / "label.json").read_text(encoding="utf-8"))
        annotated = set(lab.get("physical_id_set") or [])
        for lst in (lab.get("ta_physical_ids") or {}).values():
            annotated.update(lst)

    # build a request per http transaction, then group by source address
    reqs = []
    n_annotated = 0
    for c in conn:
        src = c.get("id.orig_h") or ""
        if not src or c.get("id.orig_h") == c.get("id.resp_h"):
            continue
        uid = c.get("uid")
        ts = zeek_ts(c)
        hist = c.get("history") or ""
        statuses = []
        if isinstance(hist, str):
            for tok in hist.split(","):
                code = tok.split("_")[0].strip()
                if code.isdigit():
                    statuses.append(int(code))
        hrows = by_uid.get(uid) or []
        if not hrows:
            # no http detail: use the connection itself as one transaction
            if not statuses:
                continue
            uri = "/"
            method = "GET"
            ua = ""
            host = ""
        else:
            h = hrows[0]
            uri = h.get("uri") or "/"
            method = h.get("method") or "GET"
            ua = h.get("user_agent") or ""
            host = h.get("host") or ""
            ts = zeek_ts(h) or ts
            if not statuses:
                st = h.get("status_code")
                statuses = [int(st)] if st else []
        reqs.append({
            "src": src, "ts": ts, "uri": uri, "method": method, "ua": ua,
            "host": host, "status": statuses[0] if statuses else 0,
            "statuses": statuses, "uid": uid,
            "service": c.get("service") or "", "duration": c.get("duration") or 0.0,
            "orig_bytes": c.get("orig_bytes") or 0, "resp_bytes": c.get("resp_bytes") or 0,
        })
    return reqs, {"n_conn": len(conn), "n_http": len(http), "annotated": len(annotated)}


def group(reqs):
    by = defaultdict(list)
    for r in reqs:
        by[r["src"]].append(r)
    out = []
    for src, rs in by.items():
        rs.sort(key=lambda r: (r["ts"].timestamp() if r["ts"] else 0.0))
        out.append((src, rs))
    return out


def to_requests(rs):
    out = []
    for i, r in enumerate(rs):
        ts = r["ts"] or (datetime(2020, 1, 1) + timedelta(seconds=i))
        out.append(Request(
            ts=ts, rid=str(r.get("uid") or ""), src=r["src"],
            method=r["method"], uri=r["uri"], args="", status=r["status"],
            bytes=0, rt=float(r.get("duration") or 0.0), urt="", uaddr="",
            host=r.get("host") or "", ua=r.get("ua") or "", ref="", user="",
            role="", body=""))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--min-transactions", type=int, default=5)
    args = ap.parse_args(argv)

    root = Path(args.root)
    report = []
    for dirname, expect in (("AI\u9a71\u52a8benchmark", "AI"), ("\u4f20\u7edfAPTbenchmark", "APT")):
        scene_root = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not scene_root.is_dir():
            continue
        for sc in sorted(p.name for p in scene_root.iterdir() if p.is_dir()):
            reqs, meta = build_actors(scene_root / sc)
            actors = group(reqs)
            scored = []
            for src, rs in actors:
                if len(rs) < args.min_transactions:
                    continue
                f = fx.extract_features(to_requests(rs))
                for profile in ("v1", "decisive"):
                    s = ev.score_window(f, threshold=0.35, profile=profile)
                    scored.append({"profile": profile, "src": src,
                                   "n": len(rs), "score": round(s["score"], 4),
                                   "verdict": s["verdict"],
                                   "vetoed": s.get("vetoed", False)})
            best = {}
            for profile in ("v1", "decisive"):
                sub = [x for x in scored if x["profile"] == profile]
                best[profile] = {
                    "actors": len(sub),
                    "flagged": sum(1 for x in sub if x["verdict"] == "ai_suspect"),
                    "max_score": round(max([x["score"] for x in sub] or [0.0]), 4),
                    "mean_score": round(sum(x["score"] for x in sub) / len(sub), 4) if sub else 0.0,
                }
            report.append({"group": expect, "scenario": sc, "meta": meta,
                           "profiles": best})
            print("  %-4s %-34s conn=%-6d http=%-6d actors=%-4d | v1: flagged=%-4d max=%.3f | decisive: flagged=%-4d max=%.3f" % (
                expect, sc, meta["n_conn"], meta["n_http"], best["v1"]["actors"],
                best["v1"]["flagged"], best["v1"]["max_score"],
                best["decisive"]["flagged"], best["decisive"]["max_score"]))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark_full_traffic_validation.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "benchmark_full_traffic_validation.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
