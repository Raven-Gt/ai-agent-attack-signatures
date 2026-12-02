# -*- coding: utf-8 -*-
"""Extract behavioural features from the honeypot HTTP corpus and score it with our detector.

The honeypot corpus is the only part of the dataset where a *real* attacker was
observed against a live service, segmented by a protocol-level session id (SSH) or by
source address and time window (HTTP).  This script

  1. reads the honeypot HTTP events,
  2. segments them into behavioural actors,
  3. extracts the same 103 features the detector uses everywhere else,
  4. scores every actor with the published evidence rules,
  5. writes the per-actor feature vectors and the score distribution.

Usage:
    python -m research.evaluation.honeypot_features --events <http_events.jsonl> [--out DIR]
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
from research.pipeline import score_actor as sc


def load_events(path):
    rows = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
    return rows


def to_request(o):
    return Request(
        ts=_parse_ts(o.get("timestamp") or ""),
        rid=str(o.get("request_id") or ""),
        src=str(o.get("src_ip") or ""),
        method=str(o.get("request_method") or "GET").upper(),
        uri=str(o.get("request_uri") or "/"),
        args="",
        status=int(o.get("status") or 0),
        bytes=0,
        rt=0.0,
        urt="",
        uaddr="",
        host=str(o.get("host") or ""),
        ua=str(o.get("user_agent") or ""),
        ref=str(o.get("referer") or ""),
        user="",
        role="",
        body=str(o.get("body_text") or ""),
    )


def segment(rows, window_minutes=10):
    buckets = defaultdict(list)
    for o in rows:
        ts = o.get("timestamp") or ""
        ip = str(o.get("src_ip") or "")
        try:
            dt = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
        except Exception:
            continue
        key = (ip, dt.replace(minute=(dt.minute // window_minutes) * window_minutes,
                               second=0, microsecond=0))
        buckets[key].append(o)
    out = []
    for (ip, win), rs in buckets.items():
        rs.sort(key=lambda x: x.get("timestamp") or "")
        out.append({
            "actor_id": "hp_%s_%s" % (ip.replace(".", "-"), win.strftime("%Y%m%dT%H%M")),
            "src_ip": ip,
            "t_start": win.isoformat(),
            "n_requests": len(rs),
            "web_class": Counter(str(r.get("web_class") or "") for r in rs).most_common(1)[0][0],
            "attack_type": Counter(str(r.get("attack_type") or "") for r in rs).most_common(1)[0][0],
            "requests": rs,
        })
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--window", type=int, default=10)
    ap.add_argument("--threshold", type=float, default=0.35)
    args = ap.parse_args(argv)

    rows = load_events(args.events)
    print("events: %d" % len(rows))
    actors = segment(rows, args.window)
    print("behavioural actors: %d" % len(actors))

    feats = []
    scores = []
    for a in actors:
        reqs = [to_request(o) for o in a["requests"]]
        f = fx.extract_features(reqs)
        r = sc.score_features(f, threshold=args.threshold)
        a2 = dict(a)
        a2.pop("requests", None)
        a2["ai_score"] = r["score"]
        a2["verdict"] = r["verdict"]
        a2["fired_families"] = sorted((r.get("families") or {}).keys())
        a2["vetoed"] = r.get("vetoed")
        a2["veto_reason"] = r.get("veto_reason")
        feats.append({"actor_id": a2["actor_id"], "actor_class": "honeypot_http",
                      "n_requests": a2["n_requests"], "web_class": a2["web_class"],
                      "attack_type": a2["attack_type"], "features": f})
        scores.append(a2)

    n = len(scores)
    fp = sum(1 for s in scores if s["ai_score"] >= args.threshold)
    print("scored actors: %d   flagged at %.2f: %d (%.2f%%)" % (n, args.threshold, fp, 100.0 * fp / max(1, n)))
    print("by web_class:")
    byc = defaultdict(lambda: [0, 0])
    for s in scores:
        byc[s["web_class"]][0] += 1
        if s["ai_score"] >= args.threshold:
            byc[s["web_class"]][1] += 1
    for k, (tot, f_) in sorted(byc.items(), key=lambda kv: -kv[1][0]):
        print("   %-16s %5d actors  flagged %-4d (%.2f%%)" % (k, tot, f_, 100.0 * f_ / max(1, tot)))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with io.open(out / "honeypot_http_features.jsonl", "w", encoding="utf-8") as f:
        for x in feats:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    with io.open(out / "honeypot_http_scores.json", "w", encoding="utf-8") as f:
        json.dump({"actors": n, "flagged": fp, "threshold": args.threshold,
                   "fpr": fp / max(1, n), "by_web_class": {k: v for k, v in byc.items()},
                   "scores": scores}, f, ensure_ascii=False, indent=1)
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
