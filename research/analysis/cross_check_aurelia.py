# -*- coding: utf-8 -*-
"""Cross-check the detector against the business simulation's own labels.

The business simulation classifies every actor it observes - probe, explorer, hunter,
agent or scanner - and writes that label into every log line.  It therefore provides an
independent opinion on the same traffic our detector sees, which is what a cross-check
needs: the label was produced by different code, from different evidence, and it was never
tuned on our data.

The script groups the log lines by source address, scores each group with our detector,
and prints the confusion matrix against the simulation's label, plus the agreement on the
subset where the simulation's label is unambiguous.

Usage:
    python -m research.analysis.cross_check_aurelia [--app FILE ...] [--out DIR]
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"
DEFAULT_APP = [
    DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl",
    DATA + "/aurelia\u6807\u7b7e/aurelia_app_1.jsonl",
]

# The simulation's label means: a scanner and a probe are certainly not an agent; a hunter
# and an explorer are human-like browsing; an agent is the only label that means "AI".
NOT_AGENT = {"scanner", "probe"}
IS_AGENT = {"agent"}


def load(paths):
    rows = []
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
                if not isinstance(o, dict) or o.get("is_local_test"):
                    continue
                rows.append(o)
    return rows


def to_request(o):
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
        dur = float(o.get("duration_ms") or 0)
    except Exception:
        dur = 0.0
    return Request(
        ts=ts, rid=str(o.get("request_id") or ""), src=str(o.get("src_ip") or ""),
        method=str(o.get("method") or "GET").upper(),
        uri=str(o.get("path") or "/"), args=str(o.get("query") or ""),
        status=status, bytes=0, rt=dur, urt="", uaddr="",
        host=str(o.get("host") or ""), ua=str(o.get("user_agent") or ""),
        ref=str(o.get("referer") or ""), user=str(o.get("user_id") or ""),
        role="", body=str(o.get("body_text") or ""))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", nargs="+", default=DEFAULT_APP)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--min-requests", type=int, default=5)
    args = ap.parse_args(argv)

    rows = load(args.app)
    print("events: %d" % len(rows))

    by_ip = defaultdict(list)
    for o in rows:
        if o.get("method"):
            by_ip[o.get("src_ip") or "?"].append(o)

    scored = []
    for ip, evs in by_ip.items():
        if len(evs) < args.min_requests:
            continue
        evs.sort(key=lambda o: str(o.get("ts") or ""))
        labels = Counter(e.get("actor_type") for e in evs if e.get("actor_type"))
        if not labels:
            continue
        label, votes = labels.most_common(1)[0]
        purity = votes / sum(labels.values())
        reqs = [to_request(e) for e in evs]
        f = fx.extract_features(reqs)
        s = ev.score_window(f, threshold=0.35)
        scored.append({
            "src_ip": ip, "label": label, "label_purity": round(purity, 3),
            "n_requests": len(reqs),
            "our_score": s["score"], "our_verdict": s["verdict"],
            "our_vetoed": s.get("vetoed", False),
            "sim_agent_score": evs[-1].get("agent_score"),
            "sim_human_score": evs[-1].get("human_score"),
            "sim_referenced_prev_rate": sum(1 for e in evs if e.get("referenced_prev")) / len(evs),
            "features": f,   # keep every feature so the rule diagnostic can run offline
            "feature_subset": {k: f.get(k) for k in (
                "f9_path_typo_ratio", "f9_path_nesting_ratio", "f9_ua_typo_ratio",
                "f6_same_endpoint_run_max", "f5_family_count", "f9_ua_switches",
                "f7_identity_churn", "f4_think_median")},
        })

    print("actors scored: %d" % len(scored))
    if not scored:
        return 1

    print()
    print("confusion matrix: our verdict (rows) against the simulation label (columns)")
    cols = sorted({x["label"] for x in scored})
    print("  %-16s %s" % ("", " ".join("%10s" % c for c in cols)))
    for verdict in ("ai_suspect", "not_ai_suspect"):
        line = "  %-16s" % verdict
        for c in cols:
            line += " %10d" % sum(1 for x in scored
                                  if x["our_verdict"] == verdict and x["label"] == c)
        print(line)

    print()
    tp = sum(1 for x in scored if x["our_verdict"] == "ai_suspect" and x["label"] in IS_AGENT)
    fn = sum(1 for x in scored if x["our_verdict"] == "not_ai_suspect" and x["label"] in IS_AGENT)
    fp = sum(1 for x in scored if x["our_verdict"] == "ai_suspect" and x["label"] in NOT_AGENT)
    tn = sum(1 for x in scored if x["our_verdict"] == "not_ai_suspect" and x["label"] in NOT_AGENT)
    print("against the simulation's labels:")
    print("  simulation says agent  : our verdict agrees %d, disagrees %d" % (tp, fn))
    print("  simulation says not    : our verdict agrees %d, disagrees %d" % (tn, fp))
    agree = tp + tn
    print("  agreement: %d/%d = %.1f%%" % (agree, len(scored), 100.0 * agree / len(scored)))
    if tp + fp:
        print("  our precision against the agent label: %.1f%%" % (100.0 * tp / (tp + fp)))
    if tp + fn:
        print("  our recall against the agent label: %.1f%%" % (100.0 * tp / (tp + fn)))

    print()
    print("feature medians by the simulation's label:")
    keys = ["f9_path_typo_ratio", "f9_path_nesting_ratio", "f9_ua_typo_ratio",
            "f6_same_endpoint_run_max", "f5_family_count", "f9_ua_switches",
            "sim_referenced_prev_rate"]
    print("  %-28s %s" % ("feature", " ".join("%10s" % c[:10] for c in cols)))
    for k in keys:
        line = "  %-28s" % k
        for c in cols:
            vals = sorted(x["features"].get(k, x.get(k, 0)) or 0 for x in scored if x["label"] == c)
            line += " %10.3f" % (vals[len(vals) // 2] if vals else 0.0)
        print(line)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with io.open(out / "aurelia_cross_check.json", "w", encoding="utf-8") as f:
        json.dump({"scored": scored,
                   "confusion": {"true_agent": [tp, fn], "not_agent": [tn, fp]},
                   "agreement": agree, "total": len(scored)}, f, ensure_ascii=False, indent=1)
    print()
    print("wrote %s" % (out / "aurelia_cross_check.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
