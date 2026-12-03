# -*- coding: utf-8 -*-
"""Build a labelled behavioural-actor corpus from the aurelia business simulation.

The business simulation already classifies every actor it observes - probe, explorer,
hunter, agent or scanner - and writes that label, together with its own agent_score and
human_score, into every log line.  That makes it the largest labelled behavioural corpus
available to this project, and it is a corpus of *real* attackers rather than of agents we
ran ourselves.

This script groups the log lines by the simulation's own actor id, keeps the label, and
writes one record per actor so that the detector can be scored against a label it did not
produce.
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

def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None


def load(paths):
    rows = []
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
                if o.get("is_local_test"):
                    continue
                rows.append(o)
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--min-requests", type=int, default=5)
    args = ap.parse_args(argv)

    rows = load(args.app)
    print("events: %d" % len(rows))

    by_actor = defaultdict(list)
    for o in rows:
        aid = o.get("actor_id") or ""
        if aid:
            by_actor[aid].append(o)

    labels = Counter(o.get("actor_type") for o in rows if o.get("actor_type"))
    print("label distribution over events: %s" % dict(labels))

    out = []
    for aid, evs in by_actor.items():
        evs.sort(key=lambda o: str(o.get("ts") or ""))
        reqs = [e for e in evs if e.get("method")]
        if len(reqs) < args.min_requests:
            continue
        et = Counter(e.get("event_type") for e in evs if e.get("event_type"))
        ts_all = [parse_ts(e.get("ts")) for e in evs]
        ts_all = [t for t in ts_all if t]
        out.append({
            "actor_id": aid,
            "label": evs[-1].get("actor_type") or "",
            "agent_score": evs[-1].get("agent_score"),
            "human_score": evs[-1].get("human_score"),
            "confidence": evs[-1].get("confidence"),
            "src_ip": evs[-1].get("src_ip") or "",
            "n_requests": len(reqs),
            "n_events": len(evs),
            "t_start": min(ts_all).isoformat() if ts_all else "",
            "t_end": max(ts_all).isoformat() if ts_all else "",
            "event_types": dict(et.most_common(10)),
            "ua_families": dict(Counter(e.get("ua_family") for e in evs if e.get("ua_family")).most_common(5)),
            "path_classes": dict(Counter(e.get("path_class") for e in evs if e.get("path_class")).most_common(6)),
            "payload_families": dict(Counter(e.get("payload_family") for e in evs if e.get("payload_family")).most_common(5)),
            "referenced_prev": sum(1 for e in evs if e.get("referenced_prev")),
            "stages": sorted({e.get("stage") for e in evs if e.get("stage")}),
            "depth_max": max([e.get("depth") or 0 for e in evs] or [0]),
            "paths": [e.get("path") for e in reqs][:400],
            "methods": [e.get("method") for e in reqs][:400],
            "statuses": [e.get("status") for e in reqs][:400],
            "uas": [e.get("user_agent") for e in reqs][:400],
            "intervals_ms": [e.get("inter_arrival_ms") for e in reqs[:400] if e.get("inter_arrival_ms") is not None],
        })

    out.sort(key=lambda a: -a["n_requests"])
    print("labelled actors with >= %d requests: %d" % (args.min_requests, len(out)))
    by_label = Counter(a["label"] for a in out)
    print("by label: %s" % dict(by_label))
    for lbl, n in by_label.most_common():
        sub = [a for a in out if a["label"] == lbl]
        print("  %-10s n=%-6d median_requests=%-6d referenced_prev_rate=%.3f" % (
            lbl, n, sorted(a["n_requests"] for a in sub)[len(sub) // 2],
            sum(a["referenced_prev"] for a in sub) / max(1, sum(a["n_requests"] for a in sub))))

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with gzip.open(args.out, "wt", encoding="utf-8") as f:
        for a in out:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
