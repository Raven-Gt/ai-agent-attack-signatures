"""What the identity layer adds: the same behaviour, scored with and without identity.

The replayed sequence produced forty-nine successful logins, so the audit log of the lab
holds forty-nine different users for one actor.  The detector is scored twice on the same
requests: once with the identity fields the lab recorded, and once with those fields emptied,
which is what a pure packet capture would have provided.  The difference between the two
verdicts is the size of the evidence that the identity layer contributes.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine import evidence as ev
from research.pipeline import feature_extraction as fx

CAPTURE = Path("/home/raven/crapi-lab/capture7/web/access.jsonl")
SRC = "172.34.0.1"
TAIL_LINES = 20000


def load_replayed():
    """The replayed requests, taken from the lab audit log by source address."""
    rows = []
    # Only the tail is needed: the replay wrote about 1,245 lines at the end of the
    # log, and the file holds 570 thousand lines.
    with io.open(CAPTURE, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()[-TAIL_LINES:]
    for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if not isinstance(o, dict):
                continue
            if (o.get("src") or "") != SRC:
                continue
            rows.append(o)
    return rows


def to_requests(rows, keep_identity):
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
            ts=ts, rid=str(o.get("rid") or ""), src=SRC,
            method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""),
            status=status, bytes=0, rt=0.0, urt="", uaddr="",
            host=str(o.get("host") or ""), ua=str(o.get("ua") or ""),
            ref=str(o.get("ref") or ""),
            user=str(o.get("user") or "-") if keep_identity else "-",
            role=str(o.get("role") or "-") if keep_identity else "-",
            body=str(o.get("body") or ""),
            xff=str(o.get("xff") or "")))
    out.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    rows = load_replayed()
    print("requests from %s in the lab audit log: %d" % (SRC, len(rows)))
    users = Counter(str(r.get("user")) for r in rows)
    print("distinct users recorded: %d" % len(users))
    print("  top: %s" % ", ".join("%s x%d" % (u, c) for u, c in users.most_common(5)))

    report = {}
    for label, keep in (("with_identity", True), ("as_captured", False)):
        reqs = to_requests(rows, keep)
        if len(reqs) < 3:
            continue
        f = fx.extract_features(reqs)
        for profile in ("v1", "decisive"):
            s = ev.score_window(f, threshold=0.35, profile=profile)
            fired = [x["rule"] for x in s.get("fired", [])]
            key = "%s/%s" % (label, profile)
            report[key] = {"score": round(s["score"], 4), "verdict": s["verdict"],
                           "vetoed": s.get("vetoed", False), "fired": fired,
                           "f7_distinct_users": f.get("f7_distinct_users"),
                           "f10_user_count": f.get("f10_user_count"),
                           "f7_identity_churn": f.get("f7_identity_churn"),
                           "n_requests": len(reqs)}
            print("  %-28s score=%.4f  %-14s fired=%s  distinct_users=%s" % (
                key, s["score"], s["verdict"], ",".join(fired) or "-",
                f.get("f7_distinct_users")))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "identity_layer_value.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "identity_layer_value.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())