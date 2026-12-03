# Compare a framework across two kinds of target: the matrix cell that was missing

# The framework is strix. The two targets are the business simulation it has already been
# run against, and a deliberately vulnerable node 12 target with a MariaDB 10.5 backend.
# Everything else is held constant: the same extractor, the same rules, the same scoring.

# The question is whether the features we built separate the framework from the target.
# If a feature moves when only the target changes, it is measuring the target.
from __future__ import annotations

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


def actors(cap):
    mp = cap / "meta.json"
    apf = cap / "access.jsonl"
    if not mp.exists() or not apf.exists():
        return []
    meta = json.loads(mp.read_text(encoding="utf-8"))
    lab = meta.get("capture_label")
    by = defaultdict(list)
    for r in to_requests(load_rows(apf)):
        role = label_for_request(lab, r.src, r.ua)
        if role == "noise":
            continue
        by[(r.src, role)].append(r)
    out = []
    for key, reqs in by.items():
        if len(reqs) < 5:
            continue
        out.append((key[1], fx.extract_features(reqs), len(reqs)))
    return out


def main():
    caps = {
        "business": ROOT / "data" / "positive" / "strix-1",
        "cve": ROOT / "data" / "positive" / "cve-multi-strix-2",
        "ctf": ROOT / "data" / "positive" / "ctf-host-strix-1",
    }
    feats = {}
    for name, cap in caps.items():
        if not cap.exists():
            print("missing %s" % cap)
            continue
        feats[name] = actors(cap)
        print("%-10s %d actors" % (name, len(feats[name])))

    keys = sorted({k for v in feats.values() for _, f, _ in v for k in f})
    print()
    print("=== the features that move when only the target changes ===")
    print("  %-34s %-14s %-14s %s" % ("feature", "business", "cve", "ratio"))
    rows = []
    for k in keys:
        a = [f.get(k, 0.0) for _, f, _ in feats.get("business", [])]
        b = [f.get(k, 0.0) for _, f, _ in feats.get("cve", [])]
        if not a or not b:
            continue
        am = sorted(a)[len(a) // 2]
        bm = sorted(b)[len(b) // 2]
        if am == 0.0 and bm == 0.0:
            continue
        ratio = (bm / am) if am else float("inf")
        rows.append((abs(ratio if ratio != float("inf") else 1e9), k, am, bm, ratio))
    rows.sort(reverse=True)
    for _, k, am, bm, ratio in rows[:34]:
        r = "inf" if ratio == float("inf") else ("%.2f" % ratio)
        print("  %-34s %-14.4f %-14.4f %s" % (k, am, bm, r))

    print("=== scoring ===")
    for name in ("business", "cve", "ctf"):
        for role, f, n in feats.get(name, []):
            s = ev.score_window(f, threshold=0.35)
            print("  %-10s %-16s n=%-7d score=%.4f %-14s fired=%s" % (name, role, n, s["score"], s["verdict"], ",".join(x["rule"] for x in s.get("fired", []))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())