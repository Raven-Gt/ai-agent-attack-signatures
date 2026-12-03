# Measure whether the gap between requests tracks the size of the previous response.
#
# An agent waits for the model between two tool calls, so the gap should grow with the
# length of what came back. A person reading the output has to understand it first, so
# the gap should not track the length. This uses the response time and the response size
# that the captures already carry, so it needs no new collection.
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
from research.engine.ground_truth import label_for_request

CRAWL = r"F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/crawler_negatives"


def pearson(xs, ys):
    n = len(xs)
    if n < 4:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    sx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    sy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if sx < 1e-9 or sy < 1e-9:
        return None
    return sum((xs[i] - mx) * (ys[i] - my) for i in range(n)) / (sx * sy)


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
        try:
            rt = float(o.get("rt") or 0.0)
        except Exception:
            rt = 0.0
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=nbytes, rt=rt, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=str(o.get("body") or "")))
    return out


def gap_corr(reqs):
    rs = [r for r in reqs if r.ts is not None]
    rs.sort(key=lambda r: r.ts)
    gaps = []
    sizes = []
    for i in range(1, len(rs)):
        g = (rs[i].ts - rs[i - 1].ts).total_seconds()
        if g < 0 or g > 3600:
            continue
        gaps.append(float(g))
        sizes.append(float(rs[i - 1].bytes))
    return pearson(gaps, sizes), len(gaps)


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


def main():
    acts = []
    for d in sorted((ROOT / "data" / "positive").iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for r in to_requests(load_rows(apf)):
            role = label_for_request(lab, r.src, r.ua)
            if role == "noise":
                continue
            by[(r.src, role)].append(r)
        for key, reqs in by.items():
            if len(reqs) < 5:
                continue
            acts.append((d.name, key[1], reqs))

    for f in sorted(Path(CRAWL).glob("*.jsonl")):
        reqs = to_requests(load_rows(f))
        if len(reqs) < 5:
            continue
        acts.append((f.stem, "crawler", reqs))

    print("=== \u8bf7\u6c42\u95f4\u9694\u4e0e\u4e0a\u4e00\u4e2a\u54cd\u5e94\u5927\u5c0f\u7684\u76f8\u5173\u7cfb\u6570 ===")
    print("  %-22s %-16s %-8s %s" % ("capture", "role", "pairs", "corr(gap, prev_bytes)"))
    agg = defaultdict(list)
    for cap, role, reqs in acts:
        c, k = gap_corr(reqs)
        if c is not None:
            print("  %-22s %-16s %-8d %+.4f" % (cap, role, k, c))
            agg[role].append(c)
        else:
            print("  %-22s %-16s %-8s (\u6837\u672c\u4e0d\u8db3)" % (cap, role, k))
    print()
    print("=== \u6309\u7fa4\u4f53\u6c47\u603b ===")
    print("  %-18s %-8s %-10s %-10s %s" % ("role", "n", "median", "mean", "min/max"))
    for role in sorted(agg):
        v = sorted(agg[role])
        if not v:
            continue
        print("  %-18s %-8d %-10.4f %-10.4f %+.3f / %+.3f" % (role, len(v),
            v[len(v) // 2], sum(v) / len(v), v[0], v[-1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())