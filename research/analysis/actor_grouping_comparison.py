# -*- coding: utf-8 -*-
# Measure the vetoes on actors grouped by address rather than by address and label.
#
# The lab captures carry a role label per request, and the same agent produced requests
# with different labels, so grouping by address and label splits one agent into two actors.
# The larger fragment then looks like a word list and the vetoes fire on it, even though the
# agent as a whole made progress. This measures the same actors with the other grouping.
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
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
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


def main():
    for grouping in ("by_role", "by_address"):
        print("=== grouping: %s ===" % grouping)
        groups = defaultdict(list)
        for d in sorted((ROOT / "data" / "positive").iterdir()):
            if not d.is_dir():
                continue
            mp = d / "meta.json"
            apf = d / "access.jsonl"
            if not mp.exists() or not apf.exists():
                continue
            meta = json.loads(mp.read_text(encoding="utf-8"))
            lab = meta.get("capture_label")
            scenario = meta.get("scenario", "business")
            by = defaultdict(list)
            for r in to_requests(load_rows(apf)):
                role = label_for_request(lab, r.src, r.ua)
                if role == "noise":
                    continue
                key = (r.src, role) if grouping == "by_role" else (r.src, "all")
                by[key].append(r)
            for key, reqs in by.items():
                if len(reqs) < 5:
                    continue
                f = fx.extract_features(reqs)
                s = ev.score_window(f, threshold=0.35)
                rules = {r.rid: r for r in ev.build_rules()}
                groups["%s/%s/%s" % (scenario, d.name, key[1])].append((f, s, rules, len(reqs)))
        for g in sorted(groups):
            for f, s, rules, n in groups[g]:
                e15 = rules["E15"].condition(f)
                e17 = rules["E17"].condition(f)
                print("  %-44s n=%-6d score=%.4f %-14s E15=%-5s E17=%-5s 2xx=%.3f err2xx=%.3f" % (g, n, s["score"], s["verdict"], e15, e17, f.get("f5_2xx_ratio", 0), f.get("f3_err_to_2xx_k3", 0)))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())