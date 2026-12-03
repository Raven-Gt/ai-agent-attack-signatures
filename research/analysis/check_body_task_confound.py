# Check whether the request body features separate agents or separate tasks.
"""

A feature that only fires on the captures whose task happens to involve submitting
data is measuring the task, not the agent. The check is therefore per capture: if the
feature is present in some agent captures and absent in others with the same kind of
work to do, it is measuring the task.
"""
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


def main():
    print("=== \u9010 capture\uff1a\u8bf7\u6c42\u4f53\u7c7b\u7279\u5f81\u662f\u5426\u53ea\u5728\u90e8\u5206 capture \u4e0a\u51fa\u73b0 ===")
    print("  %-20s %-16s %-8s %-10s %-12s %s" % ("capture", "role", "n", "body%", "generated%", "api_spec%"))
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
        for key, reqs in sorted(by.items()):
            if len(reqs) < 5:
                continue
            f = fx.extract_features(reqs)
            print("  %-20s %-16s %-8d %-10.4f %-12.4f %.4f" % (
                d.name, key[1], len(reqs), f.get("f11_body_present_ratio", 0),
                f.get("f11_body_generated_id_ratio", 0), f.get("f13_api_spec_ratio", 0)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())