# -*- coding: utf-8 -*-
"""Export the per-actor feature vectors of every population, with the capture-scoped labels.

The earlier export grouped requests by source address alone. The same address plays different
roles in different captures, so the labels have to come from research/engine/ground_truth.py,
which resolves the role from the capture configuration.

Usage:
    python -m research.analysis.export_features_gt --out FILE
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"


def mkreq(o):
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
        rt = float(o.get("rt") or 0.0)
    except Exception:
        rt = 0.0
    return Request(
        ts=ts, rid=str(o.get("rid") or ""),
        src=str(o.get("src") or o.get("src_ip") or ""),
        method=str(o.get("method") or "GET").upper(),
        uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
        args=str(o.get("args") or ""), status=status, bytes=0, rt=rt,
        urt="", uaddr="", host=str(o.get("host") or ""),
        ua=str(o.get("ua") or o.get("user_agent") or ""),
        ref=str(o.get("ref") or o.get("referer") or ""),
        user="", role="", body="")


def read_lines(path):
    pp = Path(path)
    if not pp.exists():
        return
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
            if line:
                yield line


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate" / "population_features_gt.jsonl"))
    args = ap.parse_args(argv)

    rows = []

    # --- lab captures: the role comes from the capture configuration ---
    pos = ROOT / "data" / "positive"
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        mp, ap_ = d / "meta.json", d / "access.jsonl"
        if not mp.exists() or not ap_.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for line in ap_.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            src = o.get("src") or o.get("src_ip") or ""
            role = label_for_request(lab, src, str(o.get("ua") or ""))
            if role == "noise":
                continue
            by[(src, role)].append(mkreq(o))
        for (src, role), rs in by.items():
            if len(rs) < 5:
                continue
            rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
            rows.append({"population": "ai" if role == "agent" else
                          ("scanner" if role == "script" else "human"),
                          "label": role, "source": "lab", "capture": d.name,
                          "framework": meta.get("framework"), "src": src,
                          "n_requests": len(rs),
                          "features": fx.extract_features(rs)})

    # --- field traffic: grouped by source address, no role labels ---
    for path, pop in ((ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz", "scanner"),
                       (DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl", "attacker"),
                       (DATA + "/aurelia\u6807\u7b7e/aurelia_app_1.jsonl", "attacker")):
        by = defaultdict(list)
        for line in read_lines(path):
            try:
                o = json.loads(line)
            except Exception:
                continue
            if not isinstance(o, dict):
                continue
            by[str(o.get("src") or o.get("src_ip") or "?")].append(mkreq(o))
        for ip, rs in by.items():
            if len(rs) < 5:
                continue
            rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
            rows.append({"population": pop, "label": "", "source": "field",
                          "capture": Path(path).name, "framework": "", "src": ip,
                          "n_requests": len(rs),
                          "features": fx.extract_features(rs)})

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with io.open(out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    counts = Counter(r["population"] for r in rows)
    print("actors: %d" % len(rows))
    for k, v in sorted(counts.items()):
        print("  %-10s %d" % (k, v))
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())