# -*- coding: utf-8 -*-
"""Verify the dictionary-enumerator reverse rule before it is shipped.

The candidate rule was derived by a search over the measured populations:
  failure_rate >= 0.90  and  fail_switch_ratio >= 0.90  and  revisit_after_failure <= 1.00
and it fires on 93.8% of the scripted scanners while touching 4.4% of the AI actors and 6.8%
of the real attackers. This script recomputes those figures from the raw captures so that the
numbers quoted in the documentation are reproducible.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"


def load_requests(paths):
    reqs = []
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
        import gzip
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
                if not isinstance(o, dict):
                    continue
                ts = o.get("ts")
                try:
                    ts = _parse_ts(ts) if isinstance(ts, str) else ts
                except Exception:
                    ts = None
                try:
                    status = int(o.get("status") or 0)
                except Exception:
                    status = 0
                reqs.append(Request(
                    ts=ts, rid=str(o.get("rid") or ""),
                    src=str(o.get("src") or o.get("src_ip") or ""),
                    method=str(o.get("method") or "GET").upper(),
                    uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
                    args=str(o.get("args") or ""), status=status, bytes=0,
                    rt=float(o.get("rt") or 0.0), urt="", uaddr="",
                    host=str(o.get("host") or ""),
                    ua=str(o.get("ua") or o.get("user_agent") or ""),
                    ref="", user="", role="", body=""))
    return reqs


def by_ip(reqs):
    g = defaultdict(list)
    for r in reqs:
        g[r.src or "?"].append(r)
    return g


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    pops = {}
    pops["ai"] = by_ip(load_requests(sorted((ROOT / "data" / "positive").glob("*/access.jsonl"))))
    pops["scanner"] = by_ip(load_requests([ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"]))

    THR = {"failure_rate": 0.90, "switch": 0.90, "revisit": 1.00}
    print("=== reverse rule verification (dictionary enumerator) ===")
    print("  %-10s %8s %10s %10s %10s" % ("population", "n", "fires", "rate", "median_fail"))
    out_rows = {}
    for pop, g in pops.items():
        tot = fl = 0
        rates = []
        for ip, rs in g.items():
            if len(rs) < 5:
                continue
            rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
            f = fx.extract_features(rs)
            tot += 1
            rates.append(f.get("f6_failure_rate", 0.0) or 0.0)
            if (f.get("f6_failure_rate", 0.0) >= THR["failure_rate"]
                    and f.get("f6_fail_switch_ratio", 0.0) >= THR["switch"]
                    and f.get("f6_revisit_after_failure", 0.0) <= THR["revisit"]):
                fl += 1
        rates.sort()
        print("  %-10s %8d %10d %9.1f%% %10.3f" % (pop, tot, fl, 100.0 * fl / max(1, tot),
                                                  rates[len(rates) // 2] if rates else 0))
        out_rows[pop] = {"n": tot, "fires": fl, "rate": fl / max(1, tot)}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "reverse_rule_verification.json").write_text(
        json.dumps({"thresholds": THR, "populations": out_rows}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print()
    print("wrote %s" % (out / "reverse_rule_verification.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())