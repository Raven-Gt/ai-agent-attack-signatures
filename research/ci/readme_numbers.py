"""Compute every number the README quotes, from the shipped artefacts.

The README is the part of this repository that strangers read first, so a number in it that
no longer matches the data is the most damaging kind of drift there is. This module is the
single source for those numbers: the CI check reads the README and compares it with what
this script computes, and the README section that carries them can be regenerated with
``python -m research.ci.readme_numbers --write``.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]


def _read_json(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def load_rules(paths):
    rules = []
    for p in paths:
        obj = _read_json(p)
        items = obj if isinstance(obj, list) else obj.get("rules", [])
        rules.extend(items)
    return rules


def compute(root=ROOT):
    agg = root / "data" / "aggregate"
    bg = _read_json(agg / "rule_validation_stats.json")
    det = _read_json(agg / "framework_detection.json")
    lofo = _read_json(agg / "lofo_framework.json")
    negsum = _read_json(agg / "negative_set_summary.json")

    rules = load_rules([root / "signatures" / "rules.json",
                         root / "signatures" / "agpl" / "rules-agpl.json"])
    mit = load_rules([root / "signatures" / "rules.json"])
    agpl = load_rules([root / "signatures" / "agpl" / "rules-agpl.json"])

    def tiers(rs):
        c = Counter(r.get("tier") for r in rs)
        return c.get("T1", 0), c.get("T2", 0), c.get("T3", 0)

    t1 = [r for r in rules if r.get("tier") == "T1"]
    fields = Counter(r.get("field") for r in t1)

    out = {
        "public_traffic_requests": bg["rows_total"],
        "public_traffic_source_ips": bg["distinct_ips_total"],
        "public_traffic_t1_hits": bg["t1_hit_count"],
        "public_traffic_matched_rules": len(bg.get("bg_hits", bg.get("hits", []))),
        "waf_transactions": bg["waf_requests"],
        "waf_t1_hits": bg.get("waf_t1_hit_count", 0),
        "ips_with_two_or_more_hits": sum(v for k, v in bg.get("ip_hit_count_dist", {}).items()
                                         if int(k) >= 2),
        "mit_rules": len(mit), "mit_tiers": tiers(mit),
        "agpl_rules": len(agpl), "agpl_tiers": tiers(agpl),
        "total_rules": len(rules),
        "t1_by_field": dict(fields),
        "t1_frameworks": len({r.get("framework") for r in t1 if r.get("framework")}),
        "detection": det,
        "lofo": lofo,
        "negative": negsum,
    }
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate" / "readme_numbers.json"))
    ap.add_argument("--write", action="store_true",
                    help="also print the block the README must contain")
    args = ap.parse_args(argv)
    n = compute()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(n, ensure_ascii=False, indent=1, default=str),
                               encoding="utf-8")
    print("wrote %s" % args.out)
    if args.write:
        for k, v in sorted(n.items()):
            print("  %-34s %s" % (k, v))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())