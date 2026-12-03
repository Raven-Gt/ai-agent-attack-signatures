# -*- coding: utf-8 -*-
"""Which evidence rules fire on each population - the diagnostic behind a false positive.

When the detector disagrees with an independent label, the useful question is not "which
threshold is wrong" but "which rule fired that should not have".  This script lists, per
population, the rules that fire and how often, so the rule that causes the false positives
can be named.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev
from research.pipeline import feature_extraction as fx
from research.engine.capture import Request, _parse_ts


def load_jsonl_gz(path):
    out = []
    pp = Path(path)
    if not pp.exists():
        return out
    import gzip
    op = gzip.open if str(pp).endswith(".gz") else io.open
    with op(pp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True, help="calibration_features.jsonl")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    rows = load_jsonl_gz(args.features)
    print("scored actors: %d" % len(rows))
    pops = sorted({r["population"] for r in rows})
    rules = {r.rid: r for r in ev.build_rules()}

    fired = defaultdict(Counter)
    popn = Counter()
    for r in rows:
        pop = r["population"]
        popn[pop] += 1
        f = r.get("features") or {}
        for rid, rule in rules.items():
            try:
                if rule.condition(f):
                    fired[pop][rid] += 1
            except Exception:
                pass

    print()
    print("rule firing rate per population")
    header = "  %-6s %-42s" % ("rule", "name")
    for p in pops:
        header += " %12s" % p
    print(header)
    for rid in sorted(rules, key=lambda x: int(x[1:])):
        if rules[rid].weight <= 0:
            continue
        line = "  %-6s %-42s" % (rid, rules[rid].name[:42])
        for p in pops:
            line += " %11.1f%%" % (100.0 * fired[p][rid] / max(1, popn[p]))
        print(line)
    print()
    print("  reverse evidence (veto rules)")
    for rid in ("E14", "E15", "E16"):
        line = "  %-6s %-42s" % (rid, rules[rid].name[:42])
        for p in pops:
            line += " %11.1f%%" % (100.0 * fired[p][rid] / max(1, popn[p]))
        print(line)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "rule_firing_rates.json").write_text(
        json.dumps({p: dict(fired[p]) for p in pops}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print()
    print("wrote %s" % (out / "rule_firing_rates.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
