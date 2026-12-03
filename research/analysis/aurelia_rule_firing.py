# -*- coding: utf-8 -*-
"""Which evidence rules fire on each labelled actor - the diagnostic behind a false positive.

When the detector disagrees with an independent label, the useful question is not "which
threshold is wrong" but "which rule fired that should not have".  This script lists, per
label, the rules that fire and how often.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cross-check", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    payload = json.loads(Path(args.cross_check).read_text(encoding="utf-8"))
    scored = payload["scored"]
    rules = {r.rid: r for r in ev.build_rules()}
    labels = sorted({x["label"] for x in scored})
    n = Counter(x["label"] for x in scored)

    fired = defaultdict(Counter)
    for x in scored:
        f = x.get("features") or {}
        for rid, rule in rules.items():
            try:
                if rule.condition(f):
                    fired[x["label"]][rid] += 1
            except Exception:
                pass

    print("actors: %d   labels: %s" % (len(scored), dict(n)))
    print()
    print("rule firing rate per label")
    head = "  %-5s %-40s" % ("rule", "name")
    for l in labels:
        head += " %12s" % l
    print(head)
    for rid in sorted(rules, key=lambda x: int(x[1:])):
        line = "  %-5s %-40s" % (rid, rules[rid].name[:40])
        for l in labels:
            line += " %11.0f%%" % (100.0 * fired[l][rid] / max(1, n[l]))
        print(line)

    print()
    print("our verdict per label")
    for l in labels:
        sub = [x for x in scored if x["label"] == l]
        fl = sum(1 for x in sub if x["our_verdict"] == "ai_suspect")
        print("  %-10s n=%-4d flagged=%-4d (%.0f%%)" % (l, len(sub), fl, 100.0 * fl / len(sub)))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "aurelia_rule_firing.json").write_text(
        json.dumps({l: dict(fired[l]) for l in labels}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print()
    print("wrote %s" % (out / "aurelia_rule_firing.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
