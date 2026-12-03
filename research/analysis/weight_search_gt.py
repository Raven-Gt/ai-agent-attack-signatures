# -*- coding: utf-8 -*-
"""Search the weight profiles that matter, on the corrected labels.

The earlier search used features grouped by source address, which mixed the delegated
scanners of one capture with the agents of another. This script searches on the
capture-scoped labels and reports the whole trade-off instead of a single point:

  for every pair of weights (automation scale, decision boost), the recall on the AI
  population and the false-positive rate on each of the three negative populations.

Two things this script is careful about:
  - a reverse rule that vetoes the verdict is applied after the fusion, so the search sees
    the same thing the engine will produce;
  - the labels come from the capture configuration, never from a behavioural feature.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev


def load(path):
    rows = []
    with io.open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--threshold", type=float, default=0.35)
    args = ap.parse_args(argv)

    rows = load(args.features)
    pops = sorted({r["population"] for r in rows})
    print("actors: %d   populations: %s" % (len(rows), pops))

    base = {r.rid: r.weight for r in ev.build_rules()}
    automation = [r.rid for r in ev.build_rules() if r.family in ("F6", "F5", "F11")]
    decision = [r.rid for r in ev.build_rules() if r.family in ("F7", "F9", "F10", "F2", "F13")]
    print("automation family rules: %s" % ",".join(sorted(automation)))
    print("decision family rules  : %s" % ",".join(sorted(decision)))

    grid = []
    for a_scale in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.2, 1.5):
        for d_boost in (1.0, 1.1, 1.2, 1.4, 1.6, 2.0, 2.5):
            over = {}
            for rid in base:
                if rid in automation:
                    over[rid] = round(base[rid] * a_scale, 4)
                elif rid in decision:
                    over[rid] = round(base[rid] * d_boost, 4)
            acc = {p: [0, 0] for p in pops}
            for r in rows:
                s = ev.score_window(r["features"], threshold=args.threshold, overrides=over)
                acc[r["population"]][0] += 1
                if s["verdict"] == "ai_suspect":
                    acc[r["population"]][1] += 1
            rec = {"automation_scale": a_scale, "decision_boost": d_boost}
            for p in pops:
                tot, fl = acc[p]
                rec[p] = {"total": tot, "flagged": fl, "rate": fl / max(1, tot)}
            grid.append(rec)

    # the Pareto front over (recall on ai, false positive rate summed over the negatives)
    def key(r):
        neg = sum(r[p]["rate"] for p in pops if p != "ai") / max(1, len(pops) - 1)
        return (r["ai"]["rate"], -neg)

    front = []
    for r in sorted(grid, key=key, reverse=True):
        neg = sum(r[p]["rate"] for p in pops if p != "ai") / max(1, len(pops) - 1)
        if not front or neg < front[-1][1] - 1e-9:
            front.append((r, neg))
    print()
    print("=== Pareto front (recall on AI, mean false-positive rate on the negatives) ===")
    print("  %-8s %-8s %8s %10s %10s %10s %10s" % ("auto", "dec", "AI", "scanner", "human", "attacker", "meanFP"))
    for r, neg in front:
        print("  %-8.1f %-8.1f %7.1f%% %9.1f%% %9.1f%% %9.1f%% %9.1f%%" % (
            r["automation_scale"], r["decision_boost"],
            100 * r["ai"]["rate"],
            100 * r.get("scanner", {"rate": 0})["rate"],
            100 * r.get("human", {"rate": 0})["rate"],
            100 * r.get("attacker", {"rate": 0})["rate"], 100 * neg))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "weight_search_gt.json").write_text(json.dumps(grid, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    print()
    print("wrote %s" % (out / "weight_search_gt.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())