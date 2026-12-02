# -*- coding: utf-8 -*-
"""Pareto sweep and leave-one-framework-out check for the re-weighted evidence rules.

Two questions the headline numbers cannot answer on their own:

  1. Is the improvement real, or is it a single operating point that happens to look good?
     The sweep walks the decision threshold and reports the whole trade-off curve.
  2. Does it survive a framework it was never tuned on? The leave-one-out check re-derives the
     weights on all frameworks but one and evaluates on the held-out one.

Usage:
    python -m research.analysis.pareto_check
"""
from __future__ import annotations

import io  # noqa: F401  (kept for explicit encoding control)
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev
from research.analysis.reweight_evidence import (
    AUTOMATION_FAMILIES, DECISION_FAMILIES, evaluate, load, score_profile,
    score_with_weights,
)


THRESHOLDS = [0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60]


def main(argv=None):
    rows = load(ROOT / "data" / "aggregate" / "population_features.jsonl")
    base = {r.rid: r.weight for r in ev.build_rules()}
    auto_rules = [rid for rid, fam in ((r.rid, r.family) for r in ev.build_rules()) if fam in AUTOMATION_FAMILIES]
    dec_rules = [rid for rid, fam in ((r.rid, r.family) for r in ev.build_rules()) if fam in DECISION_FAMILIES]

    def weights(auto_scale, dec_boost):
        w = dict(base)
        for rid in auto_rules:
            w[rid] = round(base[rid] * auto_scale, 4)
        for rid in dec_rules:
            w[rid] = round(min(0.95, base[rid] * dec_boost), 4)
        return w

    print("=== Pareto sweep: baseline weights ===")
    print("  thr    AI recall    attacker FP    scanner FP")
    for th in THRESHOLDS:
        e = evaluate(rows, base, th)
        print("  %.2f   %6.1f%%      %6.1f%%       %6.1f%%" % (
            th, 100 * e["ai"][2], 100 * e["attacker"][2], 100 * e["scanner"][2]))

    print()
    print("=== Pareto sweep: automation x0.40, decision x1.20 ===")
    w = weights(0.40, 1.20)
    print("  thr    AI recall    attacker FP    scanner FP")
    best = None
    for th in THRESHOLDS:
        e = evaluate(rows, w, th)
        print("  %.2f   %6.1f%%      %6.1f%%       %6.1f%%" % (
            th, 100 * e["ai"][2], 100 * e["attacker"][2], 100 * e["scanner"][2]))
        if e["attacker"][2] == 0 and e["scanner"][2] <= 0.15:
            if best is None or e["ai"][2] > best[1]["ai"][2]:
                best = (th, e)
    print()
    if best:
        print("best operating point under the 15%% scanner budget: threshold %.2f" % best[0])
        print("  AI recall %.1f%%   attacker FP %.1f%%   scanner FP %.1f%%" % (
            100 * best[1]["ai"][2], 100 * best[1]["attacker"][2], 100 * best[1]["scanner"][2]))

    # ---- the shipped decisive profile, evaluated through the production code path ----
    print()
    print("=== shipped profiles, evaluated through research.engine.evidence.score_window ===")
    print("  profile      thr    AI recall    attacker FP    scanner FP")
    for prof in ("v1", "decisive"):
        for th in (0.25, 0.30, 0.35, 0.40, 0.50):
            acc = {"ai": [0, 0], "attacker": [0, 0], "scanner": [0, 0]}
            for r in rows:
                s = score_profile(r.get("features") or {}, prof, th)["score"]
                acc[r["population"]][0] += 1
                if s >= th:
                    acc[r["population"]][1] += 1
            print("  %-10s  %.2f   %6.1f%%      %6.1f%%       %6.1f%%" % (
                prof, th,
                100 * acc["ai"][1] / acc["ai"][0],
                100 * acc["attacker"][1] / acc["attacker"][0],
                100 * acc["scanner"][1] / acc["scanner"][0]))

    # ---- leave-one-framework-out ----
    print()
    print("=== leave-one-framework-out (weights re-derived without the held-out framework) ===")
    ai_rows = [r for r in rows if r["population"] == "ai"]
    frameworks = sorted({r.get("framework") or "?" for r in ai_rows})
    grid = [(a, d) for a in (0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0) for d in (1.0, 1.2, 1.4, 1.6, 2.0, 2.5)]
    lofo_rows = []
    for held in frameworks:
        train = [r for r in rows if not (r["population"] == "ai" and (r.get("framework") or "?") == held)]
        # pick the operating point that maximises AI recall on the training set while keeping
        # the attacker false-positive rate at zero and the scanner rate at or below 15%
        pick = None
        for a, d in grid:
            ww = weights(a, d)
            e = evaluate(train, ww, 0.35)
            if e["attacker"][2] > 0.0001:
                continue
            if e["scanner"][2] > 0.15:
                continue
            if pick is None or e["ai"][2] > pick[2]:
                pick = (a, d, e["ai"][2])
        if pick is None:
            continue
        a, d, _ = pick
        ww = weights(a, d)
        test = [r for r in rows if r["population"] == "ai" and (r.get("framework") or "?") == held]
        e = evaluate(test, ww, 0.35)
        lofo_rows.append({"held_out": held, "auto_scale": a, "dec_boost": d,
                          "n_test": e["ai"][1], "detected": e["ai"][0], "recall": e["ai"][2]})
        print("  %-22s auto x%.2f dec x%.2f   %d/%d = %.0f%%" % (
            held, a, d, e["ai"][0], e["ai"][1], 100 * e["ai"][2]))
    if lofo_rows:
        det = sum(r["detected"] for r in lofo_rows)
        tot = sum(r["n_test"] for r in lofo_rows)
        print()
        print("  leave-one-framework-out recall: %d/%d = %.1f%%" % (det, tot, 100 * det / tot))
        out = ROOT / "data" / "aggregate" / "evidence_reweighting.json"
        payload = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
        payload["pareto"] = {"thresholds": THRESHOLDS}
        payload["lofo"] = lofo_rows
        payload["lofo_recall"] = det / tot if tot else None
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        print("  updated %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
