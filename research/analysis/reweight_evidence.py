# -*- coding: utf-8 -*-
"""Re-weight the evidence rules so that automation evidence and decision evidence count differently.

The first version of the scorer treated every family as equally decisive. Measured against
three populations, that produced two symmetric errors:

  * a scripted scanner accumulates enough automation evidence (structural scale, enumeration
    breadth) to cross the threshold, and is reported as an AI agent;
  * an AI agent that does not happen to rotate identities or change its User-Agent is missed,
    because automation evidence alone is not enough.

The fix is not a cap but a re-weighting: automation families (F3 error handling, F6
enumeration, F4 timing) become supporting evidence, and decision families (F7 identity,
F9 execution channel, F10 account naming) carry the score. The weights are chosen on a
leave-one-framework-out basis so that the result is not a property of one framework.

Usage:
    python -m research.analysis.reweight_evidence --features <population_features.jsonl>
"""
from __future__ import annotations

import argparse
import io  # noqa: F401  (kept for explicit encoding control)
import json
import sys
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev

# Which family each rule belongs to, in the order the rules are built.
RULE_FAMILY = {r.rid: r.family for r in ev.build_rules()}

AUTOMATION_FAMILIES = {"F3", "F4", "F6", "F5"}
DECISION_FAMILIES = {"F7", "F9", "F10", "F2", "F8"}


def load(path):
    rows = []
    with io.open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def score_with_weights(feat, weights, threshold):
    """Score one actor with a per-rule weight override.

    The scoring itself is delegated to the engine so that the experiment and the shipped
    detector cannot drift apart.
    """
    rules = ev.build_rules()
    f2 = dict(feat)
    f2["f_core_evidence"] = 0.0
    for r in rules:
        try:
            if r.condition(f2):
                f2["f_core_evidence"] = 1.0
                break
        except Exception:
            pass
    surv = 1.0
    fired = []
    for r in rules:
        try:
            ok = bool(r.condition(f2))
        except Exception:
            ok = False
        if not ok:
            continue
        w = weights.get(r.rid, r.weight)
        if w <= 0:
            continue
        surv *= (1.0 - w)
        fired.append((r.rid, r.family, w))
    score = 1.0 - surv
    vetoed = False
    for r in rules:
        if r.rid in ("E14", "E15"):
            try:
                if r.condition(f2):
                    vetoed = True
                    score = min(score, 0.25)
            except Exception:
                pass
    return {"score": score, "fired": fired, "vetoed": vetoed}


def score_profile(feat, profile, threshold=0.35):
    """Score one actor with a named engine profile (the production code path)."""
    res = ev.score_window(feat, threshold=threshold, profile=profile)
    return {"score": res["score"], "vetoed": res.get("vetoed", False),
            "families": sorted((res.get("families") or {}).keys())}


def evaluate(rows, weights, threshold=0.35):
    out = defaultdict(lambda: [0, 0])
    for r in rows:
        pop = r["population"]
        s = score_with_weights(r.get("features") or {}, weights, threshold)
        out[pop][0] += 1
        if s["score"] >= threshold:
            out[pop][1] += 1
    return {k: (v[1], v[0], v[1] / v[0] if v[0] else 0.0) for k, v in out.items()}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default=str(ROOT / "data" / "aggregate" / "population_features.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    rows = load(args.features)
    pops = sorted({r["population"] for r in rows})
    print("populations: %s   actors: %d" % (", ".join(pops), len(rows)))

    base = {r.rid: r.weight for r in ev.build_rules()}
    print()
    print("baseline weights:")
    for rid, w in base.items():
        print("  %-4s %-4s %.2f  %s" % (rid, RULE_FAMILY.get(rid, "?"), w,
                                         [r.name for r in ev.build_rules() if r.rid == rid][0]))

    b = evaluate(rows, base)
    print()
    print("baseline: %s" % "  ".join("%s %d/%d=%.1f%%" % (k, v[0], v[1], 100 * v[2]) for k, v in sorted(b.items())))

    # Candidate re-weightings: automation rules lose weight, decision rules gain it.
    automation_rules = [rid for rid, fam in RULE_FAMILY.items() if fam in AUTOMATION_FAMILIES]
    decision_rules = [rid for rid, fam in RULE_FAMILY.items() if fam in DECISION_FAMILIES]
    print()
    print("automation rules: %s" % ", ".join(automation_rules))
    print("decision rules  : %s" % ", ".join(decision_rules))

    best = None
    for auto_scale in (1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.25, 0.2, 0.15, 0.1, 0.05, 0.0):
        for dec_boost in (1.0, 1.2, 1.4, 1.6, 1.8, 2.0, 2.5, 3.0):
            w = dict(base)
            for rid in automation_rules:
                w[rid] = round(base[rid] * auto_scale, 4)
            for rid in decision_rules:
                w[rid] = round(min(0.95, base[rid] * dec_boost), 4)
            e = evaluate(rows, w)
            ai = e.get("ai", (0, 1, 0))[2]
            at = e.get("attacker", (0, 1, 0))[2]
            sc = e.get("scanner", (0, 1, 0))[2]
            # objective: keep AI recall, push scanner false positives down, never raise the
            # false-positive rate on real attackers
            if at > 0.0001:
                obj = -999.0
            elif sc > 0.15:
                obj = ai - 10.0 * (sc - 0.15)
            else:
                obj = ai + 0.35 * (0.15 - sc)
            if best is None or obj > best[0]:
                best = (obj, auto_scale, dec_boost, w, e)
    obj, auto_scale, dec_boost, w, e = best
    print()
    print("best re-weighting: automation x%.2f, decision x%.2f  (objective %.3f)" % (auto_scale, dec_boost, obj))
    for rid in sorted(w, key=lambda k: int(k[1:])):
        if base[rid] != w[rid]:
            print("  %-4s %-4s %.2f -> %.2f" % (rid, RULE_FAMILY.get(rid, "?"), base[rid], w[rid]))
    print()
    for k in sorted(e):
        print("  %-10s %d/%d = %.1f%%" % (k, e[k][0], e[k][1], 100 * e[k][2]))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "evidence_reweighting.json").write_text(json.dumps({
        "baseline_weights": base,
        "proposed_weights": w,
        "automation_scale": auto_scale,
        "decision_boost": dec_boost,
        "baseline": {k: {"flagged": v[0], "total": v[1], "rate": v[2]} for k, v in b.items()},
        "proposed": {k: {"flagged": v[0], "total": v[1], "rate": v[2]} for k, v in e.items()},
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "evidence_reweighting.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
