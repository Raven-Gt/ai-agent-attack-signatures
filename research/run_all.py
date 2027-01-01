# -*- coding: utf-8 -*-
"""End-to-end reproduction: from the shipped raw captures to every published number.

Usage:
    python -m research.run_all            # recompute and print
    python -m research.run_all --write    # recompute and write data/aggregate/

Reads only files inside this repository, so it does not depend on the original
experiment workspace. This is the single entry point referenced by the README
section 'Reproducing the results'.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
AGG = DATA / "aggregate"

from research.pipeline import actor_segmentation as seg
from research.pipeline import feature_extraction as fx
from research.pipeline import score_actor as sc
from research.evaluation import stats

TAU = 0.35
DECISION_THRESHOLD = sc.DECISION_THRESHOLD if hasattr(sc, "DECISION_THRESHOLD") else 0.35


def _read_json(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def positive_actors():
    """One actor per shipped positive capture (session mode, as in the study)."""
    out = []
    base = DATA / "positive"
    if not base.is_dir():
        return out
    for d in sorted(base.iterdir()):
        if not d.is_dir():
            continue
        # Some shipped directories hold a derived corpus rather than a capture
        # (for example autopt-2026-12, which ships attributed and delegated request
        # lists). Those are not captures and are not scored here.
        if not (d / "access.jsonl").exists():
            continue
        meta = _read_json(d / "meta.json") if (d / "meta.json").exists() else {}
        reqs = seg.read_requests(d / "access.jsonl")
        reqs = seg.drop_health_checks(reqs)
        for a in seg.segment_requests(reqs, mode="session", gap_seconds=600.0):
            d2 = a.to_dict() if hasattr(a, "to_dict") else dict(a)
            d2["framework"] = meta.get("framework", d.name)
            d2["capture"] = d.name
            out.append(d2)
    return out


def negative_actors():
    """The real attacker actors, rescored with the weights the engine currently uses.

    The file on disk stores the score that was computed when the features were
    extracted.  Scoring it again here keeps the reported false-positive rate in step
    with any change to the rule weights, so the number can never drift away from the
    engine.
    """
    out = []
    p = DATA / "features" / "actor_features.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                j = json.loads(line)
                feats = j.get("features")
                if feats:
                    res = sc.score_features(feats, DECISION_THRESHOLD)
                    j["ai_score"] = res["score"]
                    j["detected_at_threshold"] = res["verdict"] == "ai_suspect"
                    j["fired_rules"] = ";".join(
                        d.get("rule") for d in (res.get("fired_detail") or []) if isinstance(d, dict))
                out.append(j)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)

    print("=" * 78)
    print("ai-agent-attack-signatures - end-to-end reproduction")
    print("=" * 78)

    # ---------- 1. positive: score ----------
    pos = positive_actors()
    print("\n[1] positive corpus: %d actors from %d captures" % (len(pos), len(set(a['capture'] for a in pos))))
    scored = []
    for a in pos:
        reqs = fx._requests_from_actor(a) if hasattr(fx, "_requests_from_actor") else a.get("requests", [])
        feats = fx.extract_features(reqs)
        r = sc.score_features(feats, threshold=TAU)
        scored.append({"framework": a["framework"], "capture": a["capture"],
                       "n_requests": len(reqs), "score": r["score"],
                       "verdict": r["verdict"], "families": r.get("families", {}),
                       "vetoed": r.get("vetoed"), "veto_reason": r.get("veto_reason")})
        print("    %-22s n=%-6d score=%.3f  %s%s" % (a["framework"], len(reqs), r["score"],
              r["verdict"].upper(), "  [veto: %s]" % r["veto_reason"] if r.get("vetoed") else ""))

    # capture-level view: the whole capture as one actor (the published convention)
    by_cap = {}
    for s in scored:
        c = s["capture"]
        if c not in by_cap or s["score"] > by_cap[c]["score"]:
            by_cap[c] = s
    cap_hit = sum(1 for s in by_cap.values() if s["score"] >= TAU)
    MIN_REQS = 20
    big = [s for s in scored if s["n_requests"] >= MIN_REQS]
    small = [s for s in scored if s["n_requests"] < MIN_REQS]
    big_hit = sum(1 for s in big if s["score"] >= TAU)
    fw_big = sorted(set(s["framework"] for s in big))
    fw_big_hit = sorted(set(s["framework"] for s in big if s["score"] >= TAU))
    print("    session-level, actors with >= %d requests: %d/%d = %.3f  (framework %d/%d = %.3f)" % (
        MIN_REQS, big_hit, len(big), big_hit / max(1, len(big)),
        len(fw_big_hit), len(fw_big), len(fw_big_hit) / max(1, len(fw_big))))
    print("    actors dropped as too small (< %d requests): %d" % (MIN_REQS, len(small)))
    print("    capture-level recall: %d/%d = %.3f   (published convention)" % (
        cap_hit, len(by_cap), cap_hit / max(1, len(by_cap))))
    seg_hit = sum(1 for s in scored if s["score"] >= TAU)
    fws = sorted(set(s["framework"] for s in scored))
    fw_hit = sorted(set(s["framework"] for s in scored if s["score"] >= TAU))
    cp = stats.clopper_pearson(seg_hit, len(scored)) if scored else (0, 0)
    jf = stats.jeffreys(seg_hit, len(scored)) if scored else (0, 0)
    lb = stats.framework_lower_bound(len(fw_hit), len(fws)) if fws else 0.0
    print("    segment recall   : %d/%d = %.3f  CP95=[%.4f, %.4f]  Jeffreys95=[%.4f, %.4f]"
          % (seg_hit, len(scored), seg_hit / max(1, len(scored)), cp[0], cp[1], jf[0], jf[1]))
    print("    framework recall : %d/%d = %.3f" % (len(fw_hit), len(fws), len(fw_hit) / max(1, len(fws))))
    print("    framework bound  : one-sided 95%% lower bound (%d/%d) = %.4f" % (len(fw_hit), len(fws), lb))

    # ---------- 2. negative ----------
    neg = negative_actors()
    print("\n[2] negative corpus: %d actors" % len(neg))
    neg_summary = []
    if neg:
        for label in sorted(set(str(n.get("actor_class", "?")) for n in neg)):
            grp = [n for n in neg if str(n.get("class", n.get("actor_class", "?"))) == label]
            fp = sum(1 for n in grp if float(n.get("ai_score", 0)) >= TAU)
            w = stats.wilson(fp, len(grp))
            neg_summary.append({"class": label, "actors": len(grp), "false_positives": fp,
                                "fpr": fp / max(1, len(grp)), "wilson95": list(w)})
            print("    %-18s %5d actors  FP=%-4d FPR=%.4f  Wilson95=[%.4f, %.4f]"
                  % (label, len(grp), fp, fp / max(1, len(grp)), w[0], w[1]))

    # ---------- 3. rule validation stats ----------
    print("\n[3] rule validation statistics")
    vs = AGG / "rule_validation_stats.json"
    if vs.exists():
        v = _read_json(vs)
        print("    corpus: %s" % v.get("corpus"))
        print("    tier-1 rules: %d   zero-hit: %d" % (v.get("tier1_rules", 0), v.get("tier1_zero_hit_rules", 0)))
        fw = v.get("bonferroni_familywise_upper_bound")
        if fw is not None:
            print("    Bonferroni: P(any tier-1 rule misfires) <= %.4g  (%.4f%% confidence)" % (fw, 100 * (1 - fw)))
    else:
        print("    (data/aggregate/rule_validation_stats.json not present)")

    if args.write:
        AGG.mkdir(parents=True, exist_ok=True)
        (AGG / "framework_detection_actors.json").write_text(
            json.dumps(scored, ensure_ascii=False, indent=1), encoding="utf-8")
        if neg_summary:
            (AGG / "negative_set_summary_recomputed.json").write_text(
                json.dumps(neg_summary, ensure_ascii=False, indent=1), encoding="utf-8")
        print("\n    wrote %s" % (AGG / "framework_detection_actors.json"))

    print("\n" + "=" * 78)
    print("done - compare these numbers against the README 'Key results' section.")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
