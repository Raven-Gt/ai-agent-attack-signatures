# -*- coding: utf-8 -*-
import io  # noqa: F401  (kept for explicit encoding control)
import json
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.evaluation import stats
from research.pipeline import actor_segmentation as seg
from research.pipeline import score_actor as sc

DATA = ROOT / "data"
AGG = DATA / "aggregate"
TAU = sc.DECISION_THRESHOLD if hasattr(sc, "DECISION_THRESHOLD") else 0.35


def best_actor_per_capture():
    """One actor per shipped positive capture: the one with the highest score.

    The published convention is a capture-level unit: a capture counts as detected
    when its strongest actor crosses the threshold.  Building the file here rather
    than by hand keeps it in step with the rule weights.
    """
    best = {}
    for d in sorted((DATA / "positive").iterdir()):
        if not d.is_dir() or not (d / "access.jsonl").exists():
            continue
        meta = {}
        if (d / "meta.json").exists():
            meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        reqs = seg.read_requests(d / "access.jsonl")
        reqs = seg.drop_health_checks(reqs)
        for a in seg.segment_requests(reqs, mode="session", gap_seconds=600.0):
            rec = sc.score_requests(a.requests, TAU)
            rec["actor_id"] = d.name
            rec["framework"] = meta.get("framework", d.name)
            rec["capture_label"] = meta.get("capture_label", meta.get("scenario", d.name))
            rec["actor_requests"] = a.n_requests
            cur = best.get(d.name)
            if cur is None or rec["score"] > cur["score"]:
                best[d.name] = rec
    return best


def main(argv=None) -> int:
    best = best_actor_per_capture()
    per_actor = []
    for name in sorted(best, key=lambda k: -best[k]["score"]):
        r = best[name]
        fam = ";".join("%s=%.4f" % (k, v) for k, v in sorted(r["families"].items()))
        per_actor.append({
            "actor_id": r["actor_id"],
            "framework": r["framework"],
            "capture_label": r["capture_label"],
            "actor_requests": r["actor_requests"],
            "ai_score": r["score"],
            "detected": "yes" if r["score"] >= TAU else "no",
            "fired_rules": ";".join(r["fired"]),
            "weights": fam,
        })
    frameworks = sorted({a["framework"] for a in per_actor})
    hit = sorted({a["framework"] for a in per_actor if a["ai_score"] >= TAU})
    lb = stats.framework_lower_bound(len(hit), len(frameworks)) if frameworks else 0.0
    out = {
        "decision_threshold": TAU,
        "actor_captures": len(per_actor),
        "frameworks": len(frameworks),
        "frameworks_detected_at_threshold": len(hit),
        "framework_level_single_sided_95_lower_bound": lb,
        "framework_level_bound_formula": "one-sided 95% Clopper-Pearson lower bound Beta(k, n - k + 1)^-1(0.05), exact under a binomial model (reduces to 0.05^(1/n) when k = n)",
        "note": "One-sided 95% binomial Clopper-Pearson lower bound on in-sample framework-level recall at tau = 0.35 (LOFO provides out-of-sample evidence). Adding new detected frameworks raises it, while adding more captures of an already seen framework does not.",
        "per_actor": per_actor,
    }
    AGG.mkdir(parents=True, exist_ok=True)
    (AGG / "framework_detection.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % (AGG / "framework_detection.json"))
    print("  captures %d   frameworks %d   detected %d" % (
        len(per_actor), len(frameworks), len(hit)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())