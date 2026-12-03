"""Evaluate a candidate feature against every population before it enters the engine.

A new feature should earn its place by measurement, not by intuition. This script takes a
feature vector that has already been computed for every actor, prints its distribution per
population, and reports the separation between the AI actors and each negative population.

Separation is reported two ways:
  - the best single threshold and the error rate it implies, and
  - the overlap of the two distributions, that is how much of the negative population falls
    inside the range of the positive population.

Usage:
    python -m research.analysis.evaluate_candidate --features FILE --name KEY [--name KEY ...]
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def load(path):
    rows = []
    with io.open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def quantiles(vals):
    if not vals:
        return {}
    s = sorted(vals)

    def q(p):
        return s[min(len(s) - 1, int(len(s) * p))]

    return {"min": s[0], "p25": q(0.25), "median": q(0.5), "p75": q(0.75),
            "p90": q(0.9), "max": s[-1]}


def best_split(pos, neg):
    """The threshold that best separates two samples, and the error rate it implies."""
    if not pos or not neg:
        return None
    candidates = sorted(set(pos) | set(neg))
    best = None
    for i in range(len(candidates) - 1):
        thr = (candidates[i] + candidates[i + 1]) / 2.0
        err = sum(1 for v in pos if v < thr) + sum(1 for v in neg if v >= thr)
        if best is None or err < best[1]:
            best = (thr, err, err / (len(pos) + len(neg)))
    return best


def overlap(pos, neg):
    if not pos or not neg:
        return None
    lo, hi = min(pos), max(pos)
    return sum(1 for v in neg if lo <= v <= hi) / len(neg)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--name", action="append", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    rows = load(args.features)
    pops = sorted({r["population"] for r in rows})
    print("actors: %d   populations: %s" % (len(rows), pops))
    report = {}
    for name in args.name:
        vals = {p: [] for p in pops}
        for r in rows:
            v = (r.get("features") or {}).get(name)
            if v is not None:
                vals[r["population"]].append(float(v))
        print()
        print("=== %s ===" % name)
        for p in pops:
            q = quantiles(vals[p])
            if not q:
                print("  %-10s (no data)" % p)
                continue
            print("  %-10s n=%-5d min=%.4f p25=%.4f med=%.4f p75=%.4f p90=%.4f max=%.4f" % (
                p, len(vals[p]), q["min"], q["p25"], q["median"], q["p75"], q["p90"], q["max"]))
        pos = vals.get("ai", [])
        entry = {"distributions": {p: quantiles(vals[p]) for p in pops}, "separations": {}}
        for p in pops:
            if p == "ai" or not vals[p]:
                continue
            sp = best_split(pos, vals[p])
            ov = overlap(pos, vals[p])
            entry["separations"][p] = {"threshold": sp[0] if sp else None,
                                       "error_rate": sp[2] if sp else None,
                                       "overlap": ov}
            print("  vs %-10s best threshold %.4f  error %.1f%%  overlap %.1f%%" % (
                p, sp[0] if sp else 0.0, 100 * (sp[2] if sp else 0.0), 100 * (ov or 0.0)))
        report[name] = entry
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        print()
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())