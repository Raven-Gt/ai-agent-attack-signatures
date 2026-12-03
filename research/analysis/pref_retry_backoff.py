# -*- coding: utf-8 -*-
"""Preference 6 - retry and backoff: what does the actor do after a failure?

A scripted scanner that gets a 404 moves to the next word and never looks back.  An
agent that gets a 404 usually comes back to the same endpoint with a different
argument, and it takes a different amount of time each time, because the delay
between two attempts is the time the model needed to think of the next hypothesis.

Quantities
----------
  n_retry_chains        maximal runs of requests to the same endpoint after a failure
  retry_rate            retry chains / failed requests
  delay_median_s        median gap between two consecutive attempts at one endpoint
  think_delay_fraction  share of the retries that wait more than 1 s before retrying
  immediate_fraction    share of the retries that wait less than 100 ms
  delay_ratio_median    median of (next delay / previous delay) inside a chain
  fixed_interval_frac   share of chains whose delays all sit within +-25 % of the
                        first one - i.e. a fixed interval rather than a backoff
  backoff_exponent      slope of log(delay) against attempt index inside a chain,
                        pooled over chains - 0 means a fixed interval, >0 a growing
                        backoff

The lab access log timestamps have ONE SECOND resolution, so a gap of 0 s means
"inside the same second" and a backoff curve with a sub-second exponent cannot be
resolved.  What survives the resolution is the coarse shape: an immediate retry
(same second) against a deliberate retry (one or more seconds later).

Populations: AI agents (our lab), scripted scanners (our lab).

The honeypot actor files carry only a per-actor start and end time, not a per-request
timeline, so the retry curve cannot be measured for the real attackers with the data
at hand.

Usage:
    python -m research.analysis.pref_retry_backoff [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc


def retry_chains(rows):
    """Maximal runs of consecutive requests to one endpoint that start with a failure."""
    chains = []
    cur = []
    for r in rows:
        ep = pc.base_endpoint(r.get("uri") or "")
        if not cur:
            cur = [r]
            continue
        if ep == pc.base_endpoint(cur[-1].get("uri") or ""):
            cur.append(r)
        else:
            chains.append(cur)
            cur = [r]
    if cur:
        chains.append(cur)
    # keep the chains that are a retry of a failure
    out = []
    for ch in chains:
        if len(ch) < 2:
            continue
        try:
            st = int(ch[0].get("status") or 0)
        except Exception:
            st = 0
        if st >= 400:
            out.append(ch)
    return out


def analyse(rows):
    n = len(rows)
    if n < 2:
        return None
    failures = [r for r in rows if int(r.get("status") or 0) >= 400]
    chains = retry_chains(rows)
    delays = []
    ratios = []
    fixed = 0
    slopes = []
    think = 0
    immediate = 0
    for ch in chains:
        ds = []
        for a, b in zip(ch, ch[1:]):
            if a.get("ts") is None or b.get("ts") is None:
                continue
            d = b["ts"] - a["ts"]
            ds.append(d)
            delays.append(d)
            if d > 1.0:
                think += 1
            if d < 0.1:
                immediate += 1
        if len(ds) >= 2:
            for a, b in zip(ds, ds[1:]):
                if a > 0:
                    ratios.append(b / a)
        if ds:
            lo, hi = min(ds), max(ds)
            if lo <= 0 or hi / lo <= 1.25:
                fixed += 1
        if len(ds) >= 3:
            xs = list(range(len(ds)))
            ys = [math.log(max(d, 1e-4)) for d in ds]
            mx = sum(xs) / len(xs)
            my = sum(ys) / len(ys)
            num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
            den = sum((x - mx) ** 2 for x in xs)
            if den:
                slopes.append(num / den)
    nd = len(delays)
    return {
        "n_requests": n,
        "n_failures": len(failures),
        "failure_rate": len(failures) / n,
        "n_retry_chains": len(chains),
        "retry_rate": (len(chains) / len(failures)) if failures else None,
        "n_delays": nd,
        "delay_median_s": pc.stats(delays).get("median"),
        "delay_stats": pc.stats(delays),
        "think_delay_fraction": (think / nd) if nd else None,
        "immediate_fraction": (immediate / nd) if nd else None,
        "delay_ratio_median": pc.stats(ratios).get("median"),
        "delay_ratio_stats": pc.stats(ratios),
        "fixed_interval_fraction": (fixed / len(chains)) if chains else None,
        "backoff_exponent_median": pc.stats(slopes).get("median"),
        "backoff_exponent_stats": pc.stats(slopes),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "timestamp_resolution_s": 1,
        "definitions": {
            "n_retry_chains": "maximal runs of requests to the same endpoint that start with a failure",
            "retry_rate": "retry chains / failed requests",
            "delay_ratio_median": "median of next delay / previous delay inside a chain",
            "fixed_interval_fraction": "share of chains whose delays are all within 25 % of the first",
            "backoff_exponent": "slope of log(delay) against attempt index inside a chain",
        },
        "limits": [
            "Timestamps have one second resolution, so delay_ratio_median and "
            "backoff_exponent_median are only defined for chains whose delays are at "
            "least one second apart; for the rest they collapse to 0 and the exponent "
            "is NOT measurable.",
            "The honeypot actor files carry a per-actor start and end time only, not a "
            "per-request timeline, so the retry curve cannot be measured for the real "
            "attackers with the data at hand.",
        ],
        "populations": {},
    }

    print("== AI agents (our lab) ==")
    ai = []
    for cap, rows in pc.ai_captures():
        a = analyse(rows)
        if not a:
            continue
        a["capture"] = cap
        ai.append(a)
        print("  %-20s n=%-7d fail=%.3f chains=%-5d retry/fail=%-6.3f delay_med=%-7.2f think>1s=%.3f imm<0.1s=%.3f ratio=%.2f fixed=%.2f exp=%.3f" % (
            cap, a["n_requests"], a["failure_rate"], a["n_retry_chains"],
            a["retry_rate"] or 0, a["delay_median_s"] or 0, a["think_delay_fraction"] or 0,
            a["immediate_fraction"] or 0, a["delay_ratio_median"] or 0,
            a["fixed_interval_fraction"] or 0, a["backoff_exponent_median"] or 0))
    results["populations"]["ai"] = {"unit": "one capture", "per_capture": ai}

    print()
    print("== scripted scanners (our lab) ==")
    sc = []
    for src, rows in pc.scanner_actors():
        a = analyse(rows)
        if not a:
            continue
        a["src"] = src
        sc.append(a)
    for a in sc[:12]:
        print("  %-16s n=%-7d fail=%.3f chains=%-5d retry/fail=%-6.3f delay_med=%-7.2f think>1s=%.3f imm<0.1s=%.3f ratio=%.2f fixed=%.2f exp=%.3f" % (
            a["src"], a["n_requests"], a["failure_rate"], a["n_retry_chains"],
            a["retry_rate"] or 0, a["delay_median_s"] or 0, a["think_delay_fraction"] or 0,
            a["immediate_fraction"] or 0, a["delay_ratio_median"] or 0,
            a["fixed_interval_fraction"] or 0, a["backoff_exponent_median"] or 0))
    results["populations"]["scanner"] = {"unit": "one source address", "per_actor": sc}

    def agg(rows):
        return {
            "retry_rate": pc.stats([a["retry_rate"] for a in rows if a["retry_rate"] is not None]),
            "delay_median_s": pc.stats([a["delay_median_s"] for a in rows]),
            "think_delay_fraction": pc.stats([a["think_delay_fraction"] for a in rows]),
            "immediate_fraction": pc.stats([a["immediate_fraction"] for a in rows]),
            "delay_ratio_median": pc.stats([a["delay_ratio_median"] for a in rows]),
            "fixed_interval_fraction": pc.stats([a["fixed_interval_fraction"] for a in rows]),
            "backoff_exponent_median": pc.stats([a["backoff_exponent_median"] for a in rows]),
            "n_retry_chains": pc.stats([a["n_retry_chains"] for a in rows]),
        }

    results["aggregate"] = {"ai": agg(ai), "scanner": agg(sc)}
    out = Path(args.out) / "pref_retry_backoff.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
