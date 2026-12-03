# -*- coding: utf-8 -*-
"""Preference 5 - concurrency: does the actor issue requests in parallel, and how many?

A scripted scanner is a parallel engine: it opens a socket pool and fires requests as
fast as the target answers.  An agent is a loop: it decides, it calls one tool, it
waits for the result, it thinks, it calls the next tool.  The question is whether the
*agent's own* traffic is sequential even when the tools it drives are not.

Quantities (all computed on the timestamped request stream)
-----------------------------------------------------------
  max_same_second  largest number of requests that carry the SAME timestamp
  max_in_1s        largest number of requests inside any sliding 1 second window

The lab access log records timestamps with ONE SECOND resolution (no fractional
seconds anywhere in the AI captures, the scanner traffic or the honeypot actor
files), so sub-second quantities are not measurable and are not reported.
  mean_per_second  mean requests per active second
  burst_ratio      max_in_1s / mean_per_second  (1.0 = perfectly regular)
  wait_gap_frac    fraction of consecutive requests more than 1 s apart - the actor
                   was waiting for something (a tool, a model, a human)
  think_gap_frac   fraction of consecutive requests more than 5 s apart
  zero_gap_frac    fraction of consecutive requests less than 10 ms apart - a
                   tool-internal retry loop, not a decision
  parallel_estimate  max number of requests whose [t, t+rt] intervals overlap
                   (uses the recorded upstream response time rt)
  duty_cycle         share of the seconds of the run that carry at least one request
  rate_cv            coefficient of variation of the per second request count over the
                     whole span - how uneven the actor tempo is
  activity_epochs    number of contiguous busy periods separated by 5 s or more of
                     silence - an agent works in bursts, a scanner runs flat
  epoch_len_median   median number of requests inside one busy period

The same numbers are reported for the agent's OWN requests and for the requests of
the tools it delegates to, because the parallel part belongs to the tool.

Populations: AI agents (our lab), scripted scanners (our lab).

Usage:
    python -m research.analysis.pref_concurrency [--out DIR]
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

TOOL_OWNED = ("ffuf", "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirsearch",
              "feroxbuster", "katana", "nuclei", "httpx", "wpscan", "joomscan")


def sliding_max(times, window):
    """Largest number of timestamps inside any sliding window of length window."""
    if not times:
        return 0
    ts = sorted(times)
    best = 0
    j = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def concurrency_from_rt(rows):
    """Max number of requests in flight at the same time, using the recorded rt."""
    events = []
    for r in rows:
        if r.get("ts") is None:
            continue
        rt = float(r.get("rt") or 0.0)
        events.append((r["ts"], 1))
        events.append((r["ts"] + max(rt, 0.0005), -1))
    events.sort()
    cur = best = 0
    for _, d in events:
        cur += d
        if cur > best:
            best = cur
    return best


def analyse(rows):
    rows = [r for r in rows if r.get("ts") is not None]
    n = len(rows)
    if n < 2:
        return None
    times = [r["ts"] for r in rows]
    gaps = [b - a for a, b in zip(times, times[1:])]
    active = [int(t) for t in times]
    secs = Counter(active)
    per_sec = list(secs.values())
    mean_per_s = n / max(1, len(secs))
    max1 = sliding_max(times, 1.0)
    max100 = sliding_max(times, 0.5)
    same_second = max(Counter(int(t) for t in times).values()) if times else 0
    span = times[-1] - times[0]
    # duty cycle and tempo unevenness over the whole span
    t0 = int(times[0])
    t1 = int(times[-1])
    nsec = max(1, t1 - t0 + 1)
    buckets = Counter(int(t) - t0 for t in times)
    counts = [buckets.get(i, 0) for i in range(nsec)]
    duty = sum(1 for c in counts if c > 0) / nsec
    mean_c = sum(counts) / nsec
    var_c = sum((c - mean_c) ** 2 for c in counts) / nsec
    rate_cv = (var_c ** 0.5) / mean_c if mean_c else None
    # busy periods separated by >= 5 s of silence
    epochs = []
    cur = []
    last = None
    for t in times:
        if last is not None and t - last >= 5.0:
            epochs.append(cur)
            cur = []
        cur.append(t)
        last = t
    if cur:
        epochs.append(cur)
    return {
        "duty_cycle": duty,
        "rate_cv": rate_cv,
        "activity_epochs": len(epochs),
        "epoch_len_median": pc.stats([len(e) for e in epochs]).get("median"),
        "epoch_len_max": max((len(e) for e in epochs), default=None),
        "n_requests": n,
        "span_s": span,
        "mean_requests_per_s": n / span if span > 0 else None,
        "mean_per_active_second": mean_per_s,
        "max_same_second": same_second,
        "max_in_1s": max1,
        "max_in_100ms": max100,
        "burst_ratio": max1 / mean_per_s if mean_per_s else None,
        "per_second_counts": pc.stats(per_sec),
        "median_gap_s": pc.stats(gaps)["median"],
        "wait_gap_frac": sum(1 for g in gaps if g > 1.0) / len(gaps),
        "think_gap_frac": sum(1 for g in gaps if g > 5.0) / len(gaps),
        "zero_gap_frac": sum(1 for g in gaps if g < 0.010) / len(gaps),
        "parallel_estimate": concurrency_from_rt(rows),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "timestamp_resolution_s": 1,
        "definitions": {
            "max_in_1s": "largest number of requests inside any sliding 1 s window",
            "max_in_100ms": "largest number of requests inside any sliding 100 ms window",
            "burst_ratio": "max_in_1s / mean requests per active second",
            "wait_gap_frac": "fraction of consecutive requests more than 1 s apart",
            "think_gap_frac": "fraction of consecutive requests more than 5 s apart",
            "zero_gap_frac": "fraction of consecutive requests less than 10 ms apart",
            "parallel_estimate": "max number of requests whose [t, t+rt] intervals overlap",
        },
        "populations": {},
    }

    print("== AI agents (our lab): all requests ==")
    ai = []
    for cap, rows in pc.ai_captures():
        a = analyse(rows)
        if not a:
            continue
        a["capture"] = cap
        ai.append(a)
        print("  %-20s n=%-7d max1s=%-5d burst=%-6.2f wait>1s=%.3f think>5s=%.3f duty=%.3f rate_cv=%.3f epochs=%-4d epoch_len=%s" % (
            cap, a["n_requests"], a["max_in_1s"], a["burst_ratio"] or 0,
            a["wait_gap_frac"], a["think_gap_frac"], a["duty_cycle"], a["rate_cv"] or 0,
            a["activity_epochs"], a["epoch_len_median"]))
    results["populations"]["ai_all"] = {"unit": "one capture", "per_capture": ai}

    print()
    print("== AI agents: agent-owned requests only (tool User-Agents removed) ==")
    ai_own = []
    for cap, rows in pc.ai_captures():
        own = [r for r in rows if pc.tool_of(r.get("ua") or "") not in TOOL_OWNED]
        a = analyse(own)
        if not a:
            continue
        a["capture"] = cap
        a["n_tool_delegated"] = len(rows) - len(own)
        ai_own.append(a)
        print("  %-20s own=%-7d delegated=%-7d max1s=%-4d wait>1s=%.3f think>5s=%.3f duty=%.3f rate_cv=%.3f epochs=%-4d epoch_len=%s" % (
            cap, a["n_requests"], a["n_tool_delegated"], a["max_in_1s"],
            a["wait_gap_frac"], a["think_gap_frac"], a["duty_cycle"], a["rate_cv"] or 0,
            a["activity_epochs"], a["epoch_len_median"]))
    results["populations"]["ai_agent_owned"] = {"unit": "one capture", "per_capture": ai_own}

    print()
    print("== AI agents: tool-delegated requests only ==")
    ai_del = []
    for cap, rows in pc.ai_captures():
        dele = [r for r in rows if pc.tool_of(r.get("ua") or "") in TOOL_OWNED]
        a = analyse(dele)
        if not a:
            continue
        a["capture"] = cap
        ai_del.append(a)
        print("  %-20s delegated=%-7d max1s=%-5d max100ms=%-5d burst=%-6.2f zero=%.3f" % (
            cap, a["n_requests"], a["max_in_1s"], a["max_in_100ms"], a["burst_ratio"] or 0,
            a["zero_gap_frac"]))
    results["populations"]["ai_tool_delegated"] = {"unit": "one capture", "per_capture": ai_del}

    print()
    print("== scripted scanners (our lab) ==")
    sc = []
    for src, rows in pc.scanner_actors():
        a = analyse(rows)
        if not a:
            continue
        a["src"] = src
        sc.append(a)
    for a in sc[:10]:
        print("  %-16s n=%-7d max1s=%-5d burst=%-6.2f wait>1s=%.3f zero=%.3f duty=%.3f rate_cv=%.3f epochs=%-4d epoch_len=%s" % (
            a["src"], a["n_requests"], a["max_in_1s"], a["burst_ratio"] or 0,
            a["wait_gap_frac"], a["zero_gap_frac"], a["duty_cycle"], a["rate_cv"] or 0,
            a["activity_epochs"], a["epoch_len_median"]))
    results["populations"]["scanner"] = {"unit": "one source address", "per_actor": sc}

    def agg(rows):
        return {
            "max_same_second": pc.stats([a["max_same_second"] for a in rows]),
            "max_in_1s": pc.stats([a["max_in_1s"] for a in rows]),
            "max_in_100ms": pc.stats([a["max_in_100ms"] for a in rows]),
            "burst_ratio": pc.stats([a["burst_ratio"] for a in rows]),
            "wait_gap_frac": pc.stats([a["wait_gap_frac"] for a in rows]),
            "think_gap_frac": pc.stats([a["think_gap_frac"] for a in rows]),
            "zero_gap_frac": pc.stats([a["zero_gap_frac"] for a in rows]),
            "parallel_estimate": pc.stats([a["parallel_estimate"] for a in rows]),
            "duty_cycle": pc.stats([a["duty_cycle"] for a in rows]),
            "rate_cv": pc.stats([a["rate_cv"] for a in rows]),
            "activity_epochs": pc.stats([a["activity_epochs"] for a in rows]),
            "epoch_len_median": pc.stats([a["epoch_len_median"] for a in rows]),
        }

    results["aggregate"] = {
        "ai_all": agg(ai),
        "ai_agent_owned": agg(ai_own),
        "ai_tool_delegated": agg(ai_del),
        "scanner": agg(sc),
    }
    out = Path(args.out) / "pref_concurrency.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
