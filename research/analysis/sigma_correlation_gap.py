# -*- coding: utf-8 -*-
"""Measure the empirical gap between platform hunting queries and Sigma correlation rules (Q10).

Addresses Q10 in docs/RESEARCH_AGENDA.md:
  1. retry_same_endpoint_after_failure (platform: consecutive failure repeats >= 10 AND rate >= 0.10)
     vs Sigma event_count approximation (status >= 400 grouped by (src, path), count >= 10;
     cannot enforce consecutiveness or total-request ratio denominator).
  2. deep_and_broad (platform: requests >= 50, mean_depth >= 3.0, distinct_paths >= 200)
     vs Sigma value_count only (distinct_paths >= 200, when log pipeline does not compute depth)
     and Sigma value_count + value_avg (exact match when pipeline supplies path_depth).
  3. auth_endpoint_share (platform: requests >= 50 AND auth_share >= 0.10)
     vs Sigma event_count on auth endpoints (>= 10 events, cannot compute share of all requests).

Usage:
    python -m research.analysis.sigma_correlation_gap
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .hunting_query_eval import (
    AUTH_PATH,
    PROFILE_MIN_DISTINCT,
    PROFILE_MIN_REQUESTS,
    RETRY_MIN,
    agent_streams,
    crawler_streams,
    query_auth_endpoint_share,
    query_deep_and_broad,
    query_retry_after_failure,
    scanner_streams,
    _path,
    _status,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "aggregate" / "sigma_correlation_gap.json"


def sigma_retry_event_count(stream) -> dict:
    """Sigma correlation approximation: event_count >= 10 of status >= 400 on same (src, path)."""
    counts = Counter(_path(r) for r in stream if _status(r) >= 400)
    top = max(counts.values()) if counts else 0
    return {"selected": top >= RETRY_MIN, "max_same_path_errors": top}


def sigma_deep_and_broad_value_count_only(stream) -> dict:
    """Sigma correlation without derived path_depth field: value_count(path) >= 200 only."""
    distinct = len({_path(r) for r in stream})
    return {"selected": len(stream) >= PROFILE_MIN_REQUESTS and distinct >= PROFILE_MIN_DISTINCT,
            "distinct_paths": distinct}


def sigma_auth_event_count(stream, min_auth_events: int = 10) -> dict:
    """Sigma correlation approximation: event_count >= 10 on auth paths (no share denominator)."""
    auth_n = sum(1 for r in stream if AUTH_PATH.match(_path(r)))
    return {"selected": auth_n >= min_auth_events, "auth_events": auth_n}


COMPARISONS = [
    (
        "retry_same_endpoint_after_failure",
        "exact_platform_query",
        query_retry_after_failure,
        "sigma_event_count_same_path_4xx",
        sigma_retry_event_count,
    ),
    (
        "deep_and_broad",
        "exact_platform_query_or_sigma_with_depth",
        query_deep_and_broad,
        "sigma_value_count_without_depth",
        sigma_deep_and_broad_value_count_only,
    ),
    (
        "auth_endpoint_share",
        "exact_platform_query",
        query_auth_endpoint_share,
        "sigma_event_count_auth_ge10",
        sigma_auth_event_count,
    ),
]


def main() -> int:
    populations = {
        "ai_agent": agent_streams(),
        "tool_scanner": scanner_streams(),
        "crawler": crawler_streams(),
    }

    report = {"populations": {}, "comparisons": {}}
    for pop, streams in populations.items():
        report["populations"][pop] = {"actors": len(streams)}

    print("=== Q10: PLATFORM QUERY VS SIGMA CORRELATION APPROXIMATION ===")
    for pref, exact_name, exact_fn, approx_name, approx_fn in COMPARISONS:
        entry = {"exact_label": exact_name, "approx_label": approx_name, "by_population": {}}
        print(f"\n[{pref}]")
        print("%-14s %6s  %-22s  %-22s  %-10s" % ("population", "actors", "exact_platform", "sigma_approx", "delta"))
        for pop in ("ai_agent", "tool_scanner", "crawler"):
            streams = populations[pop]
            n = len(streams)
            e_hits = sum(1 for s in streams.values() if exact_fn(s)["selected"])
            a_hits = sum(1 for s in streams.values() if approx_fn(s)["selected"])
            e_rate = e_hits / n if n else 0.0
            a_rate = a_hits / n if n else 0.0
            delta = a_rate - e_rate
            entry["by_population"][pop] = {
                "actors": n,
                "exact_selected": e_hits,
                "exact_rate": round(e_rate, 4),
                "approx_selected": a_hits,
                "approx_rate": round(a_rate, 4),
                "delta_rate": round(delta, 4),
            }
            print("%-14s %6d  %3d (%5.1f%%)           %3d (%5.1f%%)           %+6.1f pp" % (
                pop, n, e_hits, e_rate * 100, a_hits, a_rate * 100, delta * 100
            ))
        report["comparisons"][pref] = entry

    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
