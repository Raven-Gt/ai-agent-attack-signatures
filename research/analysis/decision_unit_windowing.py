# -*- coding: utf-8 -*-
"""Empirical evaluation of decision-unit windowing strategies for Q5 (docs/RESEARCH_AGENDA.md).

Compares three decision-unit definitions across all 94 raw HTTP actor streams
(44 AI agents, 32 tool scanners, 18 crawlers):
  1. Fixed tumbling wall-clock windows (5m, 15m, 30m, 1h, 6h, 24h)
  2. Inactivity-gap session windows (gap > 120s, 300s, 900s, 1800s)
  3. Rate-adaptive count-anchored windows (accumulate until >= N events, max span 24h)

For every decision unit, measures:
  - scorable_rate: fraction of actors producing at least one window with >= 50 requests
  - detection rates (AI TPR, Scanner FPR, Crawler FPR) for each hunting preference
    (retry_same_endpoint_after_failure, deep_and_broad, auth_endpoint_share, and their union)
  - median requests per emitted unit and unit-count inflation factor

Usage:
    python -m research.analysis.decision_unit_windowing
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Callable

from .hunting_query_eval import (
    PROFILE_MIN_REQUESTS,
    agent_streams,
    crawler_streams,
    query_auth_endpoint_share,
    query_deep_and_broad,
    query_retry_after_failure,
    scanner_streams,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "aggregate" / "decision_unit_windowing.json"


def _parse_ts(rec: dict) -> float | None:
    raw = rec.get("ts") or rec.get("timestamp")
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _sort_stream(stream: list[dict]) -> list[tuple[float, dict]]:
    pairs = []
    for idx, rec in enumerate(stream):
        t = _parse_ts(rec)
        pairs.append((t if t is not None else float(idx), rec))
    pairs.sort(key=lambda x: x[0])
    return pairs


def slice_fixed_window(stream: list[dict], window_sec: float) -> list[list[dict]]:
    """Partition an actor stream into fixed tumbling wall-clock windows."""
    pairs = _sort_stream(stream)
    if not pairs:
        return []
    t0 = pairs[0][0]
    buckets: dict[int, list[dict]] = {}
    for t, rec in pairs:
        b = int((t - t0) // window_sec)
        buckets.setdefault(b, []).append(rec)
    return [buckets[k] for k in sorted(buckets)]


def slice_session_gap(stream: list[dict], max_gap_sec: float) -> list[list[dict]]:
    """Split an actor stream into sessions whenever consecutive inter-request gap exceeds max_gap_sec."""
    pairs = _sort_stream(stream)
    if not pairs:
        return []
    units: list[list[dict]] = [[pairs[0][1]]]
    prev_t = pairs[0][0]
    for t, rec in pairs[1:]:
        if t - prev_t > max_gap_sec:
            units.append([rec])
        else:
            units[-1].append(rec)
        prev_t = t
    return units


def slice_rate_adaptive(stream: list[dict], target_events: int, max_span_sec: float = 86400.0) -> list[list[dict]]:
    """Accumulate requests per actor until target_events or max_span_sec is reached."""
    pairs = _sort_stream(stream)
    if not pairs:
        return []
    units: list[list[dict]] = []
    cur: list[dict] = []
    start_t = pairs[0][0]
    for t, rec in pairs:
        if cur and (len(cur) >= target_events or (t - start_t) > max_span_sec):
            units.append(cur)
            cur = [rec]
            start_t = t
        else:
            if not cur:
                start_t = t
            cur.append(rec)
    if cur:
        # Merge trailing tiny tail into previous unit if within max_span_sec
        if units and len(cur) < target_events // 2:
            units[-1].extend(cur)
        else:
            units.append(cur)
    return units


def evaluate_unit_strategy(
    populations: dict[str, dict[str, list[dict]]],
    slicer: Callable[[list[dict]], list[list[dict]]],
) -> dict:
    summary: dict[str, dict] = {}
    for pop_name, actors in populations.items():
        n_actors = len(actors)
        scorable = 0
        hit_retry = 0
        hit_deep = 0
        hit_auth = 0
        hit_any = 0
        total_units = 0
        unit_sizes = []

        for _aid, stream in actors.items():
            units = slicer(stream)
            total_units += len(units)
            unit_sizes.extend(len(u) for u in units)
            if any(len(u) >= PROFILE_MIN_REQUESTS for u in units):
                scorable += 1
            r_hit = any(query_retry_after_failure(u)["selected"] for u in units)
            d_hit = any(query_deep_and_broad(u)["selected"] for u in units)
            a_hit = any(query_auth_endpoint_share(u)["selected"] for u in units)
            hit_retry += int(r_hit)
            hit_deep += int(d_hit)
            hit_auth += int(a_hit)
            hit_any += int(r_hit or d_hit or a_hit)

        unit_sizes.sort()
        med_size = unit_sizes[len(unit_sizes) // 2] if unit_sizes else 0
        summary[pop_name] = {
            "actors": n_actors,
            "total_units": total_units,
            "units_per_actor": round(total_units / max(n_actors, 1), 2),
            "median_unit_requests": med_size,
            "scorable_actors": scorable,
            "scorable_rate": round(scorable / max(n_actors, 1), 4),
            "retry_rate": round(hit_retry / max(n_actors, 1), 4),
            "deep_and_broad_rate": round(hit_deep / max(n_actors, 1), 4),
            "auth_share_rate": round(hit_auth / max(n_actors, 1), 4),
            "union_detection_rate": round(hit_any / max(n_actors, 1), 4),
        }

    # Compute macro AI-vs-(scanner+crawler) precision/recall/F1 for union rule
    tp = round(summary["ai_agent"]["union_detection_rate"] * summary["ai_agent"]["actors"])
    fp = round(summary["scanner"]["union_detection_rate"] * summary["scanner"]["actors"]) + round(
        summary["crawler"]["union_detection_rate"] * summary["crawler"]["actors"]
    )
    fn = summary["ai_agent"]["actors"] - tp
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    return {
        "populations": summary,
        "union_metrics": {
            "tp": int(tp),
            "fp": int(fp),
            "fn": int(fn),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        },
    }


def main() -> int:
    populations = {
        "ai_agent": agent_streams(),
        "scanner": scanner_streams(),
        "crawler": crawler_streams(),
    }

    strategies: list[tuple[str, Callable[[list[dict]], list[list[dict]]]]] = [
        ("full_actor_stream", lambda s: [s]),
        ("fixed_5m", lambda s: slice_fixed_window(s, 300.0)),
        ("fixed_15m", lambda s: slice_fixed_window(s, 900.0)),
        ("fixed_30m", lambda s: slice_fixed_window(s, 1800.0)),
        ("fixed_1h", lambda s: slice_fixed_window(s, 3600.0)),
        ("fixed_6h", lambda s: slice_fixed_window(s, 21600.0)),
        ("fixed_24h", lambda s: slice_fixed_window(s, 86400.0)),
        ("session_gap_120s", lambda s: slice_session_gap(s, 120.0)),
        ("session_gap_300s", lambda s: slice_session_gap(s, 300.0)),
        ("session_gap_900s", lambda s: slice_session_gap(s, 900.0)),
        ("session_gap_1800s", lambda s: slice_session_gap(s, 1800.0)),
        ("rate_adaptive_n50_cap24h", lambda s: slice_rate_adaptive(s, 50, 86400.0)),
        ("rate_adaptive_n100_cap24h", lambda s: slice_rate_adaptive(s, 100, 86400.0)),
        ("rate_adaptive_n250_cap24h", lambda s: slice_rate_adaptive(s, 250, 86400.0)),
        ("rate_adaptive_n500_cap24h", lambda s: slice_rate_adaptive(s, 500, 86400.0)),
    ]

    report = {
        "question": "Q5 - What exactly is the decision unit?",
        "population_sizes": {k: len(v) for k, v in populations.items()},
        "strategies": {},
    }
    print(f"{'Strategy':26s} | {'AI_scorable':11s} | {'AI_TPR':7s} | {'Scan_FPR':8s} | {'Crawl_FPR':9s} | {'Prec':6s} | {'F1':6s} | {'Units/AI':8s}")
    for name, fn in strategies:
        res = evaluate_unit_strategy(populations, fn)
        report["strategies"][name] = res
        ai = res["populations"]["ai_agent"]
        sc = res["populations"]["scanner"]
        cr = res["populations"]["crawler"]
        um = res["union_metrics"]
        print(
            f"{name:26s} | {ai['scorable_rate']:11.4f} | {ai['union_detection_rate']:7.4f} | "
            f"{sc['union_detection_rate']:8.4f} | {cr['union_detection_rate']:9.4f} | "
            f"{um['precision']:6.4f} | {um['f1']:6.4f} | {ai['units_per_actor']:8.2f}"
        )

    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
