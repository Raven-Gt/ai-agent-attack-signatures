"""Unit tests for Q5 decision-unit windowing analysis (research/analysis/decision_unit_windowing.py)."""

from __future__ import annotations

import json
from pathlib import Path

from research.analysis.decision_unit_windowing import (
    OUT,
    slice_fixed_window,
    slice_rate_adaptive,
    slice_session_gap,
)


def _mk_stream(timestamps: list[str]) -> list[dict]:
    return [{"ts": ts, "uri": f"/p/{i}", "status": 200} for i, ts in enumerate(timestamps)]


def test_slice_fixed_window_partitions_correctly():
    stream = _mk_stream([
        "2026-11-26T00:00:00+00:00",
        "2026-11-26T00:04:00+00:00",
        "2026-11-26T00:06:00+00:00",
        "2026-11-26T00:11:00+00:00",
    ])
    units = slice_fixed_window(stream, 300.0)
    assert [len(u) for u in units] == [2, 1, 1]


def test_slice_session_gap_splits_on_inactivity():
    stream = _mk_stream([
        "2026-11-26T00:00:00+00:00",
        "2026-11-26T00:01:00+00:00",
        "2026-11-26T00:10:00+00:00",
        "2026-11-26T00:11:00+00:00",
    ])
    units = slice_session_gap(stream, 300.0)
    assert [len(u) for u in units] == [2, 2]


def test_slice_rate_adaptive_merges_small_tail():
    stream = _mk_stream([f"2026-11-26T00:00:{i:02d}+00:00" for i in range(12)])
    units = slice_rate_adaptive(stream, target_events=10, max_span_sec=3600.0)
    assert len(units) == 1
    assert len(units[0]) == 12


def test_aggregate_artifact_schema_and_invariants():
    data = json.loads(Path(OUT).read_text(encoding="utf-8"))
    assert data["population_sizes"] == {"ai_agent": 44, "scanner": 32, "crawler": 18}
    for key in ("full_actor_stream", "fixed_1h", "session_gap_1800s", "rate_adaptive_n250_cap24h"):
        assert key in data["strategies"]
        ai = data["strategies"][key]["populations"]["ai_agent"]
        assert 0.0 <= ai["union_detection_rate"] <= 1.0
    # Empirical Q5 findings: 1h/session-gap eliminates crawler FP; N=250 maximizes F1
    assert data["strategies"]["fixed_1h"]["populations"]["crawler"]["union_detection_rate"] == 0.0
    assert data["strategies"]["session_gap_1800s"]["populations"]["crawler"]["union_detection_rate"] == 0.0
    assert data["strategies"]["rate_adaptive_n250_cap24h"]["union_metrics"]["f1"] > data["strategies"]["full_actor_stream"]["union_metrics"]["f1"]
