# -*- coding: utf-8 -*-
"""Unit and reproducibility tests for Q2 closed-loop behavioural feature evaluation."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from research.analysis.q2_closed_loop_eval import (
    OUT,
    auroc,
    compute_closed_loop_features,
    request_shape,
    shannon_entropy,
)
from research.engine.capture import Request

BASE_TS = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)


def _req(
    offset_s: float,
    uri: str = "/api/v1/items",
    method: str = "GET",
    status: int = 200,
    args: str = "",
    body: str = "",
    nbytes: int = 200,
) -> Request:
    return Request(
        ts=BASE_TS + timedelta(seconds=offset_s),
        rid="r-%s" % offset_s,
        src="10.0.0.1",
        method=method,
        uri=uri,
        args=args,
        status=status,
        bytes=nbytes,
        rt=0.01,
        urt="0.01",
        uaddr="127.0.0.1:8000",
        host="target.local",
        ua="test-agent/1.0",
        ref="",
        user="-",
        role="-",
        body=body,
    )


def test_request_shape_is_path_independent():
    r1 = _req(0, uri="/alpha", method="GET")
    r2 = _req(1, uri="/beta", method="GET")
    r3 = _req(2, uri="/beta", method="POST", body='{"user":"a","pass":"b"}')
    r4 = _req(3, uri="/gamma", method="POST", body='{"pass":"c","user":"d"}')
    r5 = _req(4, uri="/gamma", method="GET", args="b=2&a=1")
    assert request_shape(r1) == request_shape(r2)
    assert request_shape(r3) == request_shape(r4)
    assert request_shape(r2) != request_shape(r3)
    assert request_shape(r1) != request_shape(r5)


def test_wordlist_sweep_has_zero_closed_loop_signals():
    # Pure GET wordlist sweep: all 404s on distinct paths, constant shape.
    reqs = [_req(i, uri="/word-%d" % i, method="GET", status=404, nbytes=120) for i in range(10)]
    feat = compute_closed_loop_features(reqs)
    assert feat["status_recorded_reqs"] == 10
    assert feat["f_seq_response_dependence"] is None
    assert feat["f_seq_stop_on_success_events"] == 0
    assert feat["f_seq_stop_on_success_next"] is None
    assert feat["f_seq_adaptive_shape_opportunities"] == 8
    assert feat["f_seq_adaptive_shape_change"] == 0.0
    assert feat["f_seq_branch_repeated_endpoints"] == 0
    assert feat["f_seq_branch_entropy_ratio"] is None


def test_closed_loop_recovery_and_adaptive_shape_change():
    reqs = [
        # Two consecutive failures on /api/login with empty GET, then switches to POST JSON -> 200
        _req(0, uri="/api/login", method="GET", status=405, nbytes=50),
        _req(1, uri="/api/login", method="GET", status=405, nbytes=50),
        _req(2, uri="/api/login", method="POST", status=200, body='{"u":"a"}', nbytes=220),
        # Moves on to a new endpoint immediately after 200 (and never returns to /api/login)
        _req(3, uri="/api/profile", method="GET", status=200, nbytes=500),
    ]
    feat = compute_closed_loop_features(reqs)
    assert feat["f_seq_adaptive_shape_opportunities"] == 1
    assert feat["f_seq_adaptive_shape_change"] == 1.0
    assert feat["f_seq_stop_on_success_events"] == 1
    assert feat["f_seq_stop_on_success_next"] == 1.0
    assert feat["f_seq_stop_on_success_perm"] == 1.0
    # /api/login visited 3 times with 2 distinct param signatures and 2 distinct (status, bytes)
    assert feat["f_seq_branch_repeated_endpoints"] == 1
    assert feat["f_seq_branch_var_param_endpoints"] == 1
    assert feat["f_seq_branch_entropy_ratio"] == 1.0


def test_status_zero_collector_confound_marked_unmeasurable():
    # Matches data/negative/crawlers/*.jsonl where status=0 and bytes=0 on every record.
    reqs = [_req(i, uri="/p/%d" % (i % 2), status=0, nbytes=0) for i in range(10)]
    feat = compute_closed_loop_features(reqs)
    assert feat["n_reqs"] == 10
    assert feat["status_recorded_reqs"] == 0
    assert feat["status_coverage"] == 0.0
    assert feat["f_seq_stop_on_success_next"] is None
    assert feat["f_seq_adaptive_shape_change"] is None
    assert feat["f_seq_branch_entropy_ratio"] is None
    assert feat["f_seq_branch_response_entropy"] is None


def test_auroc_and_entropy_helpers():
    from collections import Counter

    assert shannon_entropy(Counter(["a", "a", "a"])) == 0.0
    assert round(shannon_entropy(Counter(["a", "b"])), 6) == 1.0
    assert auroc([0.8, 0.9], [0.1, 0.2]) == 1.0
    assert auroc([0.1, 0.2], [0.8, 0.9]) == 0.0
    assert auroc([0.5, 0.5], [0.5, 0.5]) == 0.5
    assert auroc([], [0.5]) is None


def test_shipped_q2_artifact_invariants():
    assert OUT.is_file(), "Expected %s to exist" % OUT
    report = json.loads(OUT.read_text(encoding="utf-8"))
    assert report["question"] == "Q2"
    pops = report["populations"]
    assert pops["ai_agent"]["actors"] == 26
    assert pops["crawler"]["status_recorded_reqs"] == 0
    assert pops["crawler"]["features"]["f_seq_adaptive_shape_change"]["measurable_actors"] == 0
    # Pure wordlist scanners never trigger shape changes or failure-to-2xx recoveries.
    wl = pops["pure_wordlist_combined"]["features"]
    assert wl["f_seq_adaptive_shape_change"]["nonzero_actors"] == 0
    assert wl["f_seq_stop_on_success_next"]["measurable_actors"] == 0
    assert wl["f_seq_branch_entropy_ratio"]["measurable_actors"] == 0
    # AI agents strongly separate from pure wordlist scanners on adaptive shape change.
    comp_wl = report["comparisons"]["ai_vs_pure_wordlist_combined"]
    assert comp_wl["f_seq_adaptive_shape_change"]["conditional_auroc"] >= 0.95
    # Separation collapses against multi-method scripted gateway sessions.
    comp_gw = report["comparisons"]["ai_vs_scripted_gateway"]
    assert comp_gw["f_seq_adaptive_shape_change"]["conditional_auroc"] < 0.55
