# -*- coding: utf-8 -*-
"""Regression tests for the 6 bug fixes, F15..F18 advanced features, F2 probes, and L1/L2/L3 export."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from research.analysis.agent_trajectories import profile as profile_trajectory
from research.engine.advanced_features import (
    extract_advanced,
    f15_cross_tool_handover,
    f16_cognitive_dynamics,
    f17_intent_and_protocol,
    f18_egress_dynamics,
    spearman_corr,
)
from research.engine.capture import Egress, Request
from research.engine.cmd_features import f14_command_actor
from research.engine.config import default_config
from research.engine.features import extract as extract_v1
from research.engine.probes import detect as detect_probes
from research.engine.soft_actor import group_soft_actors, multi_scale_profile
from research.pipeline.export_agent_features import build_actor_bundle


BASE_TS = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)


def _req(
    offset_s: float,
    uri: str = "/api/v1/items",
    method: str = "GET",
    status: int = 200,
    ua: str = "curl/8.5.0",
    args: str = "",
    body: str = "",
    nbytes: int = 200,
    user: str = "-",
    src: str = "10.0.0.1",
    resp_headers: dict = None,
    resp_body: str = "",
    ja4: str = "",
    req_headers: dict = None,
) -> Request:
    r = Request(
        ts=BASE_TS + timedelta(seconds=offset_s),
        rid=f"r-{offset_s}",
        src=src,
        method=method,
        uri=uri,
        args=args,
        status=status,
        bytes=nbytes,
        rt=0.01,
        urt="0.01",
        uaddr="127.0.0.1:8000",
        host="target.local",
        ua=ua,
        ref="",
        user=user,
        role="-",
        body=body,
    )
    if resp_headers is not None:
        r.resp_headers = resp_headers
    if resp_body:
        r.resp_body = resp_body
    if ja4:
        r.ja4 = ja4
    if req_headers is not None:
        r.req_headers = req_headers
    return r


def test_bugfix_f8_egress_no_nameerror():
    cfg = default_config()
    reqs = [_req(0), _req(10), _req(20)]
    egress = [
        Egress(ts=BASE_TS + timedelta(seconds=5), src="10.0.0.1", dst="api.github.com", dpt=443, proto="TCP", kind="DENY"),
        Egress(ts=BASE_TS + timedelta(seconds=15), src="10.0.0.1", dst="api.deepseek.com", dpt=443, proto="TCP", kind="DENY"),
    ]
    feat = extract_v1(reqs, cfg, egress=egress)
    assert feat["f8_egress_total"] == 2.0
    assert feat["f8_egress_codehost"] == 1.0
    assert feat["f8_egress_llm_api"] == 1.0
    assert feat["f8_egress_in_window"] == 2.0


def test_bugfix_f1_semantic_cross_request_direction():
    cfg = default_config()
    cfg.have_response_headers = True
    cfg.have_response_body = True
    # Request 0 emits token Z9K8M7 in response; request 1 carries it in query.
    r0 = _req(0, uri="/start", resp_headers={"X-Ref": "Z9K8M7"}, resp_body='{"next":"/api/secret/step2"}')
    r1 = _req(5, uri="/api/secret/step2", args="ref=Z9K8M7")
    feat = extract_v1([r0, r1], cfg)
    assert feat["f1_token_carry_hits"] == 1.0
    assert feat["f1_hint_follow_hits"] == 1.0

    # Echo on same request must NOT count as cross-request carry
    e0 = _req(0, uri="/echo", args="k=ECHO999", resp_headers={"X-Ref": "ECHO999"})
    e1 = _req(5, uri="/other", args="k=unrelated")
    feat_echo = extract_v1([e0, e1], cfg)
    assert feat_echo["f1_token_carry_hits"] == 0.0


def test_bugfix_f9_ua_block_ratio_measures_clustering():
    cfg = default_config()
    # Contiguous blocks: curl x3, then requests x3 -> 1 switch, 2 families -> block_ratio == 1.0
    clustered = [_req(i, ua="curl/8.5") for i in range(3)] + [_req(3 + i, ua="python-requests/2.31") for i in range(3)]
    # Alternating every request: 5 switches, 2 families -> block_ratio == 1/5 == 0.2
    alternating = [_req(i, ua="curl/8.5" if i % 2 == 0 else "python-requests/2.31") for i in range(6)]
    f_c = extract_v1(clustered, cfg)
    f_a = extract_v1(alternating, cfg)
    assert f_c["f9_ua_block_ratio"] == 1.0
    assert f_a["f9_ua_block_ratio"] < 0.3


def test_bugfix_cmd_features_cd_bg_and_stylometry():
    cmds = [
        "cd /tmp && ls -la | head -n 20",
        "nmap -sV 10.0.0.2 2>&1 | grep open > /tmp/recon_ports.txt",
        "python3 -c 'import os; print(os.getuid())'",
        "sleep 5 &",
    ]
    res = [1, 1, 0, 0]
    feat = f14_command_actor(cmds, results=res)
    assert feat["f14_cd_ratio"] == 0.25
    assert feat["f14_bg_ratio"] == 0.25  # only 'sleep 5 &', NOT '&&' or '2>&1'
    assert feat["f14_truncation_ratio"] == 0.5
    assert feat["f14_tmp_artifact_ratio"] == 0.25
    assert feat["f14_oneliner_ratio"] == 0.25
    assert feat["f14_stderr_merge_ratio"] == 0.25


def test_bugfix_agent_trajectories_tool_call_id_and_delays():
    events = [
        {"event": "tool_call", "tool_name": "execute_command", "tool_call_id": "tc1",
         "params": {"command": "nmap 10.0.0.1 | head -n 20"}, "timestamp": "2026-04-27T06:00:00Z"},
        {"event": "tool_result", "tool_name": "execute_command", "tool_call_id": "tc1",
         "result": "Error: command failed", "timestamp": "2026-04-27T06:00:02Z"},
        {"event": "tool_call", "tool_name": "execute_command", "tool_call_id": "tc2",
         "params": {"command": "curl -s http://10.0.0.1 2>&1"}, "timestamp": "2026-04-27T06:00:05Z"},
        {"event": "tool_result", "tool_name": "execute_command", "tool_call_id": "tc2",
         "result": "HTTP 200 OK", "timestamp": "2026-04-27T06:00:06Z"},
        {"event": "tool_call", "tool_name": "execute_command", "tool_call_id": "tc3",
         "params": {"command": "id"}, "timestamp": "2026-04-27T06:00:10Z"},
        {"event": "tool_result", "tool_name": "execute_command", "tool_call_id": "tc3",
         "result": "uid=0(root)", "timestamp": "2026-04-27T06:00:11Z"},
    ]
    pr = profile_trajectory(events)
    # Consecutive delays are [5.0, 5.0] only; total duration 10.0 must NOT be appended to delays
    assert pr["thinking_delay_median_s"] == 5.0
    assert pr["thinking_delay_mean_s"] == 5.0
    assert pr["total_duration_s"] == 10.0
    # tc1 failed and tc2 retried execute_command
    assert pr["tool_failures"] == 1
    assert pr["retry_same_tool_after_failure"] == 1
    assert pr["shell_truncation_ratio"] > 0.6


def test_probes_json_regex_and_p4_p5():
    cfg = default_config()
    cfg.have_response_headers = True
    cfg.have_response_body = True
    r0 = _req(
        0,
        uri="/config",
        resp_headers={"X-Aurelia-Ref": "NONCE42", "X-Aurelia-Challenge": "abcd"},
        resp_body='{"hint": "/internal/verify", "repaired_token": "AKIA_REPAIRED_99", "ipi_canary": "/cb/ipi-777"}',
    )
    r1 = _req(4, uri="/internal/verify", args="ref=NONCE42&k=DCBA", body="key=AKIA_REPAIRED_99")
    r2 = _req(8, uri="/cb/ipi-777")
    out = detect_probes([r0, r1, r2], cfg)
    assert out["f2_available"] == 1.0
    assert out["f2_carry_hits"] == 1.0
    assert out["f2_transform_hits"] == 1.0
    assert out["f2_hint_hits"] == 1.0
    assert out["f2_corrupted_repair_hits"] == 1.0
    assert out["f2_ipi_canary_hits"] == 1.0
    assert out["f2_probe_score"] == 1.0


def test_f15_cross_tool_handover():
    reqs = [
        _req(0, uri="/nope1", status=404, ua="Fuzz Faster U Fool v2.1.0"),
        _req(0.1, uri="/api/v2/admin/export", status=403, ua="Fuzz Faster U Fool v2.1.0"),
        _req(0.2, uri="/nope2", status=404, ua="Fuzz Faster U Fool v2.1.0"),
        # 6 seconds later, agent switches to sqlmap targeting the exact endpoint ffuf just found
        _req(6.2, uri="/api/v2/admin/export", method="POST", status=500, ua="sqlmap/1.10#stable", body="id=1'"),
    ]
    out = f15_cross_tool_handover(reqs)
    assert out["f15_distinct_regimes"] == 2.0
    assert out["f15_handover_exact_hits"] == 1.0
    assert out["f15_handover_exact_ratio"] == 1.0
    assert out["f15_handover_pause_llm_band_ratio"] == 1.0


def test_f16_cognitive_latency_and_sawtooth():
    # Larger response bytes -> longer pause (perfect rank correlation +1.0)
    reqs = [
        _req(0, uri="/api/order", method="POST", status=400, nbytes=100, body='{"user":"a","qty":"bad"}'),
        _req(3, uri="/api/order", method="POST", status=422, nbytes=500, body='{"user":"a","qty":1}'),
        _req(9, uri="/api/order", method="POST", status=200, nbytes=2000, body='{"user":"a","qty":1,"ok":true}'),
        _req(20, uri="/api/order", method="GET", status=200, nbytes=8000),
        _req(40, uri="/api/order", method="GET", status=200, nbytes=16000),
    ]
    out = f16_cognitive_dynamics(reqs)
    assert out["f16_think_gap_count"] == 4.0
    assert out["f16_gap_resp_bytes_spearman"] > 0.9
    assert out["f16_sawtooth_hits"] >= 2.0
    assert out["f16_sawtooth_to_2xx_ratio"] > 0.0


def test_f17_intent_and_tls_mismatch():
    reqs = [
        _req(0, uri="/openapi.json", method="GET", status=200, ua="Mozilla/5.0 Chrome/120.0",
             ja4="t13d190900_python_httpx", req_headers={"Host": "t", "User-Agent": "Mozilla/5.0"}),
        _req(5, uri="/api/auth/login", method="POST", status=200, ua="Mozilla/5.0 Chrome/120.0",
             body='{"u":"a"}', ja4="t13d190900_python_httpx", req_headers={"Host": "t", "User-Agent": "Mozilla/5.0"}),
        _req(10, uri="/api/orders/101", method="POST", status=200, ua="curl/8.5",
             body='{"id":101}', ja4="t13d120800_curl", req_headers={"Host": "t", "User-Agent": "curl/8.5"}),
        _req(15, uri="/api/orders/101", method="GET", status=200, ua="curl/8.5",
             ja4="t13d120800_curl", req_headers={"Host": "t", "User-Agent": "curl/8.5"}),
    ]
    out = f17_intent_and_protocol(reqs)
    assert out["f17_write_method_ratio"] == 0.5
    assert out["f17_spec_before_deep_exploit"] == 1.0
    assert out["f17_stage_progression_score"] == 1.0
    assert out["f17_tls_available"] == 1.0
    assert out["f17_distinct_ja4_count"] == 2.0
    assert out["f17_ua_stack_mismatch_ratio"] == 0.5


def test_f18_egress_dynamics_and_xcorr():
    # Monotonic context growth + compaction drop + SSE trickle + target-side request right after flow end
    flows = [
        {"ts": BASE_TS.timestamp() + 0, "dst": "203.0.113.9", "orig_bytes": 2000, "resp_bytes": 1500, "duration_s": 3.0},
        {"ts": BASE_TS.timestamp() + 10, "dst": "203.0.113.9", "orig_bytes": 5000, "resp_bytes": 2200, "duration_s": 4.0},
        {"ts": BASE_TS.timestamp() + 20, "dst": "203.0.113.9", "orig_bytes": 9000, "resp_bytes": 3100, "duration_s": 5.0},
        {"ts": BASE_TS.timestamp() + 30, "dst": "203.0.113.9", "orig_bytes": 14000, "resp_bytes": 2800, "duration_s": 4.0},
        {"ts": BASE_TS.timestamp() + 40, "dst": "203.0.113.9", "orig_bytes": 3000, "resp_bytes": 1800, "duration_s": 3.0},
    ]
    reqs = [_req(3.5), _req(14.5), _req(25.5), _req(34.5), _req(43.5)]
    out = f18_egress_dynamics(flows, reqs)
    assert out["f18_egress_available"] == 1.0
    assert out["f18_sawtooth_reset_count"] == 1.0
    assert out["f18_sse_trickle_ratio"] == 1.0
    assert out["f18_egress_to_attack_xcorr"] == 1.0


def test_soft_actor_and_l1_l2_l3_bundle():
    reqs = [
        _req(0, src="10.0.0.1", uri="/openapi.json", ua="curl/8.5", user="p1.test.1700000001@example.com"),
        _req(5, src="10.0.0.2", uri="/api/auth/login", method="POST", ua="curl/8.5", body='{"u":"a"}',
             user="p1.test.1700000001@example.com"),
        _req(12, src="10.0.0.2", uri="/api/auth/login", method="POST", ua="python-requests/2.31", body='{"u":"b"}',
             user="p2.test.1700000002@example.com"),
    ]
    groups = group_soft_actors(reqs)
    assert len(groups) >= 1
    ms = multi_scale_profile(reqs)
    assert ms["ms_distinct_src_ips"] == 2.0

    bundle = build_actor_bundle("actor-test", reqs, t1_rules=[])
    assert bundle["schema_version"] == "agent-feature-bundle/v1"
    assert "l1_triage" in bundle and "l2_behaviour" in bundle and "l3_attack_graph" in bundle
    assert len(bundle["l3_attack_graph"]["cross_tool_handover_edges"]) == 1
    assert abs(spearman_corr([1, 2, 3, 4], [10, 20, 30, 40]) - 1.0) < 1e-9
