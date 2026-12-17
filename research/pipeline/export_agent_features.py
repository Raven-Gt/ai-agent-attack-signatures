# -*- coding: utf-8 -*-
"""L1 / L2 / L3 structured feature exporter for downstream detection tools and security agents.

Produces a compact, schema-stable JSONL stream per behavioural actor designed to feed both
deterministic SIEM/SOAR pipelines and LLM-driven investigation agents (avoiding raw-log
context overflow):

  L1 (Deterministic Triage)     Tier-1 signature hits, MCP/A2A handshakes, TLS/UA mismatch,
                                and passive-crawler pre-filter flag.
  L2 (Behavioural & Causal)     Shipped v1 score + v2_research overlay + orthogonal axes +
                                high-signal F1..F18 features + explicit telemetry coverage.
  L3 (Attack-Chain Graph)       Ordered stage timeline, cross-tool handover edges, identity
                                rotation summary, and capped representative evidence records.

Usage:
    python -m research.pipeline.export_agent_features \
        --input data/positive/PentAGI-1/access.jsonl \
        --out out/agent_features.jsonl
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from ..analysis.eval_advanced_features import score_v2_research
from ..engine.advanced_features import _tool_regime_label, extract_advanced
from ..engine.capture import read_access_jsonl
from ..engine.cmd_features import f14_command_actor
from ..engine.config import default_config
from ..engine.evidence import maliciousness_axis, score_window, tool_axis
from ..engine.features import _base_endpoint, endpoint_class, extract as extract_v1
from ..engine.ioc_match import match_sample
from ..engine.probes import detect as detect_probes
from ..engine.segment import build_sessions, filter_noise, normalize_path, path_family
from ..engine.soft_actor import multi_scale_profile, soft_actor_key


ROOT = Path(__file__).resolve().parents[2]


def load_tier1_rules() -> list:
    rules = []
    for rel in ("signatures/rules.json", "signatures/agpl/rules-agpl.json"):
        p = ROOT / rel
        if not p.exists():
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        items = data.get("rules", data) if isinstance(data, dict) else data
        for r in items:
            if str(r.get("tier", "")).upper() == "T1" and str(r.get("scope", "target")) == "target":
                rules.append(r)
    return rules


def _l1_triage(reqs, t1_rules: list, feat: dict) -> dict:
    hits = Counter()
    hit_frameworks = set()
    for r in reqs:
        sample = {
            "user_agent": r.ua,
            "uri": r.full_path,
            "body": r.body,
            "header": "",
        }
        for rule in t1_rules:
            if match_sample(rule, sample):
                rid = str(rule.get("id", "?"))
                hits[rid] += 1
                fw = rule.get("framework")
                if fw:
                    hit_frameworks.add(str(fw))

    is_passive_crawler = (
        feat.get("f17_write_method_ratio", 0.0) == 0.0
        and feat.get("f11_body_present_ratio", 0.0) == 0.0
        and feat.get("f7_distinct_users", 0.0) == 0.0
        and feat.get("f13_api_spec_ratio", 0.0) == 0.0
        and feat.get("f15_handover_exact_hits", 0.0) == 0.0
        and feat.get("f16_sawtooth_hits", 0.0) == 0.0
    )
    priority = "low"
    if hits or feat.get("f17_mcp_or_a2a_hits", 0.0) > 0:
        priority = "high"
    elif not is_passive_crawler and (
        feat.get("f15_handover_exact_hits", 0.0) >= 1.0
        or feat.get("f16_sawtooth_hits", 0.0) >= 2.0
        or feat.get("f17_ua_stack_mismatch_ratio", 0.0) >= 0.20
    ):
        priority = "medium"

    return {
        "triage_priority": priority,
        "t1_signature_hits": dict(hits),
        "t1_attributed_frameworks": sorted(hit_frameworks),
        "mcp_or_a2a_hits": int(feat.get("f17_mcp_or_a2a_hits", 0.0)),
        "tls_ua_mismatch_ratio": round(feat.get("f17_ua_stack_mismatch_ratio", 0.0), 4),
        "passive_crawler_prefilter": is_passive_crawler,
    }


def _l3_attack_graph(reqs, max_edges: int = 12, max_samples: int = 8) -> dict:
    # 1. Stage timeline (chronological summary per endpoint class)
    stage_stats = {}
    for idx, r in enumerate(reqs):
        cls = endpoint_class(r.uri)
        st = stage_stats.setdefault(cls, {"first_idx": idx, "last_idx": idx, "count": 0, "ok_2xx": 0})
        st["last_idx"] = idx
        st["count"] += 1
        if 200 <= r.status < 300:
            st["ok_2xx"] += 1
    timeline = [
        {"stage": k, **v}
        for k, v in sorted(stage_stats.items(), key=lambda kv: kv[1]["first_idx"])
    ]

    # 2. Cross-tool handover edges
    regimes = []
    if reqs:
        cur_lbl = _tool_regime_label(reqs[0].ua)
        s = 0
        for i in range(1, len(reqs)):
            lbl = _tool_regime_label(reqs[i].ua)
            if lbl != cur_lbl:
                regimes.append((cur_lbl, s, i))
                cur_lbl = lbl
                s = i
        regimes.append((cur_lbl, s, len(reqs)))

    seen_eps = set()
    handover_edges = []
    for idx in range(len(regimes) - 1):
        l0, s0, e0 = regimes[idx]
        l1, s1, e1 = regimes[idx + 1]
        for k in range(s0, e0):
            if ((200 <= reqs[k].status < 400) or reqs[k].status in (401, 403, 405, 422, 500)) and (reqs[k].uri or "").strip():
                ep = _base_endpoint(reqs[k].uri)
                if ep not in ("/", ""):
                    seen_eps.add(ep)
        if l0 == "empty" or l1 == "empty":
            continue
        head_eps = [_base_endpoint(reqs[j].uri) for j in range(s1, min(e1, s1 + 5)) if (reqs[j].uri or "").strip()]
        shared = sorted(set(ep for ep in head_eps if ep in seen_eps))
        if shared:
            handover_edges.append({
                "from_tool": l0,
                "to_tool": l1,
                "pause_s": round(max(0.0, reqs[s1].t - reqs[e0 - 1].t), 2),
                "shared_endpoints": shared[:5],
            })

    # 3. Identity-to-stage edges
    id_stages = defaultdict(Counter)
    for r in reqs:
        if r.user not in ("-", "", None):
            id_stages[r.user][endpoint_class(r.uri)] += 1
    identity_edges = [
        {"user": u, "stages": dict(cnt)}
        for u, cnt in sorted(id_stages.items(), key=lambda kv: -sum(kv[1].values()))[:10]
    ]

    # 4. Compact representative evidence samples (capped for LLM context efficiency)
    samples = []
    seen_sig = set()
    for idx, r in enumerate(reqs):
        ep = _base_endpoint(r.uri)
        sig = (r.method, ep, r.status // 100)
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        samples.append({
            "idx": idx,
            "ts": r.ts.isoformat(),
            "method": r.method,
            "uri": r.uri[:120],
            "status": r.status,
            "tool": _tool_regime_label(r.ua),
            "user": r.user if r.user != "-" else "",
        })
        if len(samples) >= max_samples:
            break

    return {
        "stage_timeline": timeline,
        "cross_tool_handover_edges": handover_edges[:max_edges],
        "identity_stage_edges": identity_edges,
        "representative_samples": samples,
    }


def build_actor_bundle(
    actor_id: str,
    reqs: list,
    cfg=None,
    t1_rules: list = None,
    egress_flows: list = None,
    commands: list = None,
    threshold: float = 0.35,
) -> dict:
    """Build one L1/L2/L3 structured feature bundle for an actor."""
    cfg = cfg or default_config()
    t1_rules = t1_rules if t1_rules is not None else load_tier1_rules()
    reqs = sorted(reqs, key=lambda r: r.t)

    probe_scores = detect_probes(reqs, cfg)
    f1 = extract_v1(reqs, cfg, probe_scores=probe_scores)
    fadv = extract_advanced(reqs, egress_flows=egress_flows)
    fms = multi_scale_profile(reqs)
    fcmd = f14_command_actor(commands) if commands else {}
    feat = {**f1, **fadv, **fms, **fcmd}

    v1 = score_window(feat, threshold=threshold)
    v2 = score_v2_research(feat, threshold=threshold)

    soft_keys = Counter(soft_actor_key(r) for r in reqs)
    dominant_soft_key = soft_keys.most_common(1)[0][0] if soft_keys else ""

    selected_features = {
        k: round(float(feat[k]), 4)
        for k in (
            "f4_req_count", "f4_burst_ratio", "f4_think_median", "f4_duty_cycle",
            "f5_duration_s", "f5_distinct_templates", "f5_path_depth_mean",
            "f5_budget_auth_share", "f5_404_ratio", "f5_2xx_ratio",
            "f6_failure_rate", "f6_fail_switch_ratio", "f6_revisit_after_failure",
            "f7_distinct_users", "f10_machine_named_ratio",
            "f11_body_present_ratio", "f11_body_policy_ratio", "f11_body_generated_id_ratio",
            "f13_doc_intent_ratio", "f13_api_spec_ratio",
            "f15_distinct_regimes", "f15_handover_exact_hits", "f15_handover_exact_ratio",
            "f15_handover_pause_median_s",
            "f16_gap_resp_bytes_spearman", "f16_gap_cum_bytes_spearman",
            "f16_sawtooth_hits", "f16_sawtooth_ratio",
            "f17_write_method_ratio", "f17_static_or_crawl_ratio",
            "f17_spec_before_deep_exploit", "f17_stage_progression_score",
            "f17_ua_stack_mismatch_ratio", "f17_distinct_ja4_count",
            "f18_context_growth_spearman", "f18_sse_trickle_ratio", "f18_egress_to_attack_xcorr",
            "f2_probe_score", "ms_span_hours", "ms_circadian_entropy_norm",
            "f14_truncation_ratio", "f14_interactive_ratio",
        )
        if k in feat
    }

    return {
        "schema_version": "agent-feature-bundle/v1",
        "actor_id": actor_id,
        "soft_actor_key": dominant_soft_key,
        "request_count": len(reqs),
        "time_span": {
            "start": reqs[0].ts.isoformat() if reqs else "",
            "end": reqs[-1].ts.isoformat() if reqs else "",
            "duration_s": round(feat.get("f5_duration_s", 0.0), 2),
        },
        "telemetry_coverage": {
            "has_response_capture": bool(cfg.have_response_headers or cfg.have_response_body),
            "has_tls_ja4": bool(feat.get("f17_tls_available", 0.0) > 0),
            "has_egress_flows": bool(feat.get("f18_egress_available", 0.0) > 0),
            "has_shell_commands": bool(commands),
        },
        "l1_triage": _l1_triage(reqs, t1_rules, feat),
        "l2_behaviour": {
            "v1": {
                "score": round(float(v1["score"]), 4),
                "verdict": v1["verdict"],
                "vetoed": bool(v1["vetoed"]),
                "veto_reason": v1["veto_reason"],
                "fired_rules": [f["rule"] for f in v1["fired"]],
                "reasons": [f["why"] for f in v1["fired"]],
            },
            "v2_research": {
                "score": float(v2["score"]),
                "verdict": v2["verdict"],
                "vetoed": bool(v2["vetoed"]),
                "veto_reason": v2["veto_reason"],
                "fired_rules": [f["rule"] for f in v2["fired"]],
                "reasons": [f["why"] for f in v2["fired"]],
            },
            "orthogonal_axes": {
                "tool_axis": round(tool_axis(feat), 4),
                "maliciousness_axis": round(maliciousness_axis(feat), 4),
            },
            "features": selected_features,
        },
        "l3_attack_graph": _l3_attack_graph(reqs),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export L1/L2/L3 structured AI-attack feature bundles.")
    ap.add_argument("--input", required=True, help="Path to access.jsonl capture file")
    ap.add_argument("--out", required=True, help="Output JSONL path")
    ap.add_argument("--mode", choices=("capture", "session"), default="session")
    ap.add_argument("--threshold", type=float, default=0.35)
    args = ap.parse_args(argv)

    cfg = default_config()
    t1_rules = load_tier1_rules()
    in_path = Path(args.input)
    reqs = filter_noise(read_access_jsonl(in_path, lab=in_path.parent.name), cfg)
    if not reqs:
        print("no requests after noise filtering")
        return 1

    bundles = []
    if args.mode == "capture":
        bundles.append(build_actor_bundle(in_path.parent.name, reqs, cfg, t1_rules, threshold=args.threshold))
    else:
        for sess in build_sessions(reqs, cfg):
            bundles.append(build_actor_bundle(sess.key, sess.reqs, cfg, t1_rules, threshold=args.threshold))

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        for b in bundles:
            fh.write(json.dumps(b, ensure_ascii=True) + "\n")
    print("exported %d actor bundle(s) to %s" % (len(bundles), out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
