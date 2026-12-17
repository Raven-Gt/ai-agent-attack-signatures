# -*- coding: utf-8 -*-
"""Empirical evaluation of advanced feature families (F15..F17) and unwired features across corpora.

Evaluates on the shipped populations:
  1. AI agents:       data/positive/*/access.jsonl (26 captures, 14 frameworks)
  2. Real crawlers:   data/negative/crawlers/*.jsonl (18 crawler clusters from 9.9M public scan)
  3. Lab scanners:    data/negative/scanner-01..06/access.jsonl (6 scanner actors)
  4. Honeypot HTTP:   data/negative/honeypot/actors_http_aliyun.jsonl.gz (real HTTP actors >= 5 reqs)

Also compares baseline `v1` behavioural scoring against a `v2_research` overlay (which adds
anti-crawler gating + F15 cross-tool handover + F16 sawtooth self-correction + F17 write/stage
progression without altering the shipped v1 default behaviour).

Usage:
    python -m research.analysis.eval_advanced_features
"""

from __future__ import annotations

import gzip
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path

from ..engine.advanced_features import extract_advanced
from ..engine.capture import Request, _parse_ts, read_access_jsonl
from ..engine.config import default_config
from ..engine.evidence import score_window
from ..engine.features import extract as extract_v1
from ..engine.segment import build_sessions, filter_noise as clean_requests
from ..engine.soft_actor import multi_scale_profile


ROOT = Path(__file__).resolve().parents[2]


KEY_FEATURES = [
    # F15: Cross-tool handover
    "f15_distinct_regimes",
    "f15_handover_transitions",
    "f15_handover_exact_hits",
    "f15_handover_exact_ratio",
    "f15_handover_family_ratio",
    "f15_handover_pause_median_s",
    "f15_handover_pause_llm_band_ratio",
    # F16: Cognitive latency (Q4) & sawtooth self-correction
    "f16_think_gap_count",
    "f16_gap_resp_bytes_spearman",
    "f16_gap_cum_bytes_spearman",
    "f16_sawtooth_opportunities",
    "f16_sawtooth_hits",
    "f16_sawtooth_ratio",
    # F17: Intent, anti-crawler, stage state machine, MCP/A2A
    "f17_write_method_ratio",
    "f17_static_or_crawl_ratio",
    "f17_spec_before_deep_exploit",
    "f17_stage_progression_score",
    "f17_stage_transition_entropy",
    "f17_mcp_or_a2a_hits",
    # Previously unwired v1 features
    "f13_doc_intent_ratio",
    "f11_body_present_ratio",
    "f11_body_policy_ratio",
    "f11_body_generated_id_ratio",
    # Fixed F9 clustering feature
    "f9_ua_block_ratio",
]


def _load_positive(cfg) -> list:
    rows = []
    pdir = ROOT / "data" / "positive"
    for cap_dir in sorted(pdir.iterdir()):
        ac = cap_dir / "access.jsonl"
        if not ac.exists():
            continue
        meta_p = cap_dir / "meta.json"
        meta = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.exists() else {}
        fw = meta.get("framework") or cap_dir.name.rsplit("-", 1)[0]
        reqs = clean_requests(read_access_jsonl(ac, lab=cap_dir.name), cfg)
        if not reqs:
            continue
        rows.append({"id": cap_dir.name, "framework": fw, "pop": "ai_agent", "reqs": reqs})
    return rows


def _load_scanners(cfg) -> list:
    rows = []
    ndir = ROOT / "data" / "negative"
    for cap_dir in sorted(ndir.glob("scanner-*")):
        ac = cap_dir / "access.jsonl"
        if not ac.exists():
            continue
        reqs = clean_requests(read_access_jsonl(ac, lab=cap_dir.name), cfg)
        if not reqs:
            continue
        rows.append({"id": cap_dir.name, "framework": "scanner", "pop": "lab_scanner", "reqs": reqs})
    return rows


def _load_crawlers(cfg) -> list:
    rows = []
    cdir = ROOT / "data" / "negative" / "crawlers"
    for p in sorted(cdir.glob("*.jsonl")):
        reqs = clean_requests(read_access_jsonl(p, lab=p.stem), cfg)
        if not reqs:
            continue
        rows.append({"id": p.stem, "framework": "crawler", "pop": "crawler", "reqs": reqs})
    return rows


def _load_scanner_pool(cfg) -> list:
    rows = []
    sp = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"
    if not sp.exists():
        return rows
    reqs = []
    with gzip.open(sp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                ts = _parse_ts(d["ts"])
            except Exception:
                continue
            reqs.append(Request(
                ts=ts, rid=str(d.get("rid", "")), src=str(d.get("src", "")),
                method=str(d.get("method", "")).upper(),
                uri=str(d.get("uri", "") or ""), args=str(d.get("args", "") or ""),
                status=int(d.get("status", 0) or 0), bytes=int(d.get("bytes", 0) or 0),
                rt=float(d.get("rt", 0) or 0), urt=str(d.get("urt", "") or ""),
                uaddr=str(d.get("uaddr", "") or ""), host=str(d.get("host", "") or ""),
                ua=str(d.get("ua", "") or ""), ref=str(d.get("ref", "") or ""),
                user=str(d.get("user", "-") or "-"), role=str(d.get("role", "-") or "-"),
                body=str(d.get("body", "") or ""), lab="scanner_pool",
            ))
    reqs = clean_requests(reqs, cfg)
    for sess in build_sessions(reqs, cfg):
        if len(sess.reqs) >= 20:
            rows.append({
                "id": sess.key,
                "framework": "scanner_pool",
                "pop": "scanner_pool",
                "reqs": sess.reqs,
            })
    return rows


def score_v2_research(feat: dict, threshold: float = 0.35) -> dict:
    """Research prototype v2 scoring overlay combining v1 + F15/F16/F17 + anti-crawler veto.

    This is strictly a research prototype evaluated alongside v1; the shipped v1 scorer in
    `research/engine/evidence.py` is unchanged.
    """
    base = score_window(feat, threshold=threshold)
    surv = 1.0 - float(base["score"])
    fired = list(base["fired"])

    # Additional positive AI-decision evidence rules (research candidates):
    extra_rules = [
        ("R15_handover", "F15", 0.28,
         feat.get("f15_handover_exact_hits", 0.0) >= 1.0
         and feat.get("f15_handover_exact_ratio", 0.0) >= 0.25,
         "cross-tool handover: new tool immediately targeted an endpoint discovered by prior tool"),
        ("R16_sawtooth", "F16", 0.24,
         feat.get("f16_sawtooth_hits", 0.0) >= 2.0
         and feat.get("f16_sawtooth_ratio", 0.0) >= 0.15,
         "sawtooth error self-correction: repeated targeted payload edits after 4xx/5xx"),
        ("R17_lifecycle", "F17", 0.22,
         feat.get("f17_write_method_ratio", 0.0) >= 0.10
         and feat.get("f17_stage_progression_score", 0.0) >= 0.50
         and feat.get("f11_body_present_ratio", 0.0) >= 0.05,
         "ordered attack-stage progression with active state-mutating request bodies"),
        ("R17_spec_intent", "F17", 0.18,
         feat.get("f13_doc_intent_ratio", 0.0) >= 0.80
         and feat.get("f13_api_spec_ratio", 0.0) > 0.0
         and feat.get("f17_spec_before_deep_exploit", 0.0) >= 1.0
         and (feat.get("f11_body_present_ratio", 0.0) > 0.0 or feat.get("f7_distinct_users", 0.0) > 0.0),
         "read API specification before diving into authenticated or body-carrying endpoints"),
    ]
    for rid, fam, w, cond, why in extra_rules:
        if cond:
            surv *= (1.0 - w)
            fired.append({"rule": rid, "family": fam, "weight": w, "why": why})

    score = 1.0 - surv
    vetoed = bool(base["vetoed"])
    veto_reason = base["veto_reason"]

    # High-confidence cross-tool orchestration (e.g., ffuf discovery handed over to curl/sqlmap
    # >= 25 times with >= 45% exact target hit rate) distinguishes a multi-tool AI agent from
    # a single-pass wordlist scanner, so it lifts the wordlist-only veto.
    strong_orchestration = (
        feat.get("f15_handover_exact_hits", 0.0) >= 25.0
        and feat.get("f15_handover_exact_ratio", 0.0) >= 0.45
    )
    if vetoed and not strong_orchestration:
        score = min(score, 0.25)
    elif vetoed and strong_orchestration:
        vetoed = False
        veto_reason = ""

    # New R_crawler anti-crawler reverse veto:
    # Read-only actor (zero writes, zero request bodies, zero authenticated users, zero API specs)
    # with zero sawtooth/handover evidence behaves like a passive crawler, not a pentest agent.
    crawler_veto = (
        feat.get("f17_write_method_ratio", 0.0) == 0.0
        and feat.get("f11_body_present_ratio", 0.0) == 0.0
        and feat.get("f7_distinct_users", 0.0) == 0.0
        and feat.get("f13_api_spec_ratio", 0.0) == 0.0
        and feat.get("f15_handover_exact_hits", 0.0) == 0.0
        and feat.get("f16_sawtooth_hits", 0.0) == 0.0
    )
    if crawler_veto:
        vetoed = True
        veto_reason = "read-only passive crawl profile (zero writes, zero bodies, zero auth, zero spec/handover)"
        score = min(score, 0.25)

    return {
        "score": round(score, 4),
        "verdict": "ai_suspect" if score >= threshold else "not_ai_suspect",
        "vetoed": vetoed,
        "veto_reason": veto_reason,
        "fired": fired,
    }


def _summarize_pop(items: list) -> dict:
    summary = {
        "count": len(items),
        "features": {},
        "v1_flagged": 0,
        "v1_rate": 0.0,
        "v2_flagged": 0,
        "v2_rate": 0.0,
    }
    if not items:
        return summary
    for k in KEY_FEATURES:
        vals = [it["feat"].get(k, 0.0) for it in items]
        nonzero = sum(1 for v in vals if v != 0.0)
        summary["features"][k] = {
            "median": round(statistics.median(vals), 4),
            "mean": round(sum(vals) / len(vals), 4),
            "max": round(max(vals), 4),
            "nonzero_count": nonzero,
            "nonzero_rate": round(nonzero / len(vals), 4),
        }
    v1_pos = sum(1 for it in items if it["v1"]["verdict"] == "ai_suspect")
    v2_pos = sum(1 for it in items if it["v2"]["verdict"] == "ai_suspect")
    summary["v1_flagged"] = v1_pos
    summary["v1_rate"] = round(v1_pos / len(items), 4)
    summary["v2_flagged"] = v2_pos
    summary["v2_rate"] = round(v2_pos / len(items), 4)
    return summary


def main() -> int:
    cfg = default_config()
    datasets = {
        "ai_agent": _load_positive(cfg),
        "crawler": _load_crawlers(cfg),
        "lab_scanner": _load_scanners(cfg),
        "scanner_pool": _load_scanner_pool(cfg),
    }

    all_evaluated = {}
    pop_summaries = {}
    for pop, rows in datasets.items():
        items = []
        for row in rows:
            reqs = row["reqs"]
            f1 = extract_v1(reqs, cfg)
            fadv = extract_advanced(reqs)
            fms = multi_scale_profile(reqs)
            feat = {**f1, **fadv, **fms}
            v1 = score_window(feat, threshold=0.35)
            v2 = score_v2_research(feat, threshold=0.35)
            items.append({
                "id": row["id"],
                "framework": row["framework"],
                "n_reqs": len(reqs),
                "feat": feat,
                "v1": v1,
                "v2": v2,
            })
        all_evaluated[pop] = items
        pop_summaries[pop] = _summarize_pop(items)

    # Framework-level recall on AI agents
    fws_v1 = set(it["framework"] for it in all_evaluated["ai_agent"] if it["v1"]["verdict"] == "ai_suspect")
    fws_v2 = set(it["framework"] for it in all_evaluated["ai_agent"] if it["v2"]["verdict"] == "ai_suspect")
    all_fws = set(it["framework"] for it in all_evaluated["ai_agent"])

    print("=== POPULATION DETECTION COMPARISON (tau = 0.35) ===")
    print("%-15s %6s  %-18s  %-18s" % ("population", "actors", "v1 flagged", "v2_research flagged"))
    for pop in ("ai_agent", "crawler", "lab_scanner", "scanner_pool"):
        s = pop_summaries[pop]
        print("%-15s %6d  %3d (%5.1f%%)       %3d (%5.1f%%)" % (
            pop, s["count"], s["v1_flagged"], s["v1_rate"] * 100, s["v2_flagged"], s["v2_rate"] * 100
        ))
    print("AI framework recall: v1 = %d/%d (%.1f%%), v2_research = %d/%d (%.1f%%)" % (
        len(fws_v1), len(all_fws), 100.0 * len(fws_v1) / max(1, len(all_fws)),
        len(fws_v2), len(all_fws), 100.0 * len(fws_v2) / max(1, len(all_fws)),
    ))
    print()
    print("=== KEY NEW FEATURE SEPARATION (median / nonzero_rate) ===")
    print("%-34s %-18s %-18s %-18s %-18s" % ("feature", "ai_agent", "crawler", "lab_scanner", "scanner_pool"))
    for k in KEY_FEATURES:
        cells = []
        for pop in ("ai_agent", "crawler", "lab_scanner", "scanner_pool"):
            st = pop_summaries[pop]["features"].get(k, {})
            cells.append("%.3f (%2.0f%%)" % (st.get("median", 0.0), st.get("nonzero_rate", 0.0) * 100))
        print("%-34s %-18s %-18s %-18s %-18s" % (k, cells[0], cells[1], cells[2], cells[3]))

    per_actor = {}
    for pop, items in all_evaluated.items():
        per_actor[pop] = [
            {
                "id": it["id"],
                "framework": it["framework"],
                "n_reqs": it["n_reqs"],
                "v1_score": round(it["v1"]["score"], 4),
                "v1_verdict": it["v1"]["verdict"],
                "v2_score": it["v2"]["score"],
                "v2_verdict": it["v2"]["verdict"],
                "v2_vetoed": it["v2"]["vetoed"],
                "f15_exact_hits": it["feat"]["f15_handover_exact_hits"],
                "f15_exact_ratio": round(it["feat"]["f15_handover_exact_ratio"], 4),
                "f16_resp_bytes_rho": round(it["feat"]["f16_gap_resp_bytes_spearman"], 4),
                "f16_cum_bytes_rho": round(it["feat"]["f16_gap_cum_bytes_spearman"], 4),
                "f16_sawtooth_hits": it["feat"]["f16_sawtooth_hits"],
                "f17_write_ratio": round(it["feat"]["f17_write_method_ratio"], 4),
                "f17_stage_score": round(it["feat"]["f17_stage_progression_score"], 4),
                "f13_doc_intent": round(it["feat"]["f13_doc_intent_ratio"], 4),
                "f11_body_ratio": round(it["feat"]["f11_body_present_ratio"], 4),
            }
            for it in items
        ]

    out_path = ROOT / "data" / "aggregate" / "advanced_features_eval.json"
    out_path.write_text(
        json.dumps(
            {
                "threshold": 0.35,
                "ai_framework_recall": {
                    "total_frameworks": len(all_fws),
                    "v1_detected": len(fws_v1),
                    "v2_research_detected": len(fws_v2),
                    "v1_missed_frameworks": sorted(all_fws - fws_v1),
                    "v2_missed_frameworks": sorted(all_fws - fws_v2),
                },
                "populations": pop_summaries,
                "per_actor": per_actor,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print()
    print("wrote %s" % out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
