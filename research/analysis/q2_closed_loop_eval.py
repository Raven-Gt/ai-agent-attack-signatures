# -*- coding: utf-8 -*-
"""Empirical evaluation of Q2 closed-loop behavioural features on shipped HTTP corpora.

Addresses Q2 in docs/RESEARCH_AGENDA.md ("Can the closed-loop features be measured at all?"):

Q2 lists four candidate closed-loop features and notes that collectors do not retain
response bodies:
  1. f_seq_response_dependence   - does parameter value i appear in response body i-1
                                   (genuinely unmeasurable without response bodies).
  2. f_seq_stop_on_success       - does the actor stop drilling after a 2xx
                                   (measurable from (ts, uri, status)).
  3. f_seq_adaptive_shape_change - after consecutive failures, does request shape change
                                   and not only the path
                                   (measurable from (ts, method, uri, args, body, status)).
  4. f_seq_branch_entropy        - parameter diversity vs response diversity on one endpoint
                                   (measurable from (uri, method, args, body, status, bytes)).

Confound controls enforced explicitly:
  * Requests with status == 0 (unrecorded HTTP status) are excluded from status- and
    response-byte-dependent metrics rather than treated as 0% false positives. In
    particular, data/negative/crawlers/*.jsonl records status=0 and bytes=0 on every
    request, so Q2 features are reported as unmeasurable on that population.
  * scanner_pool (data/negative/scanners/scanner_traffic.jsonl.gz) is reported both as
    a whole and split into pure-GET wordlist containers (src != 172.34.0.1) versus
    multi-method / parameterized scripted gateway sessions (src == 172.34.0.1), directly
    testing whether log-only closed-loop features separate an AI agent from a stateful or
    multi-method API script.

Usage:
    python -m research.analysis.q2_closed_loop_eval
    python -m research.analysis.q2_closed_loop_eval --check
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence

from ..engine.capture import Request
from ..engine.config import default_config
from .eval_advanced_features import (
    _load_crawlers,
    _load_positive,
    _load_scanner_pool,
    _load_scanners,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "aggregate" / "q2_closed_loop_eval.json"

FEATURE_KEYS = (
    "f_seq_stop_on_success_next",
    "f_seq_stop_on_success_perm",
    "f_seq_drill_2xx_stop",
    "f_seq_adaptive_shape_change",
    "f_seq_branch_entropy_ratio",
    "f_seq_branch_response_entropy",
    "f_seq_branch_param_entropy",
)


def _norm_path(uri: str) -> str:
    return str(uri or "/").split("?", 1)[0]


def request_shape(req: Request) -> tuple[str, tuple[str, ...], str, tuple[str, ...]]:
    """Return a path-independent structural signature for an HTTP request.

    Captures (method, sorted_query_keys, body_kind, sorted_body_keys) so that
    path-only wordlist sweeps keep a constant shape while structural changes
    (method switches, new query parameters, or altered JSON/form body keys)
    register as a shape change.
    """
    method = str(req.method or "GET").upper()
    raw_uri = str(req.uri or "/")
    args = str(req.args or "")
    if not args and "?" in raw_uri:
        args = raw_uri.split("?", 1)[1]
    if args:
        qkeys = tuple(
            sorted(
                {
                    k
                    for k, _ in urllib.parse.parse_qsl(args, keep_blank_values=True)
                }
            )
        )
    else:
        qkeys = ()

    body = str(req.body or "").strip()
    if not body:
        body_kind, body_keys = "empty", ()
    elif body.startswith("{") or body.startswith("["):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                body_kind = "json_obj"
                body_keys = tuple(sorted(str(k) for k in parsed.keys()))
            else:
                body_kind, body_keys = "json_other", ()
        except Exception:
            body_kind, body_keys = "raw", ()
    elif "=" in body and "\n" not in body and len(body) < 2000:
        body_kind = "form"
        body_keys = tuple(
            sorted(
                {
                    k
                    for k, _ in urllib.parse.parse_qsl(body, keep_blank_values=True)
                }
            )
        )
    else:
        body_kind, body_keys = "raw", ()

    return (method, qkeys, body_kind, body_keys)


def shannon_entropy(counts: Counter) -> float:
    """Compute base-2 Shannon entropy from a Counter of discrete states."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def compute_closed_loop_features(reqs: Sequence[Request]) -> dict[str, Any]:
    """Compute the three access-log-measurable Q2 closed-loop features for one actor."""
    ordered = sorted(reqs, key=lambda r: r.ts)
    n_reqs = len(ordered)
    valid = [r for r in ordered if int(r.status or 0) > 0]
    status_recorded = len(valid)

    if status_recorded == 0:
        return {
            "n_reqs": n_reqs,
            "status_recorded_reqs": 0,
            "status_coverage": 0.0,
            "f_seq_response_dependence": None,
            "f_seq_stop_on_success_events": 0,
            "f_seq_stop_on_success_next": None,
            "f_seq_stop_on_success_perm": None,
            "f_seq_drill_2xx_events": 0,
            "f_seq_drill_2xx_stop": None,
            "f_seq_adaptive_shape_opportunities": 0,
            "f_seq_adaptive_shape_change": None,
            "f_seq_branch_repeated_endpoints": 0,
            "f_seq_branch_var_param_endpoints": 0,
            "f_seq_branch_entropy_ratio": None,
            "f_seq_branch_response_entropy": None,
            "f_seq_branch_param_entropy": None,
        }

    paths = [_norm_path(r.uri) for r in valid]
    statuses = [int(r.status or 0) for r in valid]
    shapes = [request_shape(r) for r in valid]
    n_valid = len(valid)
    last_index_by_path = {path: idx for idx, path in enumerate(paths)}

    # 1. f_seq_stop_on_success:
    #    Track failure-to-2xx recovery episodes on the same path, plus consecutive
    #    same-path drilling runs that hit a 2xx.
    failed_paths: set[str] = set()
    rec_events = 0
    rec_stop_next = 0
    rec_stop_perm = 0
    for idx, (path, status) in enumerate(zip(paths, statuses)):
        if status >= 400:
            failed_paths.add(path)
        elif 200 <= status < 300 and path in failed_paths:
            rec_events += 1
            if idx == n_valid - 1 or paths[idx + 1] != path:
                rec_stop_next += 1
            if last_index_by_path[path] == idx:
                rec_stop_perm += 1
            failed_paths.discard(path)

    drill_2xx = 0
    drill_stop = 0
    for idx in range(1, n_valid):
        if 200 <= statuses[idx] < 300 and paths[idx] == paths[idx - 1]:
            drill_2xx += 1
            if idx == n_valid - 1 or paths[idx + 1] != paths[idx]:
                drill_stop += 1

    # 2. f_seq_adaptive_shape_change:
    #    After >= 2 consecutive 4xx/5xx failures, fraction of transitions where the
    #    request shape changes (not merely the URL path).
    consec_fail = 0
    shape_changes = 0
    fail_run = 0
    for idx in range(n_valid - 1):
        if statuses[idx] >= 400:
            fail_run += 1
        else:
            fail_run = 0
        if fail_run >= 2:
            consec_fail += 1
            if shapes[idx + 1] != shapes[idx]:
                shape_changes += 1

    # 3. f_seq_branch_entropy:
    #    On repeated endpoints (visits >= 3), compare parameter entropy H(method, args, body)
    #    against observable response-state entropy H(status, bytes).
    by_path: dict[str, list[tuple[tuple[str, str, str], tuple[int, int]]]] = defaultdict(list)
    for req, path, status in zip(valid, paths, statuses):
        param_sig = (
            str(req.method or "GET").upper(),
            str(req.args or ""),
            str(req.body or ""),
        )
        resp_sig = (status, int(req.bytes or 0))
        by_path[path].append((param_sig, resp_sig))

    ratios: list[float] = []
    resp_entropies: list[float] = []
    param_entropies: list[float] = []
    for visits in by_path.values():
        if len(visits) < 3:
            continue
        hp = shannon_entropy(Counter(v[0] for v in visits))
        hr = shannon_entropy(Counter(v[1] for v in visits))
        param_entropies.append(hp)
        resp_entropies.append(hr)
        if hp > 0.0:
            ratios.append(hr / hp)

    return {
        "n_reqs": n_reqs,
        "status_recorded_reqs": status_recorded,
        "status_coverage": round(status_recorded / n_reqs, 4) if n_reqs else 0.0,
        "f_seq_response_dependence": None,
        "f_seq_stop_on_success_events": rec_events,
        "f_seq_stop_on_success_next": (
            round(rec_stop_next / rec_events, 4) if rec_events else None
        ),
        "f_seq_stop_on_success_perm": (
            round(rec_stop_perm / rec_events, 4) if rec_events else None
        ),
        "f_seq_drill_2xx_events": drill_2xx,
        "f_seq_drill_2xx_stop": round(drill_stop / drill_2xx, 4) if drill_2xx else None,
        "f_seq_adaptive_shape_opportunities": consec_fail,
        "f_seq_adaptive_shape_change": (
            round(shape_changes / consec_fail, 4) if consec_fail else None
        ),
        "f_seq_branch_repeated_endpoints": len(param_entropies),
        "f_seq_branch_var_param_endpoints": len(ratios),
        "f_seq_branch_entropy_ratio": (
            round(sum(ratios) / len(ratios), 4) if ratios else None
        ),
        "f_seq_branch_response_entropy": (
            round(sum(resp_entropies) / len(resp_entropies), 4)
            if resp_entropies
            else None
        ),
        "f_seq_branch_param_entropy": (
            round(sum(param_entropies) / len(param_entropies), 4)
            if param_entropies
            else None
        ),
    }


def auroc(pos_values: Sequence[float], neg_values: Sequence[float]) -> float | None:
    """Exact AUROC via pairwise rank comparisons (Mann-Whitney U / (n_pos * n_neg))."""
    if not pos_values or not neg_values:
        return None
    wins = 0.0
    for p in pos_values:
        for q in neg_values:
            if p > q:
                wins += 1.0
            elif p == q:
                wins += 0.5
    return round(wins / (len(pos_values) * len(neg_values)), 4)


def summarize_population(actor_metrics: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Summarize measurability, nonzero prevalence, and distributions across actors."""
    n_actors = len(actor_metrics)
    total_reqs = sum(int(m["n_reqs"]) for m in actor_metrics)
    status_reqs = sum(int(m["status_recorded_reqs"]) for m in actor_metrics)
    features_summary: dict[str, Any] = {}
    for key in FEATURE_KEYS:
        vals = sorted(float(m[key]) for m in actor_metrics if m[key] is not None)
        nonzero = sum(1 for v in vals if v > 0.0)
        if vals:
            features_summary[key] = {
                "measurable_actors": len(vals),
                "total_actors": n_actors,
                "measurable_rate": round(len(vals) / n_actors, 4) if n_actors else 0.0,
                "nonzero_actors": nonzero,
                "nonzero_rate_of_total": round(nonzero / n_actors, 4) if n_actors else 0.0,
                "mean": round(sum(vals) / len(vals), 4),
                "median": round(statistics.median(vals), 4),
                "min": round(vals[0], 4),
                "max": round(vals[-1], 4),
            }
        else:
            features_summary[key] = {
                "measurable_actors": 0,
                "total_actors": n_actors,
                "measurable_rate": 0.0,
                "nonzero_actors": 0,
                "nonzero_rate_of_total": 0.0,
                "mean": None,
                "median": None,
                "min": None,
                "max": None,
            }

    return {
        "actors": n_actors,
        "total_reqs": total_reqs,
        "status_recorded_reqs": status_reqs,
        "features": features_summary,
    }


def _compare_populations(
    pos_metrics: Sequence[dict[str, Any]],
    neg_metrics: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in FEATURE_KEYS:
        pos_meas = [float(m[key]) for m in pos_metrics if m[key] is not None]
        neg_meas = [float(m[key]) for m in neg_metrics if m[key] is not None]
        pos_full = [float(m[key]) if m[key] is not None else 0.0 for m in pos_metrics]
        neg_full = [float(m[key]) if m[key] is not None else 0.0 for m in neg_metrics]
        out[key] = {
            "pos_measurable": len(pos_meas),
            "neg_measurable": len(neg_meas),
            "conditional_auroc": auroc(pos_meas, neg_meas),
            "zero_filled_auroc": auroc(pos_full, neg_full),
        }
    return out


def _evaluate_rows(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    evaluated: list[dict[str, Any]] = []
    for row in rows:
        metrics = compute_closed_loop_features(row["reqs"])
        evaluated.append(
            {
                "id": row["id"],
                "framework": row["framework"],
                "pop": row["pop"],
                **metrics,
            }
        )
    return evaluated


def evaluate_corpora() -> dict[str, Any]:
    """Run the full Q2 closed-loop evaluation on the shipped corpora."""
    cfg = default_config()
    ai_rows = _evaluate_rows(_load_positive(cfg))
    lab_scanner_rows = _evaluate_rows(_load_scanners(cfg))
    pool_all_rows = _evaluate_rows(_load_scanner_pool(cfg))
    crawler_rows = _evaluate_rows(_load_crawlers(cfg))

    pool_wordlist_rows = [
        r for r in pool_all_rows if not str(r["id"]).startswith("172.34.0.1#")
    ]
    pool_scripted_rows = [
        r for r in pool_all_rows if str(r["id"]).startswith("172.34.0.1#")
    ]
    pure_wordlist_all = lab_scanner_rows + pool_wordlist_rows

    populations = {
        "ai_agent": summarize_population(ai_rows),
        "lab_scanner": summarize_population(lab_scanner_rows),
        "scanner_pool_all": summarize_population(pool_all_rows),
        "scanner_pool_wordlist": summarize_population(pool_wordlist_rows),
        "scanner_pool_scripted_gateway": summarize_population(pool_scripted_rows),
        "pure_wordlist_combined": summarize_population(pure_wordlist_all),
        "crawler": summarize_population(crawler_rows),
    }

    comparisons = {
        "ai_vs_scanner_pool_all": _compare_populations(ai_rows, pool_all_rows),
        "ai_vs_pure_wordlist_combined": _compare_populations(ai_rows, pure_wordlist_all),
        "ai_vs_scripted_gateway": _compare_populations(ai_rows, pool_scripted_rows),
    }

    return {
        "question": "Q2",
        "title": "Empirical measurability and separation of closed-loop features without response bodies",
        "feature_measurability_status": {
            "f_seq_response_dependence": "unmeasurable_without_response_bodies",
            "f_seq_stop_on_success": "measurable_from_access_logs",
            "f_seq_adaptive_shape_change": "measurable_from_access_logs",
            "f_seq_branch_entropy": "measurable_from_access_logs",
        },
        "collector_confounds": {
            "crawler_zero_status_and_bytes": (
                "All 9,209 requests across 18 actors in data/negative/crawlers/*.jsonl "
                "record status=0 and bytes=0; status- and byte-dependent closed-loop "
                "features are therefore unmeasurable on crawlers rather than 0% FP."
            ),
            "scanner_pool_gateway_split": (
                "scanner_pool contains 39 pure-GET wordlist sessions (172.34.0.10+) and "
                "7 multi-method / parameterized scripted gateway sessions (172.34.0.1#*). "
                "Both are reported separately alongside the combined pool."
            ),
        },
        "populations": populations,
        "comparisons": comparisons,
        "per_actor": {
            "ai_agent": ai_rows,
            "lab_scanner": lab_scanner_rows,
            "scanner_pool_scripted_gateway": pool_scripted_rows,
        },
    }


def _print_summary(report: dict[str, Any]) -> None:
    print("=== Q2: CLOSED-LOOP FEATURES WITHOUT RESPONSE BODIES ===")
    for pop_name in (
        "ai_agent",
        "pure_wordlist_combined",
        "scanner_pool_scripted_gateway",
        "scanner_pool_all",
        "crawler",
    ):
        pop = report["populations"][pop_name]
        print(
            "\n[%s] actors=%d reqs=%d status_recorded=%d"
            % (pop_name, pop["actors"], pop["total_reqs"], pop["status_recorded_reqs"])
        )
        for key in (
            "f_seq_stop_on_success_next",
            "f_seq_stop_on_success_perm",
            "f_seq_adaptive_shape_change",
            "f_seq_branch_entropy_ratio",
            "f_seq_branch_response_entropy",
        ):
            st = pop["features"][key]
            med = "-" if st["median"] is None else "%.4f" % st["median"]
            mean = "-" if st["mean"] is None else "%.4f" % st["mean"]
            print(
                "  %-32s meas=%2d/%2d  nonzero=%2d/%2d  mean=%-7s  median=%-7s"
                % (
                    key,
                    st["measurable_actors"],
                    st["total_actors"],
                    st["nonzero_actors"],
                    st["total_actors"],
                    mean,
                    med,
                )
            )

    print("\n=== SEPARATION (AUROC) ===")
    for comp_name, comp in report["comparisons"].items():
        print("\n[%s]" % comp_name)
        for key in (
            "f_seq_stop_on_success_next",
            "f_seq_stop_on_success_perm",
            "f_seq_adaptive_shape_change",
            "f_seq_branch_entropy_ratio",
            "f_seq_branch_response_entropy",
        ):
            c = comp[key]
            ca = "-" if c["conditional_auroc"] is None else "%.4f" % c["conditional_auroc"]
            za = "-" if c["zero_filled_auroc"] is None else "%.4f" % c["zero_filled_auroc"]
            print(
                "  %-32s cond_AUROC=%-7s (n=%2d vs %2d)  full_AUROC=%-7s"
                % (key, ca, c["pos_measurable"], c["neg_measurable"], za)
            )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that data/aggregate/q2_closed_loop_eval.json matches recomputed results.",
    )
    args = parser.parse_args(argv)

    report = evaluate_corpora()
    if args.check:
        if not OUT.is_file():
            print("FAIL: missing %s" % OUT, file=sys.stderr)
            return 1
        existing = json.loads(OUT.read_text(encoding="utf-8"))
        if existing != report:
            print("FAIL: %s does not match recomputed Q2 evaluation" % OUT, file=sys.stderr)
            return 1
        print("OK: %s matches recomputed Q2 evaluation" % OUT)
        return 0

    _print_summary(report)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\nwrote %s" % OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
