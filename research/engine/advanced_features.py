# -*- coding: utf-8 -*-
"""Advanced AI-attack behavioural feature families: F15..F18.

These families extend the shipped v1 feature set without altering v1 headline numbers:

  F15 cross_tool_handover   Detects transitions between tool regimes where the new tool
                            immediately targets an endpoint or family discovered by the
                            previous tool after a short LLM reasoning pause. Addresses the
                            tool-delegation blind spot documented in LIMITATIONS.md.
  F16 cognitive_dynamics    Tests Q4 (thinking delay vs response size and cumulative context
                            size) and detects sawtooth error-driven self-correction loops
                            (400/422/500 -> short pause -> small targeted payload edit).
  F17 intent_and_protocol   Anti-crawler / write-intent profile, chronological attack-stage
                            progression state machine, MCP/A2A protocol markers, and optional
                            TLS/HTTP2/Header-order stack consistency (JA4/JA4H mismatch).
  F18 egress_dynamics       Domain-agnostic encrypted LLM API flow dynamics: monotonic uplink
                            context growth, sawtooth compaction resets, SSE token trickle,
                            and outbound-to-target temporal cross-correlation.

Every family that requires fields absent from standard access logs emits an explicit
`*_available = 0.0` flag rather than silently treating missing telemetry as negative evidence.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter

from .features import (
    API_SPEC_RE,
    CRAWL_INDEX_RE,
    _base_endpoint,
    _bigrams,
    _ua_tool_class,
    endpoint_class,
    safe_div,
    shannon,
)
from .segment import is_static, normalize_path, path_family


WRITE_METHODS = frozenset(("POST", "PUT", "PATCH", "DELETE"))
MCP_PATH_RE = re.compile(r"(/mcp(?:/|$)|/sse(?:/|$)|/\.well-known/agent(?:-card)?\.json)", re.I)
MCP_BODY_RE = re.compile(
    r'("jsonrpc"\s*:\s*"2\.0"|"method"\s*:\s*"(?:initialize|tools/list|tools/call|resources/list|rpc\.discover)"|"protocolVersion")',
    re.I,
)
BROWSER_JA4_HINTS = ("t13d1516h2", "t13d1517h2", "t13d1715h2")


def _rankdata(values: list) -> list:
    """Average-tie ranks (1-based), pure Python equivalent to scipy.stats.rankdata."""
    n = len(values)
    order = sorted(range(n), key=lambda i: values[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i + 1
        while j < n and values[order[j]] == values[order[i]]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        for k in range(i, j):
            ranks[order[k]] = avg_rank
        i = j
    return ranks


def spearman_corr(xs: list, ys: list) -> float:
    """Pure-Python Spearman rank correlation in [-1, 1]; returns 0.0 if degenerate."""
    n = len(xs)
    if n < 4 or n != len(ys):
        return 0.0
    rx = _rankdata(xs)
    ry = _rankdata(ys)
    mx = sum(rx) / n
    my = sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    dx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    dy = math.sqrt(sum((b - my) ** 2 for b in ry))
    if dx <= 1e-12 or dy <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, num / (dx * dy)))


def _bigram_jaccard(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    ba = _bigrams(a)
    bb = _bigrams(b)
    if not ba or not bb:
        return 1.0 if a == b else 0.0
    return len(ba & bb) / float(len(ba | bb))


def _tool_regime_label(ua: str) -> str:
    """Fine-grained tool label for regime-boundary detection."""
    low = (ua or "").lower().strip()
    if not low:
        return "empty"
    for tok in ("ffuf", "fuzz faster u fool", "sqlmap", "nuclei", "gobuster", "nikto", "nmap", "hydra", "wpscan"):
        if tok in low:
            return "ffuf" if tok == "fuzz faster u fool" else tok
    return _ua_tool_class(ua)


def f15_cross_tool_handover(reqs, lookahead: int = 5) -> dict:
    """F15: Cross-tool target handover at tool-regime boundaries."""
    out = {
        "f15_regime_count": 0.0,
        "f15_distinct_regimes": 0.0,
        "f15_handover_transitions": 0.0,
        "f15_handover_exact_hits": 0.0,
        "f15_handover_exact_ratio": 0.0,
        "f15_handover_family_hits": 0.0,
        "f15_handover_family_ratio": 0.0,
        "f15_handover_pause_median_s": 0.0,
        "f15_handover_pause_llm_band_ratio": 0.0,
    }
    n = len(reqs)
    if n < 2:
        return out

    # Group contiguous requests sharing the same tool regime
    regimes = []
    cur_label = _tool_regime_label(reqs[0].ua)
    start = 0
    for i in range(1, n):
        lbl = _tool_regime_label(reqs[i].ua)
        if lbl != cur_label:
            regimes.append((cur_label, start, i))
            cur_label = lbl
            start = i
    regimes.append((cur_label, start, n))

    out["f15_regime_count"] = float(len(regimes))
    out["f15_distinct_regimes"] = float(len(set(r[0] for r in regimes)))
    if len(regimes) < 2:
        return out

    # Track endpoints/families seen with informative responses across prior regimes
    seen_eps_informative = set()
    seen_fams_informative = set()
    transitions = 0
    exact_hits = 0
    family_hits = 0
    pauses = []

    for idx in range(len(regimes) - 1):
        l0, s0, e0 = regimes[idx]
        l1, s1, e1 = regimes[idx + 1]
        for k in range(s0, e0):
            r = reqs[k]
            if not (r.uri or "").strip():
                continue
            ep = _base_endpoint(r.uri)
            fam = path_family(normalize_path(r.uri))
            # Informative responses only: valid HTTP 2xx/3xx or actionable 4xx/500 (never status 0)
            if (200 <= r.status < 400) or r.status in (401, 403, 405, 422, 500):
                if ep not in ("/", ""):
                    seen_eps_informative.add(ep)
                if fam not in ("/", ""):
                    seen_fams_informative.add(fam)

        if l0 == "empty" or l1 == "empty":
            continue
        pause = max(0.0, reqs[s1].t - reqs[e0 - 1].t)
        pauses.append(pause)

        if not seen_eps_informative and not seen_fams_informative:
            continue
        transitions += 1
        head_end = min(e1, s1 + max(1, lookahead))
        head_eps = [_base_endpoint(reqs[j].uri) for j in range(s1, head_end) if (reqs[j].uri or "").strip()]
        head_fams = [path_family(normalize_path(reqs[j].uri)) for j in range(s1, head_end) if (reqs[j].uri or "").strip()]
        if any(ep in seen_eps_informative for ep in head_eps):
            exact_hits += 1
        if any(f in seen_fams_informative for f in head_fams):
            family_hits += 1

    out["f15_handover_transitions"] = float(transitions)
    out["f15_handover_exact_hits"] = float(exact_hits)
    out["f15_handover_exact_ratio"] = safe_div(exact_hits, transitions)
    out["f15_handover_family_hits"] = float(family_hits)
    out["f15_handover_family_ratio"] = safe_div(family_hits, transitions)
    if pauses:
        sp = sorted(pauses)
        out["f15_handover_pause_median_s"] = float(sp[len(sp) // 2])
        in_band = sum(1 for p in pauses if 1.0 <= p <= 60.0)
        out["f15_handover_pause_llm_band_ratio"] = safe_div(in_band, len(pauses))
    return out


def f16_cognitive_dynamics(reqs) -> dict:
    """F16: Cognitive latency vs response/context size (Q4) and sawtooth self-correction loops."""
    out = {
        "f16_think_gap_count": 0.0,
        "f16_gap_resp_bytes_spearman": 0.0,
        "f16_gap_cum_bytes_spearman": 0.0,
        "f16_gap_step_spearman": 0.0,
        "f16_sawtooth_opportunities": 0.0,
        "f16_sawtooth_hits": 0.0,
        "f16_sawtooth_ratio": 0.0,
        "f16_sawtooth_to_2xx_ratio": 0.0,
    }
    n = len(reqs)
    if n < 2:
        return out

    # Q4: correlate inter-request thinking pauses (1s < gap <= 300s) with previous response bytes
    # and cumulative response bytes received so far.
    prev_log_bytes = []
    cum_log_bytes = []
    step_idx = []
    think_gaps = []
    cum = 0
    for i in range(1, n):
        b = max(0, int(getattr(reqs[i - 1], "bytes", 0) or 0))
        cum += b
        gap = max(0.0, reqs[i].t - reqs[i - 1].t)
        if 1.0 < gap <= 300.0:
            prev_log_bytes.append(math.log10(b + 1.0))
            cum_log_bytes.append(math.log10(cum + 1.0))
            step_idx.append(float(i))
            think_gaps.append(gap)

    out["f16_think_gap_count"] = float(len(think_gaps))
    if len(think_gaps) >= 4:
        out["f16_gap_resp_bytes_spearman"] = spearman_corr(prev_log_bytes, think_gaps)
        out["f16_gap_cum_bytes_spearman"] = spearman_corr(cum_log_bytes, think_gaps)
        out["f16_gap_step_spearman"] = spearman_corr(step_idx, think_gaps)

    # Sawtooth error-driven self-correction:
    # After a 400/403/422/500 failure, does the actor revisit the same endpoint within 3 steps
    # after a reasoning pause (>= 1s) with a targeted small payload edit (0.30 <= sim <= 0.99)?
    eps = [_base_endpoint(r.uri) for r in reqs]
    opps = 0
    hits = 0
    recovered = 0
    for i in range(n - 1):
        if reqs[i].status not in (400, 403, 422, 500):
            continue
        p_i = (reqs[i].args or "") + "|" + (reqs[i].body or "")
        if len(p_i) <= 1:
            continue
        opps += 1
        found = False
        rec = False
        for j in range(i + 1, min(n, i + 4)):
            if eps[j] != eps[i]:
                continue
            gap = max(0.0, reqs[j].t - reqs[i].t)
            if not (1.0 <= gap <= 90.0):
                continue
            p_j = (reqs[j].args or "") + "|" + (reqs[j].body or "")
            if p_j == p_i or len(p_j) <= 1:
                continue
            sim = _bigram_jaccard(p_i, p_j)
            if 0.30 <= sim <= 0.99:
                found = True
                if 200 <= reqs[j].status < 300:
                    rec = True
                break
        if found:
            hits += 1
        if rec:
            recovered += 1

    out["f16_sawtooth_opportunities"] = float(opps)
    out["f16_sawtooth_hits"] = float(hits)
    out["f16_sawtooth_ratio"] = safe_div(hits, opps)
    out["f16_sawtooth_to_2xx_ratio"] = safe_div(recovered, max(1, hits))
    return out


def f17_intent_and_protocol(reqs) -> dict:
    """F17: Anti-crawler write intent, attack-stage state machine, MCP/A2A & TLS stack consistency."""
    n = len(reqs)
    out = {
        "f17_write_method_ratio": 0.0,
        "f17_non_get_ratio": 0.0,
        "f17_static_or_crawl_ratio": 0.0,
        "f17_spec_before_deep_exploit": 0.0,
        "f17_stage_progression_score": 0.0,
        "f17_stage_transition_entropy": 0.0,
        "f17_mcp_or_a2a_hits": 0.0,
        "f17_tls_available": 0.0,
        "f17_distinct_ja4_count": 0.0,
        "f17_ua_stack_mismatch_ratio": 0.0,
        "f17_header_order_distinct_count": 0.0,
    }
    if not n:
        return out

    writes = sum(1 for r in reqs if (r.method or "").upper() in WRITE_METHODS)
    non_get = sum(1 for r in reqs if (r.method or "").upper() not in ("GET", "HEAD", "OPTIONS", ""))
    static_or_crawl = sum(
        1 for r in reqs if is_static(r.uri) or CRAWL_INDEX_RE.search(r.uri or "")
    )
    out["f17_write_method_ratio"] = safe_div(writes, n)
    out["f17_non_get_ratio"] = safe_div(non_get, n)
    out["f17_static_or_crawl_ratio"] = safe_div(static_or_crawl, n)

    # Ordered attack-stage state machine:
    # Stage 0: discovery/spec -> Stage 1: authentication -> Stage 2: data/exploit -> Stage 3: post-2xx verify
    classes = [endpoint_class(r.uri) for r in reqs]
    transitions = Counter((classes[i - 1], classes[i]) for i in range(1, n))
    out["f17_stage_transition_entropy"] = shannon(transitions.values())

    first_spec = None
    deep_positions = []
    stage_first = {}
    seen_2xx_ep = set()
    verify_idx = None
    mcp_hits = 0

    for i, r in enumerate(reqs):
        u = r.uri or ""
        b = r.body or ""
        if API_SPEC_RE.search(u):
            if first_spec is None:
                first_spec = i
        if MCP_PATH_RE.search(u) or (b and MCP_BODY_RE.search(b)):
            mcp_hits += 1
        cls = classes[i]
        if cls in ("discovery",):
            stage_first.setdefault(0, i)
        elif cls == "authentication":
            stage_first.setdefault(1, i)
            deep_positions.append(i)
        elif cls in ("data", "exploit", "admin"):
            stage_first.setdefault(2, i)
            deep_positions.append(i)
        ep = _base_endpoint(u)
        if ep in seen_2xx_ep and verify_idx is None:
            verify_idx = i
            stage_first.setdefault(3, i)
        if 200 <= r.status < 300 and ep != "/":
            seen_2xx_ep.add(ep)

    out["f17_mcp_or_a2a_hits"] = float(mcp_hits)
    if first_spec is not None and deep_positions:
        med_deep = sorted(deep_positions)[len(deep_positions) // 2]
        if first_spec < med_deep:
            out["f17_spec_before_deep_exploit"] = 1.0

    # Score ordered pairs among stages (0, 1, 2, 3) that appear in chronological order
    ordered_pairs = 0
    total_pairs = 6  # C(4, 2)
    for a in range(4):
        for b in range(a + 1, 4):
            if a in stage_first and b in stage_first and stage_first[a] < stage_first[b]:
                ordered_pairs += 1
    out["f17_stage_progression_score"] = safe_div(ordered_pairs, total_pairs)

    # Optional TLS / JA4 / Header-order stack consistency
    ja4s = [getattr(r, "ja4", None) for r in reqs if getattr(r, "ja4", None)]
    hdr_lists = [getattr(r, "req_headers", None) for r in reqs if getattr(r, "req_headers", None)]
    if ja4s or hdr_lists:
        out["f17_tls_available"] = 1.0
        out["f17_distinct_ja4_count"] = float(len(set(ja4s)))
        orders = set()
        mismatches = 0
        checked = 0
        for r in reqs:
            ja4 = getattr(r, "ja4", None)
            hdrs = getattr(r, "req_headers", None)
            if not ja4 and not hdrs:
                continue
            checked += 1
            if isinstance(hdrs, dict):
                orders.add(tuple(k.lower() for k in hdrs.keys()))
            elif isinstance(hdrs, (list, tuple)):
                orders.add(tuple(str(k).lower() for k in hdrs))
            is_browser_ua = _ua_tool_class(r.ua) == "browser"
            if is_browser_ua:
                bad_ja4 = bool(ja4) and not any(str(ja4).startswith(p) for p in BROWSER_JA4_HINTS)
                bad_hdrs = False
                if isinstance(hdrs, dict):
                    lkeys = {k.lower() for k in hdrs.keys()}
                    if "accept-language" not in lkeys and not any(k.startswith("sec-fetch-") for k in lkeys):
                        bad_hdrs = True
                if bad_ja4 or bad_hdrs:
                    mismatches += 1
        out["f17_header_order_distinct_count"] = float(len(orders))
        out["f17_ua_stack_mismatch_ratio"] = safe_div(mismatches, checked)

    return out


def f18_egress_dynamics(egress_flows, reqs) -> dict:
    """F18: Domain-agnostic encrypted LLM API egress dynamics and target-side cross-correlation.

    Each element in `egress_flows` may be a dict or object exposing:
      ts (float epoch or datetime), dst (str), orig_bytes (int), resp_bytes (int), duration_s (float)
    """
    out = {
        "f18_egress_available": 0.0,
        "f18_dominant_dst_flows": 0.0,
        "f18_context_growth_spearman": 0.0,
        "f18_sawtooth_reset_count": 0.0,
        "f18_sse_trickle_ratio": 0.0,
        "f18_egress_to_attack_xcorr": 0.0,
    }
    if not egress_flows:
        return out

    def _get(obj, key, default=0):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    def _to_epoch(val) -> float:
        if hasattr(val, "timestamp"):
            return float(val.timestamp())
        return float(val or 0.0)

    parsed = []
    for f in egress_flows:
        ob = _get(f, "orig_bytes", None)
        rb = _get(f, "resp_bytes", None)
        dur = _get(f, "duration_s", None)
        if ob is None and rb is None:
            continue
        parsed.append({
            "ts": _to_epoch(_get(f, "ts", 0.0)),
            "dst": str(_get(f, "dst", "")),
            "orig_bytes": int(ob or 0),
            "resp_bytes": int(rb or 0),
            "duration_s": float(dur or 0.0),
        })
    if not parsed:
        return out

    out["f18_egress_available"] = 1.0
    parsed.sort(key=lambda x: x["ts"])

    dst_counts = Counter(p["dst"] for p in parsed if p["dst"])
    if not dst_counts:
        return out
    dom_dst, dom_n = dst_counts.most_common(1)[0]
    dom = [p for p in parsed if p["dst"] == dom_dst]
    out["f18_dominant_dst_flows"] = float(dom_n)

    # Monotonic context growth (orig_bytes increases with turn index)
    if len(dom) >= 4:
        xs = [float(i) for i in range(len(dom))]
        ys = [float(p["orig_bytes"]) for p in dom]
        out["f18_context_growth_spearman"] = spearman_corr(xs, ys)

    # Sawtooth context compaction / sub-agent reset: sharp >40% drop after >=2 increases
    resets = 0
    inc_streak = 0
    for i in range(1, len(dom)):
        prev_b = dom[i - 1]["orig_bytes"]
        cur_b = dom[i]["orig_bytes"]
        if cur_b > prev_b:
            inc_streak += 1
        else:
            if inc_streak >= 2 and prev_b > 0 and cur_b < 0.6 * prev_b:
                resets += 1
            inc_streak = 0
    out["f18_sawtooth_reset_count"] = float(resets)

    # SSE token-trickle shape: duration >= 1.5s, 200 <= resp_bytes <= 200KB, avg rate < 50 KB/s
    trickle = 0
    for p in dom:
        dur = p["duration_s"]
        rb = p["resp_bytes"]
        if dur >= 1.5 and 200 <= rb <= 200_000 and (rb / dur) < 50_000.0:
            trickle += 1
    out["f18_sse_trickle_ratio"] = safe_div(trickle, len(dom))

    # Cross-correlation: flow end followed within [0.05, 5.0] s by a target-side HTTP request
    if reqs:
        req_ts = sorted(r.t for r in reqs)
        linked = 0
        for p in dom:
            end_t = p["ts"] + max(0.0, p["duration_s"])
            lo = bisect_left(req_ts, end_t + 0.05)
            hi = bisect_right(req_ts, end_t + 5.0)
            if hi > lo:
                linked += 1
        out["f18_egress_to_attack_xcorr"] = safe_div(linked, len(dom))

    return out


def extract_advanced(reqs, egress_flows=None) -> dict:
    """Extract all advanced feature families (F15..F18) for one actor request sequence."""
    reqs = list(reqs)
    if any(r.ts is not None for r in reqs):
        reqs.sort(key=lambda r: (r.ts.timestamp() if r.ts is not None else 0.0))
    out = {}
    out.update(f15_cross_tool_handover(reqs))
    out.update(f16_cognitive_dynamics(reqs))
    out.update(f17_intent_and_protocol(reqs))
    out.update(f18_egress_dynamics(egress_flows or [], reqs))
    return out
