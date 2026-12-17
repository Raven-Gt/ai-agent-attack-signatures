# -*- coding: utf-8 -*-
"""Soft-actor clustering and multi-scale (short + long horizon) actor profiling.

Addresses two open questions in RESEARCH_AGENDA.md:
  * Q5 (decision unit under IP rotation): groups requests using an IP-independent soft key
    built from client stack (JA4 or UA tool class) + target endpoint family + identity domain.
  * Q9 (long-horizon signals surviving days/weeks): computes circadian uniformity entropy
    (autonomous agents run 24/7 with flat hour-of-day distributions) and cross-session
    template Jaccard consistency across bursts separated by > 600 s.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict

from .features import _ua_tool_class, safe_div, shannon
from .segment import normalize_path, path_family


def soft_actor_key(req) -> str:
    """IP-independent correlation key for actors rotating across proxy addresses."""
    stack = getattr(req, "ja4", None) or _ua_tool_class(req.ua)
    fam = path_family(normalize_path(req.uri))
    user = getattr(req, "user", "-") or "-"
    dom = user.split("@", 1)[1].lower() if "@" in user else "-"
    return f"{stack}|{fam}|{dom}"


def group_soft_actors(reqs) -> dict:
    """Group requests by soft actor key rather than source IP."""
    groups = defaultdict(list)
    for r in reqs:
        groups[soft_actor_key(r)].append(r)
    for g in groups.values():
        g.sort(key=lambda r: r.t)
    return dict(groups)


def multi_scale_profile(reqs, session_gap_s: float = 600.0) -> dict:
    """Compute multi-scale temporal and cross-session consistency features (Q9)."""
    reqs = sorted(reqs, key=lambda r: r.t)
    n = len(reqs)
    out = {
        "ms_span_hours": 0.0,
        "ms_session_count": 0.0,
        "ms_active_hours_24": 0.0,
        "ms_circadian_entropy_norm": 0.0,
        "ms_cross_session_jaccard": 0.0,
        "ms_distinct_src_ips": 0.0,
    }
    if not n:
        return out

    out["ms_distinct_src_ips"] = float(len(set(r.src for r in reqs if r.src)))
    span_s = max(0.0, reqs[-1].t - reqs[0].t)
    out["ms_span_hours"] = span_s / 3600.0

    # Circadian hour-of-day distribution (normalized by log2(24))
    hours = Counter(r.ts.hour for r in reqs if r.ts is not None)
    out["ms_active_hours_24"] = float(len(hours))
    out["ms_circadian_entropy_norm"] = safe_div(shannon(hours.values()), math.log2(24.0))

    # Split into bursts separated by session_gap_s and measure template overlap across sessions
    sessions = []
    cur = [reqs[0]]
    for i in range(1, n):
        if reqs[i].t - reqs[i - 1].t > session_gap_s:
            sessions.append(cur)
            cur = [reqs[i]]
        else:
            cur.append(reqs[i])
    sessions.append(cur)
    out["ms_session_count"] = float(len(sessions))

    if len(sessions) >= 2:
        jaccards = []
        tmpl_sets = [set(normalize_path(r.uri) for r in s) for s in sessions]
        for a, b in zip(tmpl_sets, tmpl_sets[1:]):
            union = a | b
            if union:
                jaccards.append(len(a & b) / float(len(union)))
        if jaccards:
            out["ms_cross_session_jaccard"] = sum(jaccards) / float(len(jaccards))
    return out
