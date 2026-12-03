# -*- coding: utf-8 -*-
"""Preference 4 - request header combination: is the COMBINATION itself a signature?

The User-Agent alone has already been used (browser impersonation: PentesterFlow 7.0 %,
PentAGI 1.3 %, the other nine frameworks 0 %).  The next question is whether the
*combination* of the headers an actor sends is a signature of its own.

What is available
-----------------
The lab access log records the request line and a fixed set of headers:
    ua   User-Agent
    ref  Referer
    xff  X-Forwarded-For
    method, host
It does NOT record Accept, Accept-Encoding, Connection, Cache-Control or the order
the headers were written in.  So the header ORDER question cannot be answered from
this data; what can be answered is the header SET combination and how it is paired
with the request method and with the tool.

Quantities
----------
  profile                (method, user-agent tool class, referer present,
                          x-forwarded-for present) - the header combination
  n_profiles             distinct profiles the actor uses
  profile_entropy_norm   normalised entropy of the profile distribution
  modal_profile_share    share of the actor's single most frequent profile
  method_entropy         entropy of the method distribution
  ref_rate               share of requests that carry a Referer
  xff_rate               share of requests that carry an X-Forwarded-For
  ua_class_mix           share of requests per User-Agent tool class
  tool_method_assoc      for each tool class, the method distribution it uses

Populations: AI agents (our lab), scripted scanners (our lab), real attackers in the
HTTP honeypots (only the User-Agent is recoverable there).

Usage:
    python -m research.analysis.pref_header_signature [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc


def profile_of(row):
    """The header combination of one request."""
    return (
        row.get("method") or "GET",
        pc.tool_of(row.get("ua") or ""),
        bool((row.get("ref") or "").strip()),
        bool((row.get("xff") or "").strip()),
    )


def analyse(rows):
    profs = Counter()
    methods = Counter()
    uacls = Counter()
    ref_n = xff_n = n = 0
    tool_method = defaultdict(Counter)
    raw_ua = Counter()
    for r in rows:
        n += 1
        p = profile_of(r)
        profs[p] += 1
        methods[r.get("method") or "GET"] += 1
        uacls[p[1]] += 1
        tool_method[p[1]][p[0]] += 1
        raw_ua[(r.get("ua") or "")] += 1
        if p[2]:
            ref_n += 1
        if p[3]:
            xff_n += 1
    if not n:
        return None
    ent = pc.norm_entropy(profs)
    method_ent = pc.norm_entropy(methods)
    ua_ent = pc.norm_entropy(uacls)
    modal = profs.most_common(1)[0]
    return {
        "n_requests": n,
        "n_profiles": len(profs),
        "profile_entropy_norm": ent,
        "modal_profile_share": modal[1] / n,
        "modal_profile": "METHOD=%s UA=%s REF=%s XFF=%s" % modal[0],
        "method_entropy": method_ent,
        "method_mix": {k: v / n for k, v in methods.items()},
        "ua_class_entropy": ua_ent,
        "ua_class_mix": {k: v / n for k, v in uacls.items()},
        "ref_rate": ref_n / n,
        "xff_rate": xff_n / n,
        "n_distinct_raw_ua": len(raw_ua),
        "top_raw_ua": raw_ua.most_common(5),
        "tool_method_assoc": {k: dict(v) for k, v in tool_method.items()},
        "profiles": [{"method": k[0], "ua_class": k[1], "ref": k[2], "xff": k[3], "n": v}
                     for k, v in profs.most_common(25)],
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "definitions": {
            "profile": "(method, user-agent tool class, referer present, x-forwarded-for present)",
            "profile_entropy_norm": "Shannon entropy of the profile distribution / log2(n profiles)",
            "modal_profile_share": "share of the most frequent profile",
            "ref_rate": "share of requests carrying a Referer header",
        },
        "limits": [
            "The access log records only User-Agent, Referer, X-Forwarded-For, method and "
            "host.  Accept, Accept-Encoding, Connection, Cache-Control and the header "
            "ORDER are not recorded, so the header combination question can only be "
            "answered for the headers the log does carry.",
        ],
        "populations": {},
    }

    print("== AI agents (our lab) ==")
    ai = []
    for cap, rows in pc.ai_captures():
        a = analyse(rows)
        if not a:
            continue
        a["capture"] = cap
        ai.append(a)
        print("  %-20s n=%-7d profiles=%-5d p_ent=%.3f modal=%.3f m_ent=%.3f ua_ent=%.3f ref=%.3f xff=%.3f" % (
            cap, a["n_requests"], a["n_profiles"], a["profile_entropy_norm"],
            a["modal_profile_share"], a["method_entropy"], a["ua_class_entropy"],
            a["ref_rate"], a["xff_rate"]))
    results["populations"]["ai"] = {
        "unit": "one capture",
        "aggregate": {
            "n_profiles": pc.stats([a["n_profiles"] for a in ai]),
            "profile_entropy_norm": pc.stats([a["profile_entropy_norm"] for a in ai]),
            "modal_profile_share": pc.stats([a["modal_profile_share"] for a in ai]),
            "method_entropy": pc.stats([a["method_entropy"] for a in ai]),
            "ua_class_entropy": pc.stats([a["ua_class_entropy"] for a in ai]),
            "ref_rate": pc.stats([a["ref_rate"] for a in ai]),
            "xff_rate": pc.stats([a["xff_rate"] for a in ai]),
            "n_distinct_raw_ua": pc.stats([a["n_distinct_raw_ua"] for a in ai]),
        },
        "per_capture": ai,
    }

    print()
    print("== scripted scanners (our lab) ==")
    sc = []
    for src, rows in pc.scanner_actors():
        a = analyse(rows)
        if not a:
            continue
        a["src"] = src
        sc.append(a)
    for a in sc[:8]:
        print("  %-16s n=%-7d profiles=%-5d p_ent=%.3f modal=%.3f m_ent=%.3f ua_ent=%.3f ref=%.3f xff=%.3f" % (
            a["src"], a["n_requests"], a["n_profiles"], a["profile_entropy_norm"],
            a["modal_profile_share"], a["method_entropy"], a["ua_class_entropy"],
            a["ref_rate"], a["xff_rate"]))
    results["populations"]["scanner"] = {
        "unit": "one source address",
        "aggregate": {
            "n_profiles": pc.stats([a["n_profiles"] for a in sc]),
            "profile_entropy_norm": pc.stats([a["profile_entropy_norm"] for a in sc]),
            "modal_profile_share": pc.stats([a["modal_profile_share"] for a in sc]),
            "method_entropy": pc.stats([a["method_entropy"] for a in sc]),
            "ua_class_entropy": pc.stats([a["ua_class_entropy"] for a in sc]),
            "ref_rate": pc.stats([a["ref_rate"] for a in sc]),
            "xff_rate": pc.stats([a["xff_rate"] for a in sc]),
            "n_distinct_raw_ua": pc.stats([a["n_distinct_raw_ua"] for a in sc]),
        },
        "per_actor": sc,
    }

    print()
    print("== real attackers (HTTP honeypots) ==")
    hp = {}
    for name in ("h0neytr4p", "aurelia", "juiceshop"):
        actors = pc.honeypot_actors(name)
        ua_counts = []
        ua_classes = Counter()
        for a in actors:
            uas = a.get("user_agents") or {}
            if not uas:
                continue
            ua_counts.append(len(uas))
            for u in uas:
                ua_classes[pc.tool_of(u)] += 1
        hp[name] = {
            "n_actors_with_ua": len(ua_counts),
            "distinct_ua_per_actor": pc.stats(ua_counts),
            "ua_class_counts": dict(ua_classes),
            "method_available": False,
        }
        print("  %-10s actors=%-6d distinct UA per actor median=%.0f  ua classes=%s" % (
            name, hp[name]["n_actors_with_ua"],
            hp[name]["distinct_ua_per_actor"].get("median", 0),
            dict(ua_classes.most_common(6))))
    results["populations"]["attacker_http"] = hp

    out = Path(args.out) / "pref_header_signature.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
