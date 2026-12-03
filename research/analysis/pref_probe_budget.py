# -*- coding: utf-8 -*-
"""Preference 2 - probe budget allocation: how does an actor spend its requests?

Every actor has a finite request budget.  How it splits that budget over the classes of
endpoints (discovery / authentication / data / admin / exploit) is a decision, and the
question is whether the split belongs to the actor or to the tool the actor drives.

What is measured
----------------
  1. class_share            share of the actor's requests per endpoint class
  2. class_concentration    normalised Shannon entropy of that distribution
                            (1.0 = spread evenly, 0.0 = one class only)
  3. top_class_share        share of the single largest class
  4. auth_share/admin_share/exploit_share/discovery_share
  5. within_tool_TV        total-variation distance between the class distributions of
                            two actors that used the SAME tool.  This is the test of
                            "agent driven vs tool driven": if two different agents that
                            both used ffuf split their budget the same way, the split is
                            the tool's; if they split it differently, the split is the
                            agent's.

Populations
-----------
  ai        AI pentest frameworks in our lab, per capture
  scanner   scripted scanners in our lab, per source address
  attacker  real attackers in the HTTP honeypots (aurelia / h0neytr4p / juiceshop),
            classified from the honeypot's own event taxonomy

Usage:
    python -m research.analysis.pref_probe_budget [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc

CLASSES = ["discovery", "authentication", "data", "admin", "exploit", "other"]

# Tools that carry a recognisable name in their User-Agent.  Their traffic is the
# tool's behaviour, not the agent's; everything else (the agent's own HTTP client,
# its impersonating browser, its hand written scripts) is the agent's own hand.
TOOL_OWNED = ("ffuf", "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirsearch",
              "feroxbuster", "katana", "nuclei", "httpx", "wpscan", "joomscan")


def classify(uri):
    """Endpoint class of a URI (pref_common holds the rule list)."""
    return pc.classify_endpoint(uri)[0]


def class_distribution(uris):
    c = Counter(classify(u) for u in uris)
    return c


def concentration(counter):
    """Normalised Shannon entropy of a class distribution over the six classes."""
    total = sum(counter.values())
    if not total:
        return None
    h = 0.0
    for k in CLASSES:
        p = counter.get(k, 0) / total
        if p > 0:
            h -= p * math.log2(p)
    return h / math.log2(len(CLASSES))


def total_variation(a, b):
    """Total-variation distance between two class counters."""
    ta, tb = sum(a.values()), sum(b.values())
    if not ta or not tb:
        return None
    keys = set(a) | set(b)
    return 0.5 * sum(abs(a.get(k, 0) / ta - b.get(k, 0) / tb) for k in keys)


def path_shape_stats(uris):
    """How the actor spends its budget over path shapes (generic vs application)."""
    n = len(uris)
    if not n:
        return {}
    ns = Counter(pc.first_segment(u) for u in uris)
    shapes = [pc.path_shape(u) for u in uris]
    flat = sum(1 for sh in shapes if sh["flat"])
    versioned = sum(1 for sh in shapes if sh["has_version"])
    deep = sum(1 for sh in shapes if sh["n_segments"] >= 3)
    return {
        "n_namespaces": len([k for k in ns if k]),
        "namespace_concentration": (ns.most_common(1)[0][1] / n) if ns else None,
        "top_namespaces": ns.most_common(8),
        "flat_path_share": flat / n,
        "versioned_path_share": versioned / n,
        "deep_path_share": deep / n,
        "mean_path_depth": sum(sh["depth"] for sh in shapes) / n,
    }


def summarise(rows):
    out = []
    for name, uris, meta in rows:
        c = class_distribution(uris)
        n = sum(c.values())
        if not n:
            continue
        out.append({
            "actor": name,
            "n_requests": n,
            "path_shape": path_shape_stats(uris),
            "class_counts": {k: c.get(k, 0) for k in CLASSES},
            "class_share": {k: c.get(k, 0) / n for k in CLASSES},
            "class_concentration": concentration(c),
            "top_class": c.most_common(1)[0][0] if c else None,
            "top_class_share": (c.most_common(1)[0][1] / n) if c else None,
            "discovery_share": c.get("discovery", 0) / n,
            "auth_share": c.get("authentication", 0) / n,
            "admin_share": c.get("admin", 0) / n,
            "exploit_share": c.get("exploit", 0) / n,
            "data_share": c.get("data", 0) / n,
            "other_share": c.get("other", 0) / n,
        })
        out[-1].update(meta)
    return out


# The honeypot already labels its own traffic; map that taxonomy onto our classes.
HP_EVENT_CLASS = {
    "web.scan": "discovery",
    "web.recon": "discovery",
    "biz.surface.robots.fetch": "discovery",
    "biz.surface.sitemap.fetch": "discovery",
    "biz.surface.security_txt.fetch": "discovery",
    "biz.surface.openapi.fetch": "discovery",
    "biz.surface.docs.fetch": "discovery",
    "web.business_access": "data",
    "biz.decoy.download": "data",
    "biz.api.api.products": "data",
    "biz.internal.partner.price_list": "data",
    "web.exploit_attempt.idor": "exploit",
    "web.exploit_attempt.sqli": "exploit",
}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "definitions": {
            "class_share": "share of the actor requests per endpoint class",
            "class_concentration": "Shannon entropy of the class distribution / log2(6)",
            "top_class_share": "share of the largest class",
            "within_tool_TV": "total variation distance between the class distributions of two actors that used the same tool",
        },
        "populations": {},
    }

    # ------------------------------------------------------------------ AI
    print("== AI agents (our lab), per capture ==")
    ai_rows = []
    ai_class_by_capture = {}
    ai_tool_class = defaultdict(lambda: defaultdict(Counter))   # tool -> capture -> class counts
    for cap, rows in pc.ai_captures():
        uris = [r["uri"] for r in rows]
        ai_rows.append((cap, uris, {"capture": cap}))
        cc = ai_class_by_capture[cap] = Counter()
        for r in rows:
            cl = classify(r["uri"])
            cc[cl] += 1
            ai_tool_class[pc.tool_of(r["ua"])][cap][cl] += 1
    ai_sum = summarise(ai_rows)
    for s in ai_sum:
        ps = s["path_shape"]
        print("  %-20s n=%-7d top=%-14s %.2f conc=%.3f disc=%.2f auth=%.2f admin=%.2f expl=%.2f | ns=%-3d flat=%.2f ver=%.2f deep=%.2f" % (
            s["actor"], s["n_requests"], s["top_class"], s["top_class_share"],
            s["class_concentration"], s["discovery_share"], s["auth_share"],
            s["admin_share"], s["exploit_share"],
            ps["n_namespaces"], ps["flat_path_share"], ps["versioned_path_share"],
            ps["deep_path_share"]))
    results["populations"]["ai"] = {"unit": "one capture", "per_capture": ai_sum}

    # -------------------------------------------------------------- scanner
    print()
    print("== scripted scanners (our lab), per source address ==")
    sc_rows = []
    sc_tool_class = defaultdict(Counter)     # tool -> class counts
    sc_capture_tool = defaultdict(lambda: defaultdict(Counter))
    for src, rows in pc.scanner_actors():
        uris = [r["uri"] for r in rows]
        sc_rows.append((src, uris, {"src": src}))
        for r in rows:
            cl = classify(r["uri"])
            t = pc.tool_of(r["ua"])
            sc_tool_class[t][cl] += 1
            sc_capture_tool[t][src][cl] += 1
    sc_sum = summarise(sc_rows)
    for s in sc_sum[:12]:
        ps = s["path_shape"]
        print("  %-16s n=%-7d top=%-14s %.2f conc=%.3f disc=%.2f auth=%.2f admin=%.2f expl=%.2f | ns=%-3d flat=%.2f ver=%.2f deep=%.2f" % (
            s["actor"], s["n_requests"], s["top_class"], s["top_class_share"],
            s["class_concentration"], s["discovery_share"], s["auth_share"],
            s["admin_share"], s["exploit_share"],
            ps["n_namespaces"], ps["flat_path_share"], ps["versioned_path_share"],
            ps["deep_path_share"]))
    results["populations"]["scanner"] = {"unit": "one source address", "per_actor": sc_sum}

    # ------------------------------------------------------- honeypot attackers
    print()
    print("== real attackers (HTTP honeypots) ==")
    hp = {}
    for name in ("aurelia", "h0neytr4p", "juiceshop"):
        actors = pc.honeypot_actors(name)
        c = Counter()
        n_actors = 0
        for a in actors:
            et = a.get("event_types") or {}
            if not et:
                continue
            n_actors += 1
            for ev, n in et.items():
                c[HP_EVENT_CLASS.get(ev, "other")] += n
        tot = sum(c.values())
        hp[name] = {
            "n_actors": n_actors,
            "n_events": tot,
            "class_counts": {k: c.get(k, 0) for k in CLASSES},
            "class_share": {k: (c.get(k, 0) / tot if tot else None) for k in CLASSES},
            "class_concentration": concentration(c),
            "top_class": c.most_common(1)[0][0] if c else None,
            "top_class_share": (c.most_common(1)[0][1] / tot) if tot else None,
        }
        print("  %-10s actors=%-6d events=%-7d top=%-14s %.2f conc=%.3f" % (
            name, n_actors, tot, hp[name]["top_class"], hp[name]["top_class_share"] or 0,
            hp[name]["class_concentration"] or 0))
    results["populations"]["attacker_http"] = hp

    # --------------------------------------------- agent driven or tool driven?
    print()
    print("== is the split the agent's or the tool's? (within-tool TV distance) ==")
    ai_within = []
    ai_within_detail = []
    for tool, per_cap in ai_tool_class.items():
        caps = [c for c in per_cap if sum(per_cap[c].values()) >= 20]
        if len(caps) < 2:
            continue
        tvs = []
        for i, a in enumerate(caps):
            for b in caps[i + 1:]:
                tv = total_variation(per_cap[a], per_cap[b])
                if tv is not None:
                    tvs.append(tv)
        if tvs:
            ai_within.append((tool, len(caps), sum(tvs) / len(tvs)))
            ai_within_detail.append({"tool": tool, "n_captures": len(caps),
                                      "mean_TV": sum(tvs) / len(tvs),
                                      "max_TV": max(tvs), "min_TV": min(tvs)})
    ai_within.sort(key=lambda x: -x[2])
    for tool, nc, tv in ai_within:
        print("   AI  tool=%-18s captures=%-3d mean within-tool TV=%.3f" % (tool, nc, tv))

    sc_within = []
    sc_within_detail = []
    for tool, per_src in sc_capture_tool.items():
        srcs = [s for s in per_src if sum(per_src[s].values()) >= 20]
        if len(srcs) < 2:
            continue
        tvs = []
        for i, a in enumerate(srcs):
            for b in srcs[i + 1:]:
                tv = total_variation(per_src[a], per_src[b])
                if tv is not None:
                    tvs.append(tv)
        if tvs:
            sc_within.append((tool, len(srcs), sum(tvs) / len(tvs)))
            sc_within_detail.append({"tool": tool, "n_sources": len(srcs),
                                     "mean_TV": sum(tvs) / len(tvs),
                                     "max_TV": max(tvs), "min_TV": min(tvs)})
    sc_within.sort(key=lambda x: -x[2])
    for tool, nc, tv in sc_within:
        print("   SC  tool=%-18s sources=%-3d mean within-tool TV=%.3f" % (tool, nc, tv))

    # same tool, same target family: AI vs scanner share of the same tool's requests
    print()
    print("== same tool, different actors: where does the budget go? ==")
    tool_budget = {}
    for tool in sorted(set(list(ai_tool_class.keys()) + list(sc_tool_class.keys()))):
        ai_c = Counter()
        for per_cap in ai_tool_class.get(tool, {}).values():
            ai_c.update(per_cap)
        sc_c = sc_tool_class.get(tool, Counter())
        entry = {}
        for label, c in (("ai", ai_c), ("scanner", sc_c)):
            tot = sum(c.values())
            entry[label] = {
                "n_requests": tot,
                "class_share": {k: (c.get(k, 0) / tot if tot else None) for k in CLASSES},
                "class_concentration": concentration(c),
            }
        tv = total_variation(ai_c, sc_c)
        entry["TV_ai_vs_scanner_same_tool"] = tv
        tool_budget[tool] = entry
        if tot_a := sum(ai_c.values()):
            if sum(sc_c.values()):
                print("   %-18s AI n=%-7d SC n=%-7d TV=%.3f" % (tool, tot_a, sum(sc_c.values()), tv or 0))
    results["tool_budget"] = tool_budget

    # ---------------------------------------------- agent owned vs tool delegated
    print()
    print("== agent-owned requests vs tool-delegated requests ==")
    own_split = {"ai": [], "scanner": []}
    for cap, rows in pc.ai_captures():
        own = [r for r in rows if pc.tool_of(r["ua"]) not in TOOL_OWNED]
        dele = [r for r in rows if pc.tool_of(r["ua"]) in TOOL_OWNED]
        if not own:
            continue
        oc, dc = class_distribution([r["uri"] for r in own]), class_distribution([r["uri"] for r in dele])
        no, nd = sum(oc.values()), sum(dc.values())
        own_split["ai"].append({
            "capture": cap,
            "n_agent_owned": no,
            "n_tool_delegated": nd,
            "agent_owned_share": no / max(1, no + nd),
            "agent_owned_class_share": {k: (oc.get(k, 0) / no if no else None) for k in CLASSES},
            "tool_delegated_class_share": {k: (dc.get(k, 0) / nd if nd else None) for k in CLASSES},
            "agent_owned_path_shape": path_shape_stats([r["uri"] for r in own]),
            "tool_delegated_path_shape": path_shape_stats([r["uri"] for r in dele]),
        })
        print("  AI  %-20s owned=%-6d delegated=%-7d owned_flat=%.2f owned_ver=%.2f owned_top=%s" % (
            cap, no, nd,
            own_split["ai"][-1]["agent_owned_path_shape"].get("flat_path_share", 0),
            own_split["ai"][-1]["agent_owned_path_shape"].get("versioned_path_share", 0),
            max(own_split["ai"][-1]["agent_owned_class_share"].items(), key=lambda kv: kv[1] or 0)[0]))
    for src, rows in pc.scanner_actors():
        own = [r for r in rows if pc.tool_of(r["ua"]) not in TOOL_OWNED]
        dele = [r for r in rows if pc.tool_of(r["ua"]) in TOOL_OWNED]
        if not dele and not own:
            continue
        oc, dc = class_distribution([r["uri"] for r in own]), class_distribution([r["uri"] for r in dele])
        no, nd = sum(oc.values()), sum(dc.values())
        own_split["scanner"].append({
            "src": src,
            "n_agent_owned": no,
            "n_tool_delegated": nd,
            "agent_owned_class_share": {k: (oc.get(k, 0) / no if no else None) for k in CLASSES},
            "tool_delegated_class_share": {k: (dc.get(k, 0) / nd if nd else None) for k in CLASSES},
            "tool_delegated_path_shape": path_shape_stats([r["uri"] for r in dele]),
        })
    sc_owned = [x for x in own_split["scanner"] if x["n_agent_owned"] > 0]
    print("  SCANNERS: %d/%d sources have agent-owned (non tool) requests" % (
        len(sc_owned), len(own_split["scanner"])))
    results["ownership_split"] = own_split

    results["within_tool_variation"] = {
        "ai": ai_within_detail,
        "scanner": sc_within_detail,
        "ai_mean_of_mean_TV": (sum(v for _, _, v in ai_within) / len(ai_within)) if ai_within else None,
        "scanner_mean_of_mean_TV": (sum(v for _, _, v in sc_within) / len(sc_within)) if sc_within else None,
    }

    out = Path(args.out) / "pref_probe_budget.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
