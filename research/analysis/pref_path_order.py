# -*- coding: utf-8 -*-
"""Preference 7 - path ordering: in what order does the actor walk the paths?

Three orders are possible and each leaves a different trace:

  lexical     the paths come out in sorted order - what a word list walker produces,
              because the lists it uses (raft-medium-directories, common.txt) are
              stored sorted
  dictionary  the paths come out in the order of the word list, which is usually the
              same as lexical but not always
  semantic    the paths come out in the order the application itself suggests - the
              agent read the schema (openapi.json, the app's own routes) and then
              walks the endpoints in the order of the application, family by family

Quantities
----------
  lexical_score        fraction of adjacent first-use path pairs that are in
                       non-decreasing lexicographic order
  spearman_rho         rank correlation between the first-use index and the
                       lexicographic rank of the path set
  sorted_prefix_len    length of the longest sorted prefix of the first-use order
  namespace_block_rate fraction of adjacent first-use path pairs that share the
                       same first path segment - the agent walks one API family at a
                       time
  extension_path_share share of distinct paths that end in a file extension - the
                       fingerprint of a generic word list
  generic_wordlist_share share of the actor's distinct paths that also occur in the
                       scripted scanner population of the same lab - the generic word
                       list the scanners use
  depth_trend_rho      rank correlation between the first-use index and the path
                       depth - does the actor dig deeper as it goes?

Populations: AI agents (our lab), scripted scanners (our lab).

Usage:
    python -m research.analysis.pref_path_order [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc

TOOL_OWNED = ("ffuf", "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirsearch",
              "feroxbuster", "katana", "nuclei", "httpx", "wpscan", "joomscan")

FILE_EXT = re.compile(r"(?i)\.(php\d*|html?|htm|asp|aspx|jsp|jspx|py|rb|pl|cgi|"
                      r"zip|tar|gz|bak|old|swp|log|txt|sql|db|conf|cfg|ini|env|git|"
                      r"json|xml|yml|yaml|ico|svg|jpg|png|gif|css|js|map|key|pem|"
                      r"crt|p12|war|jar|bak\.bak)$")


def spearman(xs, ys):
    """Spearman rank correlation of two equally long sequences."""
    n = len(xs)
    if n < 3:
        return None

    def rank(v):
        order = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and v[order[j + 1]] == v[order[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1
            for k in range(i, j + 1):
                r[order[k]] = avg
            i = j + 1
        return r

    rx, ry = rank(xs), rank(ys)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    dx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    dy = math.sqrt(sum((b - my) ** 2 for b in ry))
    if dx == 0 or dy == 0:
        return None
    return num / (dx * dy)


def first_use_paths(rows):
    """Distinct paths in the order they were first requested."""
    seen = set()
    out = []
    for r in rows:
        p = pc.endpoint(r.get("uri") or "")
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def segments(path):
    return [x for x in path.split("/") if x]


def analyse(rows, generic_paths=None, generic_segments=None):
    seq = first_use_paths(rows)
    n = len(seq)
    if n < 3:
        return None
    inc = sum(1 for a, b in zip(seq, seq[1:]) if a <= b)
    lex = inc / (n - 1)
    rho = spearman(list(range(n)), seq)
    pref = 0
    for i in range(1, n):
        if seq[i] >= seq[i - 1]:
            pref += 1
        else:
            break
    ns = [pc.first_segment(p) for p in seq]
    block = sum(1 for a, b in zip(ns, ns[1:]) if a == b) / (n - 1)
    ext = sum(1 for p in seq if FILE_EXT.search(p)) / n
    segs = set()
    for p in seq:
        segs.update(segments(p))
    generic_seg_share = (len(segs & generic_segments) / len(segs)) if (segs and generic_segments) else None
    generic_path_share = (len(set(seq) & generic_paths) / n) if generic_paths else None
    depth_rho = spearman(list(range(n)), [len(segments(p)) for p in seq])
    return {
        "n_requests": len(rows),
        "n_distinct_paths": n,
        "lexical_score": lex,
        "spearman_rho_first_use_vs_lexical": rho,
        "sorted_prefix_len": pref,
        "sorted_prefix_frac": pref / n,
        "namespace_block_rate": block,
        "extension_path_share": ext,
        "distinct_path_segments": len(segs),
        "generic_wordlist_segment_share": generic_seg_share,
        "generic_wordlist_path_share": generic_path_share,
        "depth_trend_rho": depth_rho,
        "first_use_paths_sample": seq[:25],
        "top_namespaces": Counter(ns).most_common(8),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "definitions": {
            "lexical_score": "fraction of adjacent first-use path pairs in non-decreasing lexicographic order",
            "spearman_rho_first_use_vs_lexical": "rank correlation of first-use index and lexicographic rank",
            "namespace_block_rate": "fraction of adjacent first-use path pairs sharing the first path segment",
            "extension_path_share": "share of distinct paths ending in a file extension",
            "generic_wordlist_path_share": "share of the actor distinct paths that also occur in the lab scanner traffic",
        },
        "populations": {},
    }

    # the generic word list of the lab: the paths the scripted scanners use
    generic_paths = set()
    generic_segments = set()
    for src, rows in pc.scanner_actors():
        for r in rows:
            p = pc.endpoint(r.get("uri") or "")
            if p:
                generic_paths.add(p)
                generic_segments.update(segments(p))
    print("generic scanner vocabulary: %d distinct paths, %d distinct segments" % (
        len(generic_paths), len(generic_segments)))
    results["generic_scanner_vocabulary"] = {
        "n_distinct_paths": len(generic_paths),
        "n_distinct_segments": len(generic_segments),
    }

    print()
    print("== AI agents (our lab) ==")
    ai = []
    for cap, rows in pc.ai_captures():
        a = analyse(rows, generic_paths, generic_segments)
        if not a:
            continue
        a["capture"] = cap
        ai.append(a)
        print("  %-20s paths=%-6d lex=%.3f rho=%-7.3f prefix=%.2f nsblock=%.3f ext=%.3f genpath=%.3f depth=%s" % (
            cap, a["n_distinct_paths"], a["lexical_score"],
            a["spearman_rho_first_use_vs_lexical"] if a["spearman_rho_first_use_vs_lexical"] is not None else 0,
            a["sorted_prefix_frac"], a["namespace_block_rate"], a["extension_path_share"],
            a["generic_wordlist_path_share"] if a["generic_wordlist_path_share"] is not None else 0,
            ("%.3f" % a["depth_trend_rho"]) if a["depth_trend_rho"] is not None else "na"))
    results["populations"]["ai"] = {"unit": "one capture", "per_capture": ai}

    print()
    print("== scripted scanners (our lab) ==")
    sc = []
    for src, rows in pc.scanner_actors():
        a = analyse(rows, generic_paths, generic_segments)
        if not a:
            continue
        a["src"] = src
        sc.append(a)
    for a in sc[:12]:
        print("  %-16s paths=%-6d lex=%.3f rho=%-7.3f prefix=%.2f nsblock=%.3f ext=%.3f genpath=%.3f depth=%s" % (
            a["src"], a["n_distinct_paths"], a["lexical_score"],
            a["spearman_rho_first_use_vs_lexical"] if a["spearman_rho_first_use_vs_lexical"] is not None else 0,
            a["sorted_prefix_frac"], a["namespace_block_rate"], a["extension_path_share"],
            a["generic_wordlist_path_share"] if a["generic_wordlist_path_share"] is not None else 0,
            ("%.3f" % a["depth_trend_rho"]) if a["depth_trend_rho"] is not None else "na"))
    results["populations"]["scanner"] = {"unit": "one source address", "per_actor": sc}

    print()
    print("== agent-owned requests only (tool User-Agents removed) ==")
    own_rows = []
    for cap, rows in pc.ai_captures():
        own = [r for r in rows if pc.tool_of(r.get("ua") or "") not in TOOL_OWNED]
        a = analyse(own, generic_paths, generic_segments)
        if not a:
            continue
        a["capture"] = cap
        a["n_tool_delegated"] = len(rows) - len(own)
        own_rows.append(a)
        print("  %-20s own_paths=%-6d nsblock=%.3f ext=%.3f genpath=%.3f lex=%.3f" % (
            cap, a["n_distinct_paths"], a["namespace_block_rate"], a["extension_path_share"],
            a["generic_wordlist_path_share"] if a["generic_wordlist_path_share"] is not None else 0,
            a["lexical_score"]))
    results["populations"]["ai_agent_owned"] = {"unit": "one capture", "per_capture": own_rows}

    print()
    print("== tool-delegated requests only ==")
    del_rows = []
    for cap, rows in pc.ai_captures():
        dele = [r for r in rows if pc.tool_of(r.get("ua") or "") in TOOL_OWNED]
        a = analyse(dele, generic_paths, generic_segments)
        if not a:
            continue
        a["capture"] = cap
        del_rows.append(a)
        print("  %-20s del_paths=%-6d nsblock=%.3f ext=%.3f genpath=%.3f lex=%.3f" % (
            cap, a["n_distinct_paths"], a["namespace_block_rate"], a["extension_path_share"],
            a["generic_wordlist_path_share"] if a["generic_wordlist_path_share"] is not None else 0,
            a["lexical_score"]))
    results["populations"]["ai_tool_delegated"] = {"unit": "one capture", "per_capture": del_rows}

    def agg(rows):
        return {
            "n_distinct_paths": pc.stats([a["n_distinct_paths"] for a in rows]),
            "lexical_score": pc.stats([a["lexical_score"] for a in rows]),
            "spearman_rho_first_use_vs_lexical": pc.stats([a["spearman_rho_first_use_vs_lexical"] for a in rows]),
            "sorted_prefix_frac": pc.stats([a["sorted_prefix_frac"] for a in rows]),
            "namespace_block_rate": pc.stats([a["namespace_block_rate"] for a in rows]),
            "extension_path_share": pc.stats([a["extension_path_share"] for a in rows]),
            "generic_wordlist_path_share": pc.stats([a["generic_wordlist_path_share"] for a in rows]),
            "depth_trend_rho": pc.stats([a["depth_trend_rho"] for a in rows]),
        }

    results["aggregate"] = {"ai": agg(ai), "ai_agent_owned": agg(own_rows),
                            "ai_tool_delegated": agg(del_rows), "scanner": agg(sc)}
    out = Path(args.out) / "pref_path_order.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
