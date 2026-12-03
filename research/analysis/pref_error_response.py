# -*- coding: utf-8 -*-
"""Preference 8 - preference for error responses: which status makes the actor change?

An actor that treats every error the same way is running a script.  An actor that
reacts differently to 401 than to 404 than to 500 is deciding.  The measurement is the
transition table of the request stream: after a request that returned status S, what
does the actor do next?

Quantities, per status code S
-----------------------------
  n                     number of responses with status S
  switch_endpoint_rate  share of the next requests that go to a DIFFERENT endpoint
  retry_same_rate       share of the next requests that hit the SAME endpoint again
  vary_argument_rate    share of the next requests that hit the same endpoint with a
                        different query string or body - the agent changed the
                        hypothesis, not the target
  switch_tool_rate      share of the next requests that come from a different tool
  switch_method_rate    share of the next requests that use a different HTTP method
  abort_rate            share of the responses with status S that are the last request
                        of the actor - the actor gave up

Populations: AI agents (our lab), scripted scanners (our lab).

The honeypot actor files carry the request URI list but no per-request status and no
per-request timestamp, so the error reaction of the real attackers cannot be measured
with the data at hand; the honeypot's own event taxonomy (web.scan, web.recon,
web.exploit_attempt.*) is a coarse substitute and is reported separately.

Usage:
    python -m research.analysis.pref_error_response [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc

FOCUS = (400, 401, 403, 404, 405, 409, 422, 429, 500, 502, 503)

# Tools that carry a recognisable name in their User-Agent.  Their traffic is the
# tool's behaviour; everything else is the agent's own hand.
TOOL_OWNED = ("ffuf", "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirsearch",
              "feroxbuster", "katana", "nuclei", "httpx", "wpscan", "joomscan")


def transitions(rows):
    """Transition table of the request stream, per response status."""
    agg = defaultdict(lambda: {
        "n": 0, "switch_ep": 0, "same_ep": 0, "vary_arg": 0, "switch_tool": 0,
        "switch_method": 0, "abort": 0, "next_n": 0,
    })
    for i, r in enumerate(rows):
        try:
            st = int(r.get("status") or 0)
        except Exception:
            st = 0
        a = agg[st]
        a["n"] += 1
        if i + 1 >= len(rows):
            a["abort"] += 1
            continue
        nx = rows[i + 1]
        a["next_n"] += 1
        ep, ep2 = pc.base_endpoint(r.get("uri") or ""), pc.base_endpoint(nx.get("uri") or "")
        if ep2 == ep:
            a["same_ep"] += 1
            key = (r.get("args") or "") + "|" + (r.get("body") or "")
            key2 = (nx.get("args") or "") + "|" + (nx.get("body") or "")
            if key2 != key:
                a["vary_arg"] += 1
        else:
            a["switch_ep"] += 1
        if pc.tool_of(nx.get("ua") or "") != pc.tool_of(r.get("ua") or ""):
            a["switch_tool"] += 1
        if (nx.get("method") or "") != (r.get("method") or ""):
            a["switch_method"] += 1
    out = {}
    for st, a in agg.items():
        nn = a["next_n"] or 1
        out[str(st)] = {
            "n": a["n"],
            "next_n": a["next_n"],
            "switch_endpoint_rate": a["switch_ep"] / nn,
            "retry_same_rate": a["same_ep"] / nn,
            "vary_argument_rate": a["vary_arg"] / nn,
            "switch_tool_rate": a["switch_tool"] / nn,
            "switch_method_rate": a["switch_method"] / nn,
            "abort_rate": a["abort"] / a["n"] if a["n"] else None,
        }
    return out


def summarise(tbl, focus=FOCUS):
    """Pooled transition table over a set of actors."""
    agg = {}
    keys = set(focus)
    for t in tbl:
        keys |= set(int(k) for k in t if str(k).isdigit())
    for st in keys:
        rows = [t[str(st)] for t in tbl if str(st) in t]
        n = sum(r["n"] for r in rows)
        if not n:
            continue
        nn = sum(r["next_n"] for r in rows) or 1
        agg[str(st)] = {
            "n": n,
            "switch_endpoint_rate": sum(r["switch_endpoint_rate"] * r["next_n"] for r in rows) / nn,
            "retry_same_rate": sum(r["retry_same_rate"] * r["next_n"] for r in rows) / nn,
            "vary_argument_rate": sum(r["vary_argument_rate"] * r["next_n"] for r in rows) / nn,
            "switch_tool_rate": sum(r["switch_tool_rate"] * r["next_n"] for r in rows) / nn,
            "switch_method_rate": sum(r["switch_method_rate"] * r["next_n"] for r in rows) / nn,
            "abort_rate": sum(r["abort_rate"] * r["n"] for r in rows) / n,
        }
    return agg


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)
    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "definitions": {
            "switch_endpoint_rate": "share of the next requests that go to a different endpoint",
            "retry_same_rate": "share of the next requests that hit the same endpoint again",
            "vary_argument_rate": "share of the next requests that hit the same endpoint with a different argument",
            "switch_tool_rate": "share of the next requests produced by a different tool",
            "abort_rate": "share of the responses with that status that are the actor last request",
        },
        "limits": [
            "The honeypot actor files carry the request URI list but no per-request "
            "status code and no per-request timestamp, so the error reaction of the "
            "real attackers is not measurable from them.",
        ],
        "populations": {},
    }

    print("== AI agents (our lab) ==")
    ai_tbl = []
    for cap, rows in pc.ai_captures():
        t = transitions(rows)
        ai_tbl.append(t)
    ai_pool = summarise(ai_tbl)
    results["populations"]["ai"] = {"unit": "one capture", "pooled": ai_pool,
                                    "per_capture": {}}
    for cap, rows in pc.ai_captures():
        t = transitions(rows)
        results["populations"]["ai"]["per_capture"][cap] = t
    for st in sorted(ai_pool, key=lambda s: -ai_pool[s]["n"])[:12]:
        v = ai_pool[st]
        print("  status %-4s n=%-7d switch_ep=%.3f retry_same=%.3f vary_arg=%.3f switch_tool=%.3f abort=%.3f" % (
            st, v["n"], v["switch_endpoint_rate"], v["retry_same_rate"],
            v["vary_argument_rate"], v["switch_tool_rate"], v["abort_rate"]))

    print()
    print("== AI agents: agent-owned requests only (tool User-Agents removed) ==")
    own_tbl = []
    for cap, rows in pc.ai_captures():
        own = [r for r in rows if pc.tool_of(r.get("ua") or "") not in TOOL_OWNED]
        own_tbl.append(transitions(own))
    own_pool = summarise(own_tbl)
    results["populations"]["ai_agent_owned"] = {"unit": "one capture", "pooled": own_pool}
    for st in sorted(own_pool, key=lambda s: -own_pool[s]["n"])[:12]:
        v = own_pool[st]
        print("  status %-4s n=%-7d switch_ep=%.3f retry_same=%.3f vary_arg=%.3f switch_tool=%.3f abort=%.3f" % (
            st, v["n"], v["switch_endpoint_rate"], v["retry_same_rate"],
            v["vary_argument_rate"], v["switch_tool_rate"], v["abort_rate"]))

    print()
    print("== AI agents: tool-delegated requests only ==")
    del_tbl = []
    for cap, rows in pc.ai_captures():
        dele = [r for r in rows if pc.tool_of(r.get("ua") or "") in TOOL_OWNED]
        del_tbl.append(transitions(dele))
    del_pool = summarise(del_tbl)
    results["populations"]["ai_tool_delegated"] = {"unit": "one capture", "pooled": del_pool}
    for st in sorted(del_pool, key=lambda s: -del_pool[s]["n"])[:8]:
        v = del_pool[st]
        print("  status %-4s n=%-7d switch_ep=%.3f retry_same=%.3f vary_arg=%.3f switch_tool=%.3f" % (
            st, v["n"], v["switch_endpoint_rate"], v["retry_same_rate"],
            v["vary_argument_rate"], v["switch_tool_rate"]))

    print()
    print("== scripted scanners (our lab) ==")
    sc_tbl = []
    for src, rows in pc.scanner_actors():
        sc_tbl.append(transitions(rows))
    sc_pool = summarise(sc_tbl)
    results["populations"]["scanner"] = {"unit": "one source address", "pooled": sc_pool}
    for st in sorted(sc_pool, key=lambda s: -sc_pool[s]["n"])[:12]:
        v = sc_pool[st]
        print("  status %-4s n=%-7d switch_ep=%.3f retry_same=%.3f vary_arg=%.3f switch_tool=%.3f abort=%.3f" % (
            st, v["n"], v["switch_endpoint_rate"], v["retry_same_rate"],
            v["vary_argument_rate"], v["switch_tool_rate"], v["abort_rate"]))

    print()
    print("== which status triggers the biggest strategy change? ==")
    verdict = {}
    for name, pool in (("ai", ai_pool), ("ai_agent_owned", own_pool),
                        ("ai_tool_delegated", del_pool), ("scanner", sc_pool)):
        focus = {st: v for st, v in pool.items() if int(st) in FOCUS and v["n"] >= 50}
        if not focus:
            continue
        best = max(focus.items(), key=lambda kv: kv[1]["switch_endpoint_rate"])
        bestv = max(focus.items(), key=lambda kv: kv[1]["vary_argument_rate"])
        verdict[name] = {
            "status_max_switch_endpoint": best[0],
            "max_switch_endpoint_rate": best[1]["switch_endpoint_rate"],
            "status_max_vary_argument": bestv[0],
            "max_vary_argument_rate": bestv[1]["vary_argument_rate"],
            "per_status": focus,
        }
        print("  %-8s biggest endpoint switch after status %s (%.3f); biggest argument change after status %s (%.3f)" % (
            name, best[0], best[1]["switch_endpoint_rate"], bestv[0], bestv[1]["vary_argument_rate"]))
    results["verdict"] = verdict

    out = Path(args.out) / "pref_error_response.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
