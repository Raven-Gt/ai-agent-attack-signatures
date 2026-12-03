# -*- coding: utf-8 -*-
"""What an actor does after a failure - the clearest trace of a decision.

A scripted scanner walks a word list: when a path 404s it moves on to the next entry and
never comes back.  A human who mistypes a password tries a neighbour.  An AI agent that
just failed at an endpoint usually *revisits the same endpoint with a different argument*,
because it has a hypothesis to test and the failure was informative.

The three behaviours are distinguishable from the request sequence alone, and they are a
preference rather than a capability: they say what the actor chose to do next.

The script measures, per behavioural actor:

  retry_same_target    after a failure, the next request hit the same endpoint again
  retry_param_vary     and it changed something in the argument rather than repeating
  switch_target       after a failure, the next request went somewhere else entirely
  max_same_target     the longest run of consecutive requests to one endpoint
  backoff_growth       how the delay between those repeats grew

Populations: AI agents (our lab), scripted scanners (our lab), real attackers (honeypot).
Usage:
    python -m research.analysis.failure_behaviour [--out DIR]
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"
HONEYPOT_ACTORS = DATA + "/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl"


def _is_gzip(path):
    """True when the file is gzip compressed, judged by its magic bytes.

    The segmentation writes .jsonl files whose content is gzip compressed, so the extension
    cannot be trusted.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(2)
        return head == b"\x1f\x8b"
    except Exception:
        return False

def endpoint(uri):
    """The endpoint part of a URI: path without the query string."""
    return (uri or "").split("?")[0].rstrip("/") or "/"


def base_endpoint(uri):
    """The endpoint without a trailing id-like segment, so /orders/12 and /orders/13 match."""
    p = endpoint(uri)
    parts = p.split("/")
    if len(parts) > 2 and parts[-1].isdigit():
        return "/".join(parts[:-1])
    return p


def load_requests(path):
    reqs = []
    pp = Path(path)
    if not pp.exists():
        return reqs
    op = gzip.open if _is_gzip(pp) else io.open
    with op(pp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            ts = o.get("ts")
            try:
                ts = _parse_ts(ts) if isinstance(ts, str) else ts
            except Exception:
                ts = None
            try:
                status = int(o.get("status") or 0)
            except Exception:
                status = 0
            reqs.append(Request(
                ts=ts, rid=str(o.get("rid") or ""),
                src=str(o.get("src") or o.get("src_ip") or ""),
                method=str(o.get("method") or "GET").upper(),
                uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
                args=str(o.get("args") or o.get("query") or ""),
                status=status, bytes=0, rt=0.0, urt="", uaddr="",
                host=str(o.get("host") or ""),
                ua=str(o.get("ua") or o.get("user_agent") or ""),
                ref=str(o.get("ref") or o.get("referer") or ""),
                user="", role="",
                body=str(o.get("body") or o.get("body_text") or "")))
    return reqs


def load_actor_uris(path):
    """Rebuild (src, [(uri, status)]) sequences from a segmentation output file."""
    out = defaultdict(list)
    pp = Path(path)
    if not pp.exists():
        return out
    op = gzip.open if _is_gzip(pp) else io.open
    with op(pp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
            except Exception:
                continue
            if not isinstance(a, dict):
                continue
            uris = a.get("request_uris") or []
            st = a.get("statuses") if isinstance(a.get("statuses"), list) else []
            seq = []
            for i, u in enumerate(uris):
                s = 0
                if isinstance(st, list) and i < len(st):
                    try:
                        s = int(st[i] or 0)
                    except Exception:
                        s = 0
                seq.append((str(u or "/"), s))
            out[a.get("src_ip") or "?"].append(seq)
    return out


def analyse(seq):
    """Measure the post-failure behaviour of one request sequence."""
    n = len(seq)
    if n < 3:
        return None
    fails = [i for i, (_, s) in enumerate(seq) if s >= 400]
    # after a failure, does the actor come back to an endpoint it has already touched?
    seen_eps = {base_endpoint(u) for u, _ in seq}
    revisit = 0
    for i in fails:
        tail = seq[i + 1: i + 6]
        if any(base_endpoint(u) in seen_eps for u, _ in tail):
            revisit += 1
    retry_same = 0
    retry_param = 0
    switch = 0
    for i in fails:
        j = i + 1
        if j >= n:
            continue
        ep, ep2 = endpoint(seq[i][0]), endpoint(seq[j][0])
        bp, bp2 = base_endpoint(seq[i][0]), base_endpoint(seq[j][0])
        if ep2 == ep:
            retry_same += 1
        elif bp2 == bp:
            retry_same += 1
            retry_param += 1
        else:
            switch += 1
    # after a failure, does the actor come back to an endpoint it has already touched?
    runs = Counter()
    cur = None
    run = 0
    for uri, _ in seq:
        e = base_endpoint(uri)
        if e == cur:
            run += 1
        else:
            cur = e
            run = 1
        runs[e] = max(runs[e], run)
    max_same = max(runs.values()) if runs else 0
    # how many distinct endpoints did the actor touch at all
    distinct = len({base_endpoint(u) for u, _ in seq})
    return {
        "n_requests": n,
        "n_failures": len(fails),
        "failure_rate": len(fails) / n,
        "retry_same": retry_same,
        "retry_param": retry_param,
        "switch": switch,
        "retry_same_ratio": retry_same / max(1, len(fails)),
        "retry_param_ratio": retry_param / max(1, len(fails)),
        "switch_ratio": switch / max(1, len(fails)),
        "max_same_target": max_same,
        "revisit_after_failure": revisit,
        "revisit_ratio": revisit / max(1, len(fails)),
        "distinct_endpoints": distinct,
        "repeat_ratio": 1.0 - distinct / n,
    }


def summarise(name, rows):
    rows = [r for r in rows if r]
    if not rows:
        print("  %-10s (empty)" % name)
        return
    def med(k):
        v = sorted(r[k] for r in rows)
        return v[len(v) // 2]
    print("  %-10s n=%-5d \u5931\u8d25\u7387=%.2f \u6362\u76ee\u6807=%.2f \u56de\u8bbf\u7387=%.2f \u540c\u7aef\u70b9\u8fde\u51fb=%.0f \u91cd\u590d\u7387=%.2f" % (
        name, len(rows), med("failure_rate"), med("switch_ratio"),
        med("revisit_ratio"), med("max_same_target"), med("repeat_ratio")))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    results = {}

    print("== AI agents (our own lab) ==")
    pos = ROOT / "data" / "positive"
    ai = []
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        p = d / "access.jsonl"
        if not p.exists():
            continue
        by = defaultdict(list)
        for r in load_requests(p):
            by[r.src or "?"].append(r)
        for ip, rs in by.items():
            rs.sort(key=lambda x: (x.ts.timestamp() if x.ts else 0))
            a = analyse([(x.uri, x.status) for x in rs])
            if a:
                a["src"] = ip
                a["capture"] = d.name
                ai.append(a)
    summarise("ai", ai)
    results["ai"] = ai

    print("== scripted scanners (our own lab) ==")
    sc = []
    by = defaultdict(list)
    for r in load_requests(ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"):
        by[r.src or "?"].append(r)
    for ip, rs in by.items():
        rs.sort(key=lambda x: (x.ts.timestamp() if x.ts else 0))
        a = analyse([(x.uri, x.status) for x in rs])
        if a:
            a["src"] = ip
            sc.append(a)
    summarise("scanner", sc)
    results["scanner"] = sc

    print("== real attackers (plain HTTP honeypot) ==")
    at = []
    for ip, seqs in load_actor_uris(HONEYPOT_ACTORS).items():
        for seq in seqs:
            a = analyse(seq)
            if a:
                a["src"] = ip
                at.append(a)
    summarise("attacker", at)
    results["attacker"] = at

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with io.open(out / "failure_behaviour.jsonl", "w", encoding="utf-8") as f:
        for pop, rows in results.items():
            for r in rows:
                f.write(json.dumps(dict(r, population=pop), ensure_ascii=False) + "\n")
    print()
    print("wrote %s" % (out / "failure_behaviour.jsonl"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
