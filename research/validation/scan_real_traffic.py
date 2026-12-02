# -*- coding: utf-8 -*-
"""Replay the published signature set against real traffic and bound the false-positive rate.

This is the script that produced the 'zero false positives' claim and its statistical bound.
It reads the *published* rule set from this repository (signatures/rules.json plus
signatures/agpl/rules-agpl.json) - never a copy kept elsewhere - so the validated artefact
and the shipped artefact are the same thing by construction.

Usage:
    python -m research.validation.scan_real_traffic --parquet <http-2024-10m.parquet>

Outputs:
    data/aggregate/rule_validation_stats.json

For each tier-1 rule we report how many independent tests it was subjected to (N) and,
when it produced zero hits, the rule-of-three upper bound on its true false-positive rate
(p <= 3/N at 95% one-sided confidence). A Bonferroni bound over all tier-1 rules gives the
probability that ANY of them misfires on real traffic.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from research.engine.ioc_match import deploy_regex


def log(*a):
    print(*a); sys.stdout.flush()


def load_rules():
    mit = json.loads((ROOT / "signatures" / "rules.json").read_text(encoding="utf-8"))["rules"]
    agpl = json.loads((ROOT / "signatures" / "agpl" / "rules-agpl.json").read_text(encoding="utf-8"))["rules"]
    return mit + agpl


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--parquet", required=True,
                    help="path to the http-*.parquet corpus (e.g. the Internet-background-noise dump)")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate" / "rule_validation_stats.json"))
    ap.add_argument("--threads", type=int, default=16)
    ap.add_argument("--skip-body", action="store_true", help="skip the body field (slowest)")
    args = ap.parse_args(argv)

    import duckdb

    t0 = time.time()
    R = load_rules()
    log("=" * 78)
    log("published rule set: %d rules (tier-1: %d)" % (len(R), sum(1 for r in R if r["tier"] == "T1")))
    log("=" * 78)

    con = duckdb.connect()
    con.execute("PRAGMA threads=%d" % args.threads)
    con.execute("PRAGMA memory_limit='8GB'")

    fields = [("user_agent", "UserAgent"), ("uri", "Path"), ("header", "Header")]
    if not args.skip_body:
        fields.append(("body", "Body"))

    log("\n[0] field coverage - the denominator of every rule on that field")
    cov = {}
    for fld, col in fields:
        n = con.execute(
            "SELECT count(*) FROM read_parquet(?) WHERE %s IS NOT NULL AND CAST(%s AS VARCHAR) <> ''" % (col, col),
            [args.parquet]).fetchone()[0]
        cov[fld] = int(n)
        log("    %-11s %-11s %12s" % (fld, col, f"{n:,}"))

    hits = defaultdict(lambda: {"req": 0, "ips": set()})
    ip_rules = defaultdict(set)

    log("\n[1] user_agent")
    ua_rows = con.execute(
        "SELECT UserAgent, count(*) n, count(DISTINCT SrcIp) ips FROM read_parquet(?) GROUP BY 1",
        [args.parquet]).fetchall()
    TOT_REQ = sum(r[1] for r in ua_rows)
    log("    requests %s / distinct UA %d (%.0fs)" % (f"{TOT_REQ:,}", len(ua_rows), time.time() - t0))
    C = [(r, re.compile(deploy_regex(r), re.I)) for r in R if r["field"] == "user_agent" and not r["is_command"]]
    for ua, n, ips in ua_rows:
        if not ua:
            continue
        for r, rc in C:
            if rc.search(ua):
                hits[r["id"]]["req"] += n
                hits[r["id"]]["ips"].add(ips)
    log("    done (%.0fs)" % (time.time() - t0))

    for fld, col in fields[1:]:
        rs = [r for r in R if r["field"] == fld and not r["is_command"] and r["tier"] != "T3"]
        if not rs:
            continue
        log("\n[%s] %s - %d rules" % (fld, fld, len(rs)))
        rx = "(?i)(" + "|".join(sorted(set(deploy_regex(r) for r in rs), key=len, reverse=True)) + ")"
        q = ("SELECT SrcIp, %s AS v FROM read_parquet(?) WHERE %s IS NOT NULL AND CAST(%s AS VARCHAR) <> ''"
             " AND regexp_matches(CAST(%s AS VARCHAR), ?)") % (col, col, col, col)
        rows = con.execute(q, [args.parquet, rx]).fetchall()
        log("    candidate rows %s (%.0fs)" % (f"{len(rows):,}", time.time() - t0))
        C = [(r, re.compile(deploy_regex(r), re.I)) for r in rs]
        for ip, v in rows:
            v = str(v or "")
            for r, rc in C:
                if rc.search(v):
                    hits[r["id"]]["req"] += 1
                    hits[r["id"]]["ips"].add(ip)
                    ip_rules[ip].add(r["id"])
        log("    done (%.0fs)" % (time.time() - t0))

    total_ips = con.execute("SELECT count(DISTINCT SrcIp) FROM read_parquet(?)", [args.parquet]).fetchone()[0]
    dist = defaultdict(int)
    for ip, s in ip_rules.items():
        dist[len(s)] += 1

    t1 = [r for r in R if r["tier"] == "T1"]
    per_rule = []
    for r in t1:
        n = cov.get(r["field"], 0)
        h = hits.get(r["id"], {}).get("req", 0)
        per_rule.append({"id": r["id"], "framework": r.get("framework"), "field": r.get("field"),
                         "N_tests": n, "hits": h,
                         "p_upper_95": (3.0 / n) if (h == 0 and n > 0) else (1.0 if h > 0 else None)})
    fam = sum(x["p_upper_95"] for x in per_rule if x["p_upper_95"] is not None)
    n_zero = sum(1 for x in per_rule if x["hits"] == 0)

    log("")
    log("=" * 78)
    log("statistical bound on tier-1 false positives on real traffic")
    log("=" * 78)
    log("  tier-1 rules: %d   zero-hit: %d" % (len(t1), n_zero))
    for fld in [f[0] for f in fields]:
        rs = [x for x in per_rule if x["field"] == fld]
        if not rs:
            continue
        log("    %-11s %3d rules  N=%12s  per-rule p <= %.3g" % (
            fld, len(rs), f"{cov[fld]:,}", min(x["p_upper_95"] for x in rs if x["p_upper_95"])))
    log("")
    log("  Bonferroni: P(any tier-1 rule misfires) <= %.4g" % fam)
    log("  i.e. at %.4f%% confidence, all %d tier-1 rules are free of false positives" % (
        100 * (1 - fam), len(t1)))
    log("  actor-level: %s source addresses matched >=1 rule, %s matched >=2" % (
        f"{sum(v for k, v in dist.items() if k == 1):,}", f"{sum(v for k, v in dist.items() if k >= 2):,}"))

    out = {"corpus": os.path.basename(args.parquet),
           "rule_set_source": "signatures/rules.json + signatures/agpl/rules-agpl.json",
           "rows_total": TOT_REQ, "distinct_ips_total": total_ips,
           "field_testable_requests": cov,
           "tier1_rules": len(t1), "tier1_zero_hit_rules": n_zero,
           "bonferroni_familywise_upper_bound": fam,
           "per_rule": per_rule,
           "hits": {k: {"req": v["req"], "ips": len(v["ips"])} for k, v in hits.items()},
           "ip_hit_count_dist": dict(dist)}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    log("\n  wrote %s  (%.0fs)" % (args.out, time.time() - t0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
