# -*- coding: utf-8 -*-
"""Measure the false-positive rate of the published rule set on YOUR OWN traffic.

This is the deployment-side counterpart of research/validation/scan_real_traffic.py.
That script replays the published signatures against the public internet corpus and
produces the zero-hit claim; this one does the same measurement against the traffic
of whoever is deploying the rules.

Why the measurement needs no labels
-----------------------------------
The tier-1 rules are framework-exclusive by construction, so on traffic that contains no AI
pentesting agent every hit is a false positive, and the false-positive rate of that layer is
measurable on traffic alone.

The behavioural layer is a different case and the report is careful about it.  A production
access log is not automatically a set of known negatives for AI-agent traffic: nothing in it
says that no agent was present.  Without independent labels the measurable quantity is the
**flag rate** - the share of scored actor windows the detector flags - and the report calls it
that.  A false-positive rate for that layer needs a labelled cohort, and confirmed crawler
false positives can be reported separately against the rest.  The number to watch when
deciding whether to ship the behavioural layer is therefore how many actors it flags and how
much traffic it had to work with, not a false-positive rate it does not have.

What this script will not do
-----------------------------
It will not report a bound it cannot support.  A rule is only evaluated if the input
actually carries the field that rule matches on, and the report states how many rules
were evaluated and why the rest were not.  A nginx access log carries a user agent and
a path but no request headers and no request body, so it can evaluate 36 of the 66
tier-1 rules; the report says so instead of implying full coverage.

Privacy
-------
The report contains counts, rule identifiers and score statistics.  It contains no
source address, no path, no header and no body.  The plain-text summary is written so
that it can be pasted into a public issue without leaking anything about the traffic.

Usage
-----
    python -m research.validation.scan_local_traffic --input /var/log/nginx/access.log
    python -m research.validation.scan_local_traffic --input access.csv --format csv
        --map uri=path,ua=user_agent,ip=client_ip
    python -m research.validation.scan_local_traffic --input access.log --tier T1 --no-behaviour

Inputs are read line by line and never written to disk.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine import evidence as ev
from research.engine.ioc_match import compile_rule
from research.evaluation import stats
from research.pipeline import feature_extraction as fx

DEFAULT_RULES = [ROOT / "signatures" / "rules.json",
                 ROOT / "signatures" / "agpl" / "rules-agpl.json"]

FIELDS = ("user_agent", "uri", "header", "body")

SAMPLE_KEY = {
    "user_agent": "ua",
    "uri": "uri",
    "header": "hdr",
    "body": "body",
}


# --------------------------------------------------------------------------- rules

def load_rules(paths=None):
    """Read the published rule set.

    Only the artefacts that ship in the repository are read.  Never a copy kept
    elsewhere: the first defect this project had was a validation run against a
    workspace copy that had drifted from the published set.
    """
    out = []
    for p in (paths or DEFAULT_RULES):
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        out.extend(doc["rules"] if isinstance(doc, dict) and "rules" in doc else doc)
    return out


def ruleset_digest(paths=None):
    h = hashlib.sha256()
    for p in (paths or DEFAULT_RULES):
        h.update(Path(p).read_bytes())
    return h.hexdigest()


def prepare(rules):
    """Compile the rules once and keep a literal fast path where it is exact.

    For a rule whose match type is exact and whose literal carries no placeholder,
    the deployed expression is the escaped literal, so a plain substring test is
    equivalent to the regular expression and much faster.
    """
    prepared = []
    for r in rules:
        rx, field = compile_rule(r)
        if rx is None:
            continue
        literal = None
        if str(r.get("match")) == "exact":
            pat = str(r.get("pattern") or "")
            if "*" not in pat and " / " not in pat:
                literal = pat
        prepared.append({"rule": r, "rx": rx, "field": field, "literal": literal})
    return prepared


# ------------------------------------------------------------------------ adapters

def _open_text(path):
    p = str(path)
    if p == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    if p.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(p, "rb"), encoding="utf-8", errors="replace")
    return open(p, "r", encoding="utf-8", errors="replace")


NGINX_RE = re.compile(
    r'^(?P<src>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+[^"]*)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)\s+'
    r'"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"'
)

NGINX_TS = "%d/%b/%Y:%H:%M:%S %z"

ALIASES = {
    "src": ("src", "src_ip", "client_ip", "clientip", "ip", "remote_addr", "remoteaddr",
            "source.ip", "source_ip", "client.ip", "peer_ip"),
    "ts": ("ts", "time", "timestamp", "@timestamp", "datetime", "event.created",
           "date_time", "start_time"),
    "method": ("method", "verb", "http.request.method", "http_method", "request_method"),
    "uri": ("uri", "path", "url", "url_original", "url.original", "url.path",
            "http.request.path", "http.url", "http_url", "request_uri", "request"),
    "args": ("args", "query", "query_string", "url.query", "url.query_string",
             "http.request.query", "params"),
    "ua": ("ua", "user_agent", "useragent", "user-agent", "http_user_agent",
           "http.user_agent", "http.request.headers.user_agent",
           "user_agent.original", "http.request.user_agent", "agent"),
    "body": ("body", "request_body", "http.request.body.content", "http.request.body",
             "post_body", "payload", "data"),
    "status": ("status", "status_code", "http.response.status_code", "code", "response"),
    "hdr": ("headers", "http.request.headers", "http_headers", "request_headers", "hdr"),
}


def _pick(d, keys):
    """Look a field up in a flat or nested record.

    An alias may be a dotted path, which is how the Elastic Common Schema nests
    its fields: source.ip, http.request.headers.user_agent and so on.
    """
    for k in keys:
        if "." in k:
            cur = d
            ok = True
            for part in k.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    ok = False
                    break
            if ok and cur not in (None, ""):
                return cur
    lowered = {k.lower(): v for k, v in d.items()}
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
        if k.lower() in lowered and lowered[k.lower()] not in (None, ""):
            return lowered[k.lower()]
    return None


def _flatten_headers(h):
    if h is None:
        return ""
    if isinstance(h, dict):
        return "".join("%s: %s\n" % (k, v) for k, v in h.items())
    if isinstance(h, (list, tuple)):
        parts = []
        for item in h:
            if isinstance(item, dict):
                parts.append("%s: %s" % (item.get("key", item.get("name", "")),
                                         item.get("value", "")))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    return str(h)


def _norm_ts(v):
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(float(v), tz=timezone.utc)
    s = str(v).strip()
    try:
        return _parse_ts(s)
    except Exception:
        pass
    for fmt in (NGINX_TS, "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc)
        except Exception:
            continue
    return None


def rec_from_json(d):
    hdr = _flatten_headers(_pick(d, ALIASES["hdr"]))
    if not hdr:
        http = d.get("http")
        if isinstance(http, dict):
            req = http.get("request")
            if isinstance(req, dict):
                hdr = _flatten_headers(req.get("headers"))
    body = _pick(d, ALIASES["body"])
    if isinstance(body, dict):
        body = body.get("content") or body.get("text") or ""
    status = _pick(d, ALIASES["status"])
    try:
        status = int(status)
    except Exception:
        status = 0
    return {
        "ts": _norm_ts(_pick(d, ALIASES["ts"])),
        "src": str(_pick(d, ALIASES["src"]) or ""),
        "method": str(_pick(d, ALIASES["method"]) or "GET").upper(),
        "uri": str(_pick(d, ALIASES["uri"]) or "/"),
        "args": str(_pick(d, ALIASES["args"]) or ""),
        "ua": str(_pick(d, ALIASES["ua"]) or ""),
        "body": str(body or ""),
        "hdr": hdr,
        "status": status,
    }


def iter_jsonl(fh):
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        if isinstance(d, dict):
            yield rec_from_json(d)


def iter_nginx(fh):
    for line in fh:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        m = NGINX_RE.match(line)
        if not m:
            continue
        g = m.groupdict()
        yield {
            "ts": _norm_ts(g["ts"]),
            "src": g["src"],
            "method": (g["method"] or "GET").upper(),
            "uri": g["uri"],
            "args": "",
            "ua": "" if g["ua"] == "-" else g["ua"],
            "body": "",
            "hdr": "",
            "status": int(g["status"] or 0),
        }


def iter_csv(fh, mapping):
    reader = csv.DictReader(fh)
    for row in reader:
        d = {}
        for target, column in mapping.items():
            if column in row:
                d[target] = row[column]
        for k, v in row.items():
            if k is not None:
                d.setdefault(k, v)
        yield rec_from_json(d)


def iter_zeek(fh):
    fields = None
    for line in fh:
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        if not fields:
            continue
        parts = line.rstrip("\n").split("\t")
        row = dict(zip(fields, parts))
        yield rec_from_json({
            "ts": row.get("ts"),
            "src": row.get("id.orig_h"),
            "method": row.get("method"),
            "uri": row.get("uri"),
            "ua": row.get("user_agent"),
            "status": row.get("status_code"),
        })


def iter_access_jsonl(fh):
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        yield {
            "ts": _norm_ts(d.get("ts")),
            "src": str(d.get("src") or ""),
            "method": str(d.get("method") or "GET").upper(),
            "uri": str(d.get("uri") or "/"),
            "args": str(d.get("args") or ""),
            "ua": str(d.get("ua") or ""),
            "body": str(d.get("body") or ""),
            "hdr": "",
            "status": d.get("status") or 0,
        }


def detect_format(sample_lines):
    """Guess the format from the first lines of the file."""
    first = sample_lines[0].strip() if sample_lines else ""
    if first.startswith("#fields"):
        return "zeek"
    if first.startswith("{"):
        try:
            d = json.loads(first)
        except Exception:
            return "jsonl"
        keys = {k.lower() for k in d.keys()}
        if "http.http_user_agent" in keys or "http.url_original" in keys:
            return "suricata"
        if "ruri" in keys or "rid" in keys or "uaddr" in keys:
            return "access-jsonl"
        return "jsonl"
    if NGINX_RE.match(first):
        return "nginx"
    if "," in first or "\t" in first:
        return "csv"
    return "nginx"


def open_reader(path, fmt, mapping):
    """Return (handle, iterator).

    The first element may be a path or an already open text handle; the second
    always yields normalised request records.
    """
    fh = path if hasattr(path, "read") else _open_text(path)
    if fmt == "nginx":
        return fh, iter_nginx(fh)
    if fmt == "csv":
        return fh, iter_csv(fh, mapping)
    if fmt == "zeek":
        return fh, iter_zeek(fh)
    if fmt == "access-jsonl":
        return fh, iter_access_jsonl(fh)
    return fh, iter_jsonl(fh)


# ------------------------------------------------------------------- measurement

def to_request(r):
    return Request(ts=r["ts"], rid="", src=r["src"], method=r["method"], uri=r["uri"],
                   args=r["args"], status=int(r["status"] or 0), bytes=0, rt=0.0,
                   urt="", uaddr="", host="", ua=r["ua"], ref="", user="", role="",
                   body=r["body"])


def signature_pass(records, prepared):
    """Count tier hits per rule and report the denominators honestly."""
    denominators = {f: 0 for f in FIELDS}
    for r in records:
        for field, key in SAMPLE_KEY.items():
            if r.get(key):
                denominators[field] += 1

    by_field = defaultdict(list)
    for p in prepared:
        by_field[p["field"]].append(p)

    hits = defaultdict(lambda: {"hits": 0, "sources": set()})
    for r in records:
        for field, group in by_field.items():
            value = r.get(SAMPLE_KEY.get(field, ""), "")
            if not value:
                continue
            for p in group:
                rid = p["rule"].get("id")
                if p["literal"] is not None:
                    fired = p["literal"] in value
                else:
                    fired = p["rx"].search(value) is not None
                if fired:
                    hits[rid]["hits"] += 1
                    if r["src"]:
                        hits[rid]["sources"].add(r["src"])

    evaluable = [p for p in prepared if denominators.get(p["field"], 0) > 0]
    not_evaluable = [p for p in prepared if denominators.get(p["field"], 0) == 0]

    per_rule = []
    for p in sorted(evaluable, key=lambda x: str(x["rule"].get("id"))):
        rid = p["rule"].get("id")
        h = hits.get(rid, {"hits": 0, "sources": set()})
        n = denominators[p["field"]]
        per_rule.append({
            "id": rid,
            "tier": p["rule"].get("tier"),
            "field": p["field"],
            "framework": p["rule"].get("framework"),
            "hits": h["hits"],
            "distinct_sources": len(h["sources"]),
            "rate": stats.ratio(h["hits"], n),
        })

    fired_rows = [x for x in per_rule if x["hits"] > 0]
    all_sources = set()
    for row in fired_rows:
        all_sources |= hits.get(row["id"], {"sources": set()})["sources"]

    fields_present = [f for f in FIELDS if denominators[f] > 0]
    fields_missing = [f for f in FIELDS if denominators[f] == 0]

    return {
        "rules_selected": len(prepared),
        "rules_evaluated": len(evaluable),
        "rules_not_evaluated": len(not_evaluable),
        "fields_present": fields_present,
        "fields_missing": fields_missing,
        "not_evaluated_reason": (
            "input carries no %s" % " or ".join(fields_missing) if fields_missing else None),
        "denominators": denominators,
        "hits_total": sum(x["hits"] for x in per_rule),
        "distinct_source_addresses": len(all_sources),
        "rules_that_fired": len(fired_rows),
        "per_rule": per_rule,
        "worst_rule_rate": max([x["rate"] for x in per_rule], default=0.0),
        "worst_rule_rate_upper_bound": max(
            [stats.rule_of_three(denominators[x["field"]]) for x in per_rule], default=1.0),
    }


def behaviour_pass(records, threshold, window_seconds, min_requests, max_requests):
    """Run the behavioural detector over the traffic.

    On a production access log no actor is an AI agent, so every flagged actor is a
    false positive.  The decision unit is one source address inside one time window,
    because on real traffic a single address carries a median of four requests.
    """
    buckets = defaultdict(list)
    for r in records:
        if r["ts"] is None:
            buckets[(r["src"], 0)].append(r)
        else:
            buckets[(r["src"], int(r["ts"].timestamp()) // window_seconds)].append(r)

    scored = []
    too_small = 0
    excluded = 0
    fired = Counter()
    for key, reqs in buckets.items():
        if len(reqs) > max_requests:
            excluded += 1
            continue
        if len(reqs) < min_requests:
            too_small += 1
            continue
        f = fx.extract_features([to_request(x) for x in reqs])
        s = ev.score_window(f, threshold=threshold)
        scored.append({"score": s["score"],
                       "fired": [x["rule"] for x in s.get("fired", [])]})
        for x in s.get("fired", []):
            fired[x["rule"]] += 1

    flagged = [s for s in scored if s["score"] >= threshold]
    scores = sorted(s["score"] for s in scored)
    median = scores[len(scores) // 2] if scores else 0.0
    return {
        "window_seconds": window_seconds,
        "threshold": threshold,
        "min_actor_requests": min_requests,
        "max_actor_requests": max_requests,
        "actors_scored": len(scored),
        "actors_below_min_requests": too_small,
        "actors_above_max_requests": excluded,
        "flagged": len(flagged),
        "flag_rate": stats.ratio(len(flagged), len(scored)),
        "rules_that_fired": dict(fired.most_common()),
        "score_min": scores[0] if scores else 0.0,
        "score_median": median,
        "score_max": scores[-1] if scores else 0.0,
    }


def _verdict_for(hits, rate):
    """The verdict for one layer, given what that layer measured."""
    if hits == 0:
        return "DEPLOYABLE"
    if rate < 0.01:
        return "DEPLOYABLE_WITH_MONITORING"
    return "REVIEW_BEFORE_DEPLOY"


def layer_verdicts(sig, beh):
    """The verdict for each layer separately.

    The two layers are measured on different evidence, so they are reported on their
    own.  A layer that evaluated nothing has an insufficient-evidence verdict, not a
    clean one: an empty result and a result that was never produced look the same
    from the outside, and only one of them says anything about the rules.
    """
    out = {}
    if sig.get("rules_evaluated", 0) == 0:
        out["signature"] = "INSUFFICIENT_EVIDENCE"
    else:
        out["signature"] = _verdict_for(sig.get("hits_total", 0),
                                         sig.get("worst_rule_rate", 0.0))
    if beh is None:
        out["behaviour"] = "NOT_MEASURED"
    elif beh.get("actors_scored", 0) == 0:
        out["behaviour"] = "INSUFFICIENT_EVIDENCE"
    else:
        out["behaviour"] = _verdict_for(beh.get("flagged", 0), beh.get("flag_rate", 0.0))
    return out


def make_verdict(sig, beh):
    """The deployment recommendation, gated on how much was actually evaluated.

    A verdict needs evidence behind it.  A run in which no tier-1 rule could be
    evaluated and no actor window was scored has measured nothing at all, and
    returning DEPLOYABLE for it would tell a deployment that its traffic is safe to
    ship rules on, on the strength of an empty result.
    """
    layers = layer_verdicts(sig, beh)
    order = ("REVIEW_BEFORE_DEPLOY",
             "INSUFFICIENT_EVIDENCE",
             "DEPLOYABLE_WITH_MONITORING",
             "DEPLOYABLE")
    for candidate in order:
        if candidate in layers.values():
            return candidate
    return "DEPLOYABLE"


def coverage_note(report):
    # One line per layer saying how much evidence the verdict rests on.  A result on
    # the eligible windows is not a result on all visitors, so the excluded
    # population is stated rather than dropped.
    sig = report['signature_pass']
    beh = report.get('behaviour_pass')
    lines = []
    lines.append('Evidence: %d of %d tier-1 rules evaluated.' % (
        sig.get('rules_evaluated', 0), sig.get('rules_selected', 0)))
    if beh is not None:
        lines.append('Behavioural layer: %d actor windows scored, %d below the minimum'
                     ' and %d above the maximum were excluded.' % (
            beh.get('actors_scored', 0), beh.get('actors_below_min_requests', 0),
            beh.get('actors_above_max_requests', 0)))
    return lines


def summary_text(report):
    sig = report["signature_pass"]
    beh = report.get("behaviour_pass")
    inp = report["input"]
    lines = []
    lines.append("I replayed the published tier-1 signature set over %s requests from "
                 "%s (%s format)."
                 % (format(inp["records"], ","), inp["source"], inp["format"]))
    if sig["rules_not_evaluated"]:
        lines.append("The tool could evaluate %d of the %d tier-1 rules because the input "
                     "carries no %s."
                     % (sig["rules_evaluated"], sig["rules_selected"],
                        " or ".join(sig["fields_missing"])))
    lines.append("")
    lines.append("  signature layer : %d hit%s across %d source address%s"
                 % (sig["hits_total"], "" if sig["hits_total"] == 1 else "s",
                    sig["distinct_source_addresses"],
                    "" if sig["distinct_source_addresses"] == 1 else "es"))
    if beh:
        lines.append("  behavioural layer: %d of %d actors flagged (%.3f%%)"
                     % (beh["flagged"], beh["actors_scored"], 100.0 * beh["flag_rate"]))
    lines.append("")
    lines.append("Verdict: %s" % report["verdict"].replace("_", " ").lower())
    lines.append("Tool: https://github.com/Raven-Gt/ai-agent-attack-signatures")
    return "\n".join(lines)


# ------------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Measure the false-positive rate of the published rules on your own traffic.")
    ap.add_argument("--input", required=True, help="path to the log, or - for stdin")
    ap.add_argument("--format", default="auto",
                    choices=["auto", "nginx", "jsonl", "csv", "zeek", "suricata", "access-jsonl"],
                    help="input format; auto detects it")
    ap.add_argument("--map", default="",
                    help="csv column mapping, for example uri=path,ua=user_agent,ip=client_ip")
    ap.add_argument("--tier", default="T1",
                    help="which tier to evaluate: T1 (default), T2, T3 or all")
    ap.add_argument("--window", type=int, default=3600,
                    help="actor window in seconds for the behavioural layer")
    ap.add_argument("--threshold", type=float, default=0.35,
                    help="decision threshold for the behavioural layer")
    ap.add_argument("--min-actor-requests", type=int, default=20,
                    help="actors below this request count are counted but not scored")
    ap.add_argument("--max-actor-requests", type=int, default=5000,
                    help="actors above this request count are excluded and counted")
    ap.add_argument("--no-behaviour", action="store_true",
                    help="skip the behavioural layer and only evaluate the signatures")
    ap.add_argument("--exclude-known-test-ips", default="",
                    help="comma separated addresses that legitimately run AI agents")
    ap.add_argument("--limit", type=int, default=0, help="stop after this many records")
    ap.add_argument("--out", default="", help="write the JSON report here")
    ap.add_argument("--source", default="my own traffic",
                    help="how to describe the traffic in the summary")
    args = ap.parse_args(argv)

    mapping = {}
    for pair in [p for p in args.map.split(",") if p.strip()]:
        if "=" not in pair:
            ap.error("--map entries look like target=column")
        k, v = pair.split("=", 1)
        mapping[k.strip()] = v.strip()

    head = []
    peek = _open_text(args.input)
    try:
        for line in peek:
            if line.strip():
                head.append(line)
            if len(head) >= 5:
                break
    finally:
        if peek not in (sys.stdout, sys.stdin):
            peek.close()

    fmt = args.format
    if fmt == "auto":
        fmt = detect_format(head)
    print("input format: %s" % fmt)

    excluded_ips = set(x.strip() for x in args.exclude_known_test_ips.split(",") if x.strip())

    fh, reader = open_reader(args.input, fmt, mapping)
    records = []
    try:
        for r in reader:
            if r["src"] in excluded_ips:
                continue
            records.append(r)
            if args.limit and len(records) >= args.limit:
                break
    finally:
        if fh not in (sys.stdout, sys.stdin):
            fh.close()

    if not records:
        print("no records parsed - check --format and --map", file=sys.stderr)
        return 2

    rules = load_rules()
    if args.tier.lower() != "all":
        rules = [r for r in rules if r.get("tier") == args.tier.upper()]
    prepared = prepare(rules)

    print("records: %d   rules selected: %d" % (len(records), len(prepared)))
    sig = signature_pass(records, prepared)
    beh = None
    if not args.no_behaviour:
        beh = behaviour_pass(records, args.threshold, args.window,
                             args.min_actor_requests, args.max_actor_requests)

    report = {
        "tool": "ai-agent-attack-signatures scan",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ruleset": {
            "source": "published (signatures/rules.json + signatures/agpl/rules-agpl.json)",
            "sha256": ruleset_digest(),
            "tier": args.tier,
        },
        "input": {
            "format": fmt,
            "source": args.source,
            "records": len(records),
        },
        "signature_pass": sig,
        "behaviour_pass": beh,
        "verdict": make_verdict(sig, beh),
    "verdict_by_layer": layer_verdicts(sig, beh),
    }

    print()
    print("=== signature layer ===")
    print("  rules evaluated        : %d of %d"
          % (sig["rules_evaluated"], sig["rules_selected"]))
    if sig["not_evaluated_reason"]:
        print("  not evaluated          : %s" % sig["not_evaluated_reason"])
    print("  denominators           : %s" % sig["denominators"])
    print("  tier hits              : %d across %d source addresses"
          % (sig["hits_total"], sig["distinct_source_addresses"]))
    for row in sig["per_rule"]:
        if row["hits"]:
            print("      %-10s %-6s %-16s hits=%d sources=%d rate=%.2e"
                  % (row["id"], row["tier"], str(row["framework"])[:16], row["hits"],
                     row["distinct_sources"], row["rate"]))
    if beh:
        print()
        print("=== behavioural layer ===")
        print("  actors scored          : %d" % beh["actors_scored"])
        print("  actors below minimum   : %d" % beh["actors_below_min_requests"])
        print("  actors flagged         : %d  (%.4f%%)"
              % (beh["flagged"], 100.0 * beh["flag_rate"]))
        if beh["rules_that_fired"]:
            print("  rules that fired       : %s" % beh["rules_that_fired"])
    print()
    print("verdict: %s" % report["verdict"])

    if args.out:
        outp = Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)

    print()
    print("--- summary you can paste ---")
    print(summary_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
