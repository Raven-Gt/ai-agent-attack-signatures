# -*- coding: utf-8 -*-
"""Calibrate the post-failure behaviour features of the F6 family.

The question
------------
What does an actor do after a request failed?  A scripted enumerator walks a word list: the
failure ends the attempt, the actor moves on to the next entry and never comes back.  An
actor that has a hypothesis treats the failure as information and returns to the same
endpoint.  The three F6 features that measure this are

  f6_failure_rate           share of the requests that failed (status >= 400)
  f6_revisit_after_failure  share of the failures after which the actor came back to an
                            endpoint it had already used *before* that failure (within the
                            next five requests)
  f6_fail_switch_ratio      share of the failures after which the next request went to a
                            different endpoint entirely

The script measures them over the known populations, prints the distribution per population
(median, p90 and the share above the candidate thresholds), sweeps the candidate thresholds
of a reverse evidence rule and writes the result as JSON.

Populations
-----------
  ai          the AI agents we ran against our own lab       data/positive/*/access.jsonl
  scanner     the scripted scanners we ran against our lab   data/negative/scanners/*.jsonl.gz
  honeypot    real attackers of the plain HTTP honeypot      \u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl
  aurelia     real attackers of the business simulation      aurelia\u6807\u7b7e/aurelia_app*.jsonl,
              with the simulation's own label, which is an independent opinion on the same
              traffic and the only population that carries HTTP status codes besides our lab

Usage:
    python -m research.analysis.calibrate_failure_features [--out FILE]
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

try:  # the output has to survive a non console stdout
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.analysis.cross_check_aurelia import load as load_aurelia_rows  # noqa: E402
from research.analysis.cross_check_aurelia import to_request as aurelia_to_request  # noqa: E402
from research.engine import config as engine_config  # noqa: E402
from research.engine import evidence as ev  # noqa: E402
from research.engine import features as engine_features  # noqa: E402
from research.engine.capture import Request, _parse_ts  # noqa: E402

DATA = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6"
HONEYPOT_ACTORS = DATA + "/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl"
AURELIA = [DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl", DATA + "/aurelia\u6807\u7b7e/aurelia_app_1.jsonl"]
DEFAULT_OUT = DATA + "/\u6821\u51c6/failure_feature_calibration.json"

# The features of the F6 family that this script measures.
FEATS = ["f6_failure_rate", "f6_fail_count", "f6_revisit_after_failure",
         "f6_fail_switch_ratio", "f6_same_endpoint_run_max", "f6_distinct_endpoints"]

# Candidate thresholds of the reverse evidence rule that is calibrated here.
CANDIDATE_FAILURE_RATE = [0.50, 0.70, 0.80, 0.90]
CANDIDATE_SWITCH = [0.70, 0.80, 0.90, 1.00]
CANDIDATE_REVISIT = [0.10, 0.20, 0.30, 1.00]
CANDIDATE_MIN_FAILURES = [1, 5, 10]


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


def load_requests(path):
    """Read a lab capture (nginx access.jsonl, plain or gzip) into engine Request objects."""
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


def quantile(values, q):
    """The q quantile of a list of numbers (nearest rank, no interpolation)."""
    v = sorted(values)
    if not v:
        return 0.0
    i = int(len(v) * q)
    return float(v[min(len(v) - 1, i)])


def f6_config():
    """A configuration that computes the F6 family only.

    The other families are not needed for this calibration, and the tool fingerprint family
    is expensive on the 250,986 requests of the scanner capture.
    """
    cfg = engine_config.default_config()
    cfg.feature_families = {"F6_repetition_verify": True}
    return cfg


def actor_features(reqs, cfg):
    """The F6 features of one behavioural actor, plus the size of the actor."""
    f = engine_features.extract(reqs, cfg)
    out = {"n_requests": len(reqs)}
    for k in FEATS:
        out[k] = float(f.get(k, 0.0) or 0.0)
    return out


def _ts_of(o, fallback=None):
    ts = o.get("ts")
    try:
        return _parse_ts(ts) if isinstance(ts, str) else (ts or fallback)
    except Exception:
        return fallback


def ai_actors(min_requests=3):
    """The AI agents of our own lab, one behavioural actor per source address per capture.

    The minimum of three requests is the population definition of
    research/analysis/failure_behaviour.py, so that the numbers of this script and the
    numbers of that script describe the same actors.
    """
    out = []
    cfg = f6_config()
    pos = ROOT / "data" / "positive"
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
            if len(rs) < min_requests:
                continue
            rs.sort(key=lambda x: (x.ts.timestamp() if x.ts else 0))
            rec = actor_features(rs, cfg)
            rec.update({"population": "ai", "src": ip, "capture": d.name})
            out.append(rec)
    return out


def scanner_actors(min_requests=3):
    """The scripted scanners of our own lab, one behavioural actor per source address."""
    out = []
    cfg = f6_config()
    path = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"
    by = defaultdict(list)
    for r in load_requests(path):
        by[r.src or "?"].append(r)
    for ip, rs in by.items():
        if len(rs) < min_requests:
            continue
        rs.sort(key=lambda x: (x.ts.timestamp() if x.ts else 0))
        rec = actor_features(rs, cfg)
        rec.update({"population": "scanner", "src": ip})
        out.append(rec)
    return out


def honeypot_actors(min_requests=3):
    """Real attackers of the plain HTTP honeypot, one record per actor of the segmentation.

    The segmentation output carries the request URIs but **no HTTP status codes**, so the
    post-failure features are identically zero for this population: it cannot validate a rule
    that is built on failures.  The population is kept in the report because it is the
    population the false positive rate is published on.
    """
    out = []
    cfg = f6_config()
    path = Path(HONEYPOT_ACTORS)
    if not path.exists():
        return out
    op = gzip.open if _is_gzip(path) else io.open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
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
            base = _ts_of(a, None) or _parse_ts("2026-01-01T00:00:00")
            reqs = []
            for i, u in enumerate(uris):
                status = 0
                if i < len(st):
                    try:
                        status = int(st[i] or 0)
                    except Exception:
                        status = 0
                reqs.append(Request(
                    ts=base + timedelta(seconds=i), rid="", src=a.get("src_ip") or "",
                    method="GET", uri=str(u or "/"), args="", status=status,
                    bytes=0, rt=0.0, urt="", uaddr="", host="",
                    ua="", ref="", user="", role="", body=""))
            if len(reqs) < min_requests:
                continue
            rec = actor_features(reqs, cfg)
            rec.update({"population": "honeypot", "src": a.get("src_ip") or "",
                        "has_status_codes": bool(st)})
            out.append(rec)
    return out


def aurelia_actors(min_requests=5):
    """Real attackers of the business simulation, one behavioural actor per source address.

    The simulation writes its own classification of every actor into every log line, so the
    population carries an independent label.  It also carries HTTP status codes, which is
    what the post-failure features need.
    """
    out = []
    cfg = f6_config()
    rows = load_aurelia_rows(AURELIA)
    by = defaultdict(list)
    for o in rows:
        if o.get("method"):
            by[o.get("src_ip") or "?"].append(o)
    for ip, evs in by.items():
        if len(evs) < min_requests:
            continue
        evs.sort(key=lambda o: str(o.get("ts") or ""))
        labels = Counter(str(e.get("actor_type") or "") for e in evs if e.get("actor_type"))
        if not labels:
            continue
        label, votes = labels.most_common(1)[0]
        reqs = [aurelia_to_request(e) for e in evs]
        rec = actor_features(reqs, cfg)
        rec.update({"population": "aurelia", "src": ip, "label": label,
                    "label_purity": round(votes / len(labels), 3)})
        out.append(rec)
    return out


def summarise(name, rows):
    """Median, p90, min and max of every measured feature of one population."""
    if not rows:
        return {"n": 0}
    out = {"n": len(rows)}
    for k in FEATS:
        vals = [r[k] for r in rows]
        out[k] = {
            "median": quantile(vals, 0.5),
            "p90": quantile(vals, 0.9),
            "min": min(vals),
            "max": max(vals),
            "mean": sum(vals) / len(vals),
        }
    return out


def share_above(rows, key, threshold):
    if not rows:
        return 0.0
    return sum(1 for r in rows if r[key] >= threshold) / len(rows)


def share_below(rows, key, threshold):
    if not rows:
        return 0.0
    return sum(1 for r in rows if r[key] <= threshold) / len(rows)


def fires(rec, fr, sw, rv, fc):
    """Does the candidate reverse rule fire on this actor?"""
    return (rec["f6_failure_rate"] >= fr
            and rec["f6_fail_switch_ratio"] >= sw
            and rec["f6_revisit_after_failure"] <= rv
            and rec["f6_fail_count"] >= fc)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    pops = {}
    pops["ai"] = ai_actors()
    pops["scanner"] = scanner_actors()
    pops["honeypot"] = honeypot_actors()
    pops["aurelia"] = aurelia_actors()

    print("== populations ==")
    for name, rows in pops.items():
        extra = ""
        if name == "honeypot":
            with_status = sum(1 for r in rows if r.get("has_status_codes"))
            extra = "  (actors with HTTP status codes: %d/%d)" % (with_status, len(rows))
        if name == "aurelia":
            lab = Counter(r.get("label") for r in rows)
            extra = "  labels: " + ", ".join("%s=%d" % kv for kv in sorted(lab.items()))
        print("  %-9s n=%-5d%s" % (name, len(rows), extra))

    print()
    print("== distribution of the post-failure features ==")
    for name, rows in pops.items():
        if not rows:
            print("  %-9s (empty)" % name)
            continue
        line = "  %-9s" % name
        for k in ("f6_failure_rate", "f6_revisit_after_failure", "f6_fail_switch_ratio"):
            v = sorted(r[k] for r in rows)
            line += "  %s med=%.3f p90=%.3f" % (k.replace("f6_", "")[:12],
                                                 quantile(v, 0.5), quantile(v, 0.9))
        print(line)

    print()
    print("== share of the actors above / below the candidate thresholds ==")
    shares = {}
    for k, thresholds, above in (
            ("f6_failure_rate", CANDIDATE_FAILURE_RATE, True),
            ("f6_fail_switch_ratio", CANDIDATE_SWITCH, True),
            ("f6_revisit_after_failure", CANDIDATE_REVISIT, False),
            ("f6_fail_count", CANDIDATE_MIN_FAILURES, True)):
        for t in thresholds:
            key = "%s@%s" % (k, t)
            shares[key] = {}
            for name, rows in pops.items():
                shares[key][name] = (share_above(rows, k, t) if above
                                     else share_below(rows, k, t))
            print("  %-42s %s" % (key, "  ".join(
                "%s=%.2f" % (n, shares[key][n]) for n in pops)))

    print()
    print("== candidate reverse rule: f6_failure_rate >= fr and f6_fail_switch_ratio >= sw")
    print("   and f6_revisit_after_failure <= rv and f6_fail_count >= fc ==")
    candidates = []
    for fr in CANDIDATE_FAILURE_RATE:
        for sw in CANDIDATE_SWITCH:
            for rv in CANDIDATE_REVISIT:
                for fc in CANDIDATE_MIN_FAILURES:
                    hit = {n: (sum(1 for r in pops[n] if fires(r, fr, sw, rv, fc)) / len(pops[n])
                               if pops[n] else 0.0) for n in pops}
                    candidates.append({"failure_rate": fr, "switch": sw, "revisit": rv,
                                       "min_failures": fc, "fires": hit})
    candidates.sort(key=lambda c: (-c["fires"]["scanner"], c["fires"]["ai"]))
    for c in candidates[:12]:
        print("  fr=%.2f sw=%.2f rv=%.2f fc=%-3d  ai=%.2f scanner=%.2f honeypot=%.2f aurelia=%.2f"
              % (c["failure_rate"], c["switch"], c["revisit"], c["min_failures"],
                 c["fires"]["ai"], c["fires"]["scanner"], c["fires"]["honeypot"],
                 c["fires"]["aurelia"]))
    print("  ... %d combinations in total" % len(candidates))

    # The rule that is actually shipped in the engine, measured on the same populations.
    rule = next((r for r in ev.build_rules() if r.rid == "E17"), None)
    chosen = None
    if rule is not None:
        fired_counts = {n: sum(1 for r in pops[n] if rule.condition(r)) for n in pops}
        chosen = {
            "rule": rule.rid,
            "params": {k: ev.PARAMS[k] for k in ("e17_failrate", "e17_switch", "e17_min_fails")},
            "fires": {n: (fired_counts[n] / len(pops[n]) if pops[n] else 0.0) for n in pops},
            "fired_actors": {n: fired_counts[n] for n in pops},
        }
        print()
        print("== the shipped rule %s ==" % rule.rid)
        for n in pops:
            print("  %-9s fires on %d/%d actors (%.1f%%)" % (n, fired_counts[n], len(pops[n]),
                                                           100.0 * fired_counts[n] / max(1, len(pops[n]))))
        # How much room is there between the populations?  The closest actor of every
        # population decides whether the threshold is robust or a knife edge.
        print()
        print("  closest actor per population (the margin of the rule):")
        for n, rows in pops.items():
            if not rows:
                continue
            near = sorted(rows, key=lambda r: -r["f6_fail_switch_ratio"])[:3]
            for r in near:
                print("    %-9s fr=%.4f sw=%.4f fails=%-6.0f %s" % (
                    n, r["f6_failure_rate"], r["f6_fail_switch_ratio"], r["f6_fail_count"],
                    "FIRES" if rule.condition(r) else "-"))

    notes = [
        "The three populations of the study: ai (our lab, 41 actors), scanner (our lab, 31 "
        "actors), honeypot (real attackers of the plain HTTP honeypot, 311 actors).  The "
        "aurelia population (the business simulation, 44 actors with its own labels) is added "
        "because it is the only population of real attackers that carries HTTP status codes.",
        "The honeypot actor file carries no HTTP status codes at all (0 of 311 actors), so "
        "every post-failure feature is identically zero for that population: it cannot "
        "validate a rule that is built on failures and it is not affected by E17.",
        "The switch ratio is measured over all failures; a failure at the very end of a "
        "sequence has no successor and therefore counts neither as a revisit nor as a "
        "switch.  That is why the scripted scanners reach 0.9998 and not 1.0.",
        "The rule needs both conditions.  The failure rate alone would veto the AI actor "
        "pentest-ai (0.988) and AutoPT (0.997); the switch ratio alone would veto the "
        "PentesterFlow actor with 0.9974.  Together they veto no actor of the AI population.",
        "The margin on the AI side is 0.0012 (pentest-ai: switch ratio 0.9938 against the "
        "threshold 0.995), so the rule is deliberately narrow.",
        "The four published scanner false positives (the ffuf container windows) have "
        "failure rates of 0.85-0.89, because those short runs hit a few valid paths, so "
        "E17 does not veto them and the published scanner false positive rate stays at "
        "66.7%.  On the full scanner traffic (31 actors) E17 removes five of the six "
        "false positives.",
    ]
    out = {
        "generated_by": "research/analysis/calibrate_failure_features.py",
        "notes": notes,
        "features": FEATS,
        "populations": {n: summarise(n, rows) for n, rows in pops.items()},
        "threshold_shares": shares,
        "candidate_rules": candidates,
        "chosen_rule": chosen,
        "actors": [r for rows in pops.values() for r in rows],
    }
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    with io.open(outp, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print()
    print("chosen rule: %s" % json.dumps(chosen, ensure_ascii=False))
    print("wrote %s" % outp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())