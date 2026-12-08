# -*- coding: utf-8 -*-
"""Evaluate the hunting queries in docs/hunting against the published corpora.

The hunting queries are written in the query language of a platform the reader already
runs, which is exactly why they are useful and also exactly why they need the same
treatment as the signature set: somebody has to measure what they select.

This script implements the semantics of each query over a request stream and reports
what it selects in each population.  It is not a re-implementation of the detection
logic; it is the measurement of what the published query text does.

Three preferences are evaluated, one per query.

retry_same_endpoint_after_failure
    Counts the requests where an actor repeats the endpoint that had just failed, and
    selects the actor when that happens at least ten times and at least a tenth of the
    time.  It needs the request stream of an actor in order.

deep_and_broad
    Measures how deep an actor's paths are and how many distinct paths it touches.
    An agent that follows an interface is both deep and broad; a word list scanner is
    broad and shallow; a crawler probes a handful of deep paths and is narrow.

auth_endpoint_share
    Measures the share of an actor's requests that land on authentication endpoints.

Usage
-----
    python -m research.analysis.hunting_query_eval
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

POSITIVE = ROOT / "data" / "positive"
SCANNER_TRAFFIC = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"
CRAWLER_DIR = ROOT / "data" / "negative" / "crawlers"
HONEYPOT_FEATURES = ROOT / "data" / "negative" / "honeypot" / "honeypot_http_features.jsonl"
OUT = ROOT / "data" / "aggregate" / "hunting_query_validation.json"

AUTH_PATH = re.compile(r"^/(login|signin|sign_on|auth|oauth|token|session|api/auth)", re.I)

RETRY_MIN = 10
RETRY_RATE = 0.10
PROFILE_MIN_REQUESTS = 50
PROFILE_MIN_DEPTH = 3.0
PROFILE_MIN_DISTINCT = 200
PROFILE_MIN_AUTH_SHARE = 0.10


def _path(record):
    return str(record.get("uri") or "/").split("?", 1)[0]


def _status(record):
    try:
        return int(record.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _ts(record):
    value = record.get("ts")
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def _is_health_check(record):
    return str(record.get("src")) == "127.0.0.1" and _path(record) == "/health"


def _read_lines(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield line


# ------------------------------------------------------------------ populations

def agent_streams():
    """One stream per capture and source address.

    The laboratory addresses every capture from the same gateway, so the capture is
    part of the actor identity.
    """
    streams = defaultdict(list)
    for capture in sorted(POSITIVE.iterdir()):
        path = capture / "access.jsonl"
        if not path.is_file():
            continue
        for record in (json.loads(line) for line in _read_lines(path)):
            if _is_health_check(record):
                continue
            streams["%s|%s" % (capture.name, record.get("src"))].append(record)
    return streams


def scanner_streams():
    streams = defaultdict(list)
    for record in (json.loads(line) for line in _read_lines(SCANNER_TRAFFIC)):
        streams[str(record.get("src"))].append(record)
    return streams


def crawler_streams():
    streams = defaultdict(list)
    if not CRAWLER_DIR.is_dir():
        return streams
    for path in sorted(CRAWLER_DIR.glob("*.jsonl")):
        for record in (json.loads(line) for line in _read_lines(path)):
            streams[str(record.get("src"))].append(record)
    return streams


def honeypot_actors():
    actors = []
    for line in _read_lines(HONEYPOT_FEATURES):
        record = json.loads(line)
        features = record.get("features")
        if isinstance(features, str):
            try:
                features = json.loads(features)
            except Exception:
                features = {}
        actors.append({"actor_id": record.get("actor_id"),
                       "n_requests": int(record.get("n_requests") or 0),
                       "features": features or {}})
    return actors


# ---------------------------------------------------------------------- queries

def query_retry_after_failure(stream):
    """The semantics of splunk/retry_same_endpoint_after_failure.spl."""
    ordered = sorted(stream, key=_ts)
    requests = len(ordered)
    retries = 0
    for index in range(1, len(ordered)):
        previous = ordered[index - 1]
        current = ordered[index]
        if (_status(current) >= 400 and _status(previous) >= 400
                and _path(current) == _path(previous)):
            retries += 1
    rate = retries / requests if requests else 0.0
    return {"requests": requests, "retries": retries, "retry_rate": rate,
            "selected": retries >= RETRY_MIN and rate >= RETRY_RATE}


def _shape(stream):
    paths = [_path(record) for record in stream]
    requests = len(paths)
    if not requests:
        return None
    return {"requests": requests,
            "mean_depth": sum(len(path.split("/")) for path in paths) / float(requests),
            "auth_share": sum(1 for path in paths if AUTH_PATH.match(path)) / float(requests),
            "distinct_paths": len(set(paths))}


def query_deep_and_broad(stream):
    """The semantics of splunk/deep_and_broad.spl."""
    shape = _shape(stream)
    if shape is None:
        return {"requests": 0, "selected": False}
    shape["selected"] = (shape["requests"] >= PROFILE_MIN_REQUESTS
                         and shape["mean_depth"] >= PROFILE_MIN_DEPTH
                         and shape["distinct_paths"] >= PROFILE_MIN_DISTINCT)
    return shape


def query_auth_endpoint_share(stream):
    """The semantics of splunk/auth_endpoint_share.spl."""
    shape = _shape(stream)
    if shape is None:
        return {"requests": 0, "selected": False}
    shape["selected"] = (shape["requests"] >= PROFILE_MIN_REQUESTS
                         and shape["auth_share"] >= PROFILE_MIN_AUTH_SHARE)
    return shape


QUERIES = {
    "retry_same_endpoint_after_failure": query_retry_after_failure,
    "deep_and_broad": query_deep_and_broad,
    "auth_endpoint_share": query_auth_endpoint_share,
}


def evaluate(streams, query):
    results = [query(stream) for stream in streams.values()]
    actors = len(results)
    selected = sum(1 for result in results if result["selected"])
    return {
        "actors": actors,
        "selected": selected,
        "selection_rate": (selected / actors) if actors else 0.0,
        "median_requests": sorted(r.get("requests", 0) for r in results)[len(results) // 2]
        if results else 0,
        "median_retry_rate": sorted(r.get("retry_rate", 0.0) for r in results)[len(results) // 2]
        if results else 0.0,
        "median_mean_depth": sorted(r.get("mean_depth", 0.0) for r in results)[len(results) // 2]
        if results else 0.0,
        "median_distinct_paths": sorted(r.get("distinct_paths", 0) for r in results)[len(results) // 2]
        if results else 0,
        "median_auth_share": sorted(r.get("auth_share", 0.0) for r in results)[len(results) // 2]
        if results else 0.0,
    }


def honeypot_auth_share(actors):
    """The authentication preference on the real attacker population.

    The raw honeypot HTTP stream is not published, so this uses the per actor feature
    vectors that ship with the dataset.
    """
    total = len(actors)
    at_floor = [actor for actor in actors if actor["n_requests"] >= PROFILE_MIN_REQUESTS]
    selected = 0
    for actor in at_floor:
        features = actor["features"]
        if float(features.get("f5_budget_auth_share") or 0.0) >= PROFILE_MIN_AUTH_SHARE:
            selected += 1
    return {"actors": total, "actors_reaching_the_request_floor": len(at_floor),
            "selected": selected,
            "selection_rate": (selected / total) if total else 0.0,
            "note": ("the raw honeypot HTTP stream is not published, so this uses the "
                     "per actor feature vectors that ship with the dataset")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--check", action="store_true", help="write nothing")
    args = ap.parse_args(argv)

    populations = {
        "ai_agent": agent_streams(),
        "tool_scanner": scanner_streams(),
        "crawler": crawler_streams(),
    }

    report = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "thresholds": {
            "retry_same_endpoint_after_failure": {"min_retries": RETRY_MIN,
                                                  "min_retry_rate": RETRY_RATE},
            "deep_and_broad": {"min_requests": PROFILE_MIN_REQUESTS,
                                "min_mean_depth": PROFILE_MIN_DEPTH,
                                "min_distinct_paths": PROFILE_MIN_DISTINCT},
            "auth_endpoint_share": {"min_requests": PROFILE_MIN_REQUESTS,
                                    "min_auth_share": PROFILE_MIN_AUTH_SHARE},
        },
        "populations": {},
    }

    print("%-14s %-7s %-16s %-16s %-16s" % ("population", "actors",
                                           "retry", "deep_and_broad", "auth_share"))
    for name, streams in populations.items():
        entry = {query: evaluate(streams, function) for query, function in QUERIES.items()}
        report["populations"][name] = entry
        print("%-14s %-7d %-16s %-16s %-16s" % (
            name, entry["retry_same_endpoint_after_failure"]["actors"],
            "%d (%.0f%%)" % (entry["retry_same_endpoint_after_failure"]["selected"],
                             100 * entry["retry_same_endpoint_after_failure"]["selection_rate"]),
            "%d (%.0f%%)" % (entry["deep_and_broad"]["selected"],
                             100 * entry["deep_and_broad"]["selection_rate"]),
            "%d (%.0f%%)" % (entry["auth_endpoint_share"]["selected"],
                             100 * entry["auth_endpoint_share"]["selection_rate"])))

    actors = honeypot_actors()
    report["populations"]["real_attacker"] = {
        "auth_endpoint_share": honeypot_auth_share(actors)}
    entry = report["populations"]["real_attacker"]["auth_endpoint_share"]
    print("%-14s %-7d %-16s %-16s %-16s" % (
        "real_attacker", entry["actors"], "not evaluated",
        "not evaluated", "%d (%.0f%%)" % (entry["selected"], 100 * entry["selection_rate"])))

    print("")
    if not args.check:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n",
                       encoding="utf-8")
        print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
