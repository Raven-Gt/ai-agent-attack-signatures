# -*- coding: utf-8 -*-
"""Rebuild the honeypot behavioural actors from the collector database, split by actor_class.

The negative sample set that we ship (data/negative/honeypot/actors.jsonl.gz and the
per-honeypot actors_*.jsonl files in the data folder) was exported *before* the
events.actor_class column existed.  It therefore contains three different populations
mixed together:

  * scanner       - automated internet scanning (95.2% of all events),
  * self_test     - our own business simulation (aurelia) and self-test traffic,
  * real_attacker - what we actually want to publish as "a person at the keyboard".

This script rebuilds the actors from the collector database (the events table of
/opt/raven-honeynet/data/honeynet.sqlite3) with two changes:

  1. Selection by actor_class.  The event rows are selected by their class, so a clean
     set (real_attacker only) and a mixed set (every class) are produced from the same
     code path and can be compared row by row.

  2. Per-actor rejection of synthetic traffic that cannot be seen per event.  A single
     event cannot be called synthetic, but an actor can: the business simulation writes
     every request of an actor with one identical timestamp, walks a counter sequence of
     paths, and its juice-shop side sends no User-Agent at all.  Three rules reject such
     actors:

       R1 same_timestamp    - every request of the actor carries one identical timestamp
       R2 counter_paths     - the request paths form a counter sequence (/x/0, /x/1, ...)
       R3 empty_user_agent  - the actor sent no User-Agent at all (HTTP actors only; an
                              SSH/Telnet session has no User-Agent by protocol)

The database is 2.3 GB, so the events are streamed in batches with keyset pagination and
only per-actor aggregates are kept in memory.  The database is opened read-only; nothing
in the collector is written or deleted.

Usage (on the collector, read-only):

    python3 research/analysis/export_actors_by_class.py --db /opt/raven-honeynet/data/honeynet.sqlite3 --out /tmp/actor_export_out

Outputs (in --out):

    actors_mixed_allclasses.jsonl.gz    actors of every class, synthetic-free
    actors_clean_realattacker.jsonl.gz  actors of class real_attacker, synthetic-free
    actors_by_class_summary.json        machine-readable comparison of the two sets

Every number quoted in the write-up of this work comes from this script or from
research/analysis/analyze_ssh_population.py.
"""
from __future__ import annotations

import argparse
import base64
import collections
import gzip
import io
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

DEFAULT_DB = "/opt/raven-honeynet/data/honeynet.sqlite3"

# ---------------------------------------------------------------------------
# Segmentation policy
# ---------------------------------------------------------------------------
# The published negative set (data/negative/honeypot/actors.jsonl.gz) is built on the
# honeypot's own protocol-level session id.  HTTP sensors have no session concept, so the
# project convention for them is "source address + 10 minute window"
# (data/negative/honeypot/actors_http_aliyun.jsonl).  This script uses exactly that
# scheme, so the rebuilt set is directly comparable with the published numbers.

#: honeypots whose sensor reports a protocol-level session id
SESSION_HONEYPOTS = ("cowrie", "adbhoney", "dionaea")

#: the User-Agent header names the collector understands.  Note that
#: "user-agent_browser" is a *browser family* ("Chrome", "Other"), not a User-Agent
#: header value, so it must not be used to decide whether a client sent a User-Agent.
UA_KEYS = ("user_agent", "user-agent", "http_user_agent", "useragent",
           "header_user-agent", "user-agent_browser")

#: the fields that really carry a User-Agent header value
UA_HEADER_KEYS = ("header_user-agent", "user-agent", "user_agent", "http_user_agent",
                  "useragent")

#: a counter path looks like "/x/0", "/x/1" - a prefix plus a trailing integer
COUNTER_RE = re.compile(r"^(.*?)(\d+)$")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_ts(value):
    """Parse the collector's ISO timestamp; return a naive UTC datetime or None."""
    if not value:
        return None
    text = str(value)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.replace(tzinfo=None) - dt.utcoffset()
    return dt


def user_agent_of(raw):
    """The User-Agent as the collector's classifier sees it (same key order)."""
    if not isinstance(raw, dict):
        return ""
    for key in UA_KEYS:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    for value in raw.values():
        if isinstance(value, dict):
            for key in UA_KEYS:
                inner = value.get(key)
                if isinstance(inner, str) and inner.strip():
                    return inner.strip()
    return ""


def broad_user_agent_of(raw):
    """The User-Agent a human would look at.

    Broader than user_agent_of: it also decodes the business simulator's gzip+base64
    user_agent_b64 field and the juice-shop headers_json blob, so "no User-Agent" really
    means "the client sent none", not "we did not look in the right field".
    """
    if not isinstance(raw, dict):
        return ""
    for key in UA_HEADER_KEYS:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    blob = raw.get("user_agent_b64")
    if isinstance(blob, str) and blob.strip():
        try:
            decoded = gzip.decompress(base64.b64decode(blob)).decode("utf-8", "replace")
            if decoded.strip():
                return decoded.strip()
        except Exception:
            pass
    headers = raw.get("headers_json")
    if isinstance(headers, str) and headers.strip():
        try:
            parsed = json.loads(headers)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            for key, value in parsed.items():
                if str(key).lower() in ("user-agent", "user_agent", "http_user_agent"):
                    if isinstance(value, str) and value.strip():
                        return value.strip()
    family = raw.get("ua_family")
    if isinstance(family, str) and family.strip():
        return family.strip()
    return ""


def is_counter_sequence(paths):
    """True when the paths of an actor walk a counter (/x/0, /x/1, ...).

    The rule is deliberately strict: the paths must share one prefix, their trailing
    integers must form a contiguous run, and they must cover at least 90% of the actor's
    requests.  A human browsing /item/1, /item/2 happens to look like this, so the rule is
    reported as a rejection reason and never applied silently.
    """
    if len(paths) < 3:
        return False
    buckets = collections.defaultdict(list)
    for path in paths:
        match = COUNTER_RE.match(path or "")
        if not match:
            continue
        prefix, digits = match.group(1), int(match.group(2))
        buckets[prefix].append(digits)
    best_prefix, best_numbers = None, []
    for prefix, numbers in buckets.items():
        if len(numbers) > len(best_numbers):
            best_prefix, best_numbers = prefix, numbers
    if not best_prefix or len(best_numbers) < 3:
        return False
    if len(best_numbers) < 0.9 * len(paths):
        return False
    lo, hi = min(best_numbers), max(best_numbers)
    return (hi - lo + 1) == len(set(best_numbers))


# ---------------------------------------------------------------------------
# per-actor aggregate
# ---------------------------------------------------------------------------
class Actor(object):
    __slots__ = ("honeypot", "segmentation", "key", "src_ips", "countries", "nodes",
                 "n_events", "n_commands", "n_requests", "t_start", "t_end",
                 "event_types", "user_agents", "commands", "request_uris",
                 "request_times", "classes", "ua_present", "synthetic_reason",
                 "synthetic_hits", "command_times", "ua_classifier_only")

    def __init__(self, honeypot, segmentation, key):
        self.honeypot = honeypot
        self.segmentation = segmentation
        self.key = key
        self.src_ips = set()
        self.countries = set()
        self.nodes = set()
        self.n_events = 0
        self.n_commands = 0
        self.n_requests = 0
        self.t_start = None
        self.t_end = None
        self.event_types = collections.Counter()
        self.user_agents = collections.Counter()
        self.commands = []
        self.request_uris = []
        self.request_times = set()
        self.classes = collections.Counter()
        self.ua_present = False
        self.synthetic_reason = None
        self.synthetic_hits = []
        self.command_times = []
        self.ua_classifier_only = 0

    # -- synthetic rejection ------------------------------------------------
    def synthetic_reasons(self, same_ts_min=2):
        """All synthetic-traversal reasons that apply to this actor (priority order)."""
        reasons = []
        if self.n_requests >= same_ts_min and len(self.request_times) == 1:
            reasons.append("same_timestamp")
        if is_counter_sequence(self.request_uris):
            reasons.append("counter_paths")
        if self.n_requests >= 1 and not self.ua_present:
            reasons.append("empty_user_agent")
        return reasons

    def classify_synthetic(self, same_ts_min=2):
        """Return the primary synthetic-traversal reason for this actor, or None."""
        reasons = self.synthetic_reasons(same_ts_min)
        return reasons[0] if reasons else None

    # -- timing -------------------------------------------------------------
    def timing(self):
        """(span in seconds, median gap between consecutive commands in seconds)."""
        if not self.t_start or not self.t_end:
            return None, None
        try:
            start = datetime.fromisoformat(str(self.t_start).replace("Z", "+00:00"))
            end = datetime.fromisoformat(str(self.t_end).replace("Z", "+00:00"))
        except ValueError:
            return None, None
        span = (end - start).total_seconds()
        gap = None
        stamps = []
        for value in self.command_times:
            try:
                stamps.append(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
            except ValueError:
                continue
        if len(stamps) >= 2:
            stamps.sort()
            gaps = [(stamps[i + 1] - stamps[i]).total_seconds()
                    for i in range(len(stamps) - 1)]
            gaps.sort()
            gap = gaps[len(gaps) // 2]
        return span, gap

    # -- serialisation ------------------------------------------------------
    def to_dict(self):
        span, gap = self.timing()
        return {
            "actor_id": "a_%s_%s" % (self.honeypot, self.key),
            "actor_class": "honeypot_%s" % self.honeypot,
            "source": self.honeypot,
            "segmentation": self.segmentation,
            "src_ip": sorted(self.src_ips)[0] if self.src_ips else "",
            "n_ips": len(self.src_ips),
            "countries": sorted(self.countries),
            "nodes": sorted(self.nodes),
            "n_events": self.n_events,
            "n_actions": self.n_commands + self.n_requests,
            "n_commands": self.n_commands,
            "n_requests": self.n_requests,
            "t_start": self.t_start,
            "t_end": self.t_end,
            "span_s": span,
            "cmd_gap_median_s": gap,
            "event_types": dict(self.event_types),
            "user_agents": dict(self.user_agents),
            "actor_classes": dict(self.classes),
            "commands": self.commands,
            "request_uris": self.request_uris,
        }


# ---------------------------------------------------------------------------
# streaming
# ---------------------------------------------------------------------------
SELECT_COLUMNS = (
    "id, node, honeypot, event_time, src_ip, event_type, command, request_uri, "
    "session_id, country, actor_class, raw_json"
)


def iter_events(db, classes, batch):
    """Stream the events table in batches (keyset pagination on the primary key)."""
    clauses = ["id > ?"]
    if classes:
        clauses.append("actor_class in (%s)" % ",".join("?" * len(classes)))
    sql = ("select " + SELECT_COLUMNS + " from events where "
           + " and ".join(clauses) + " order by id limit ?")
    last = -1
    while True:
        params = [last] + list(classes or []) + [batch]
        rows = db.execute(sql, tuple(params)).fetchall()
        if not rows:
            break
        for row in rows:
            yield row
        last = rows[-1][0]


def build_actors(db, classes, batch, window_minutes, progress=True):
    """Aggregate the selected events into behavioural actors."""
    actors = {}
    started = time.time()
    seen = 0
    for row in iter_events(db, classes, batch):
        (eid, node, honeypot, event_time, src_ip, event_type, command, request_uri,
         session_id, country, actor_class, raw_json) = row
        seen += 1
        raw = None
        try:
            raw = json.loads(raw_json)
        except Exception:
            raw = None

        # ---- actor key -------------------------------------------------
        if honeypot in SESSION_HONEYPOTS and session_id:
            segmentation, key = "session", session_id
        else:
            stamp = parse_ts(event_time)
            if stamp is None:
                bucket = "0000"
            else:
                minute = (stamp.minute // window_minutes) * window_minutes
                bucket = stamp.strftime("%Y%m%dT%H") + "%02d" % minute
            segmentation = "ip_window"
            key = "%s_%s" % ((src_ip or "unknown").replace(":", "-"), bucket)

        actor = actors.get(key)
        if actor is None:
            actor = Actor(honeypot, segmentation, key)
            actors[key] = actor

        # ---- accumulate -------------------------------------------------
        actor.n_events += 1
        actor.src_ips.add(src_ip or "")
        if country:
            actor.countries.add(country)
        actor.nodes.add(node or "")
        actor.classes[actor_class] += 1
        if event_type:
            actor.event_types[event_type] += 1
        if event_time:
            if actor.t_start is None or event_time < actor.t_start:
                actor.t_start = event_time
            if actor.t_end is None or event_time > actor.t_end:
                actor.t_end = event_time
        if command:
            actor.n_commands += 1
            actor.commands.append(command)
            if event_time:
                actor.command_times.append(event_time)
        if request_uri:
            actor.n_requests += 1
            actor.request_uris.append(request_uri)
            if event_time:
                actor.request_times.add(event_time)
        ua = broad_user_agent_of(raw) if raw else ""
        if ua:
            actor.ua_present = True
            actor.user_agents[ua] += 1
        elif raw and user_agent_of(raw):
            # the collector's classifier sees a User-Agent here, but the only field it
            # found is the browser family ("Other"), i.e. the client sent no User-Agent
            actor.ua_classifier_only += 1
        if progress and seen % 200000 == 0:
            print("    ... %d events, %d actors, %.0fs" % (seen, len(actors),
                                                           time.time() - started), flush=True)
    return actors, seen


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------
def write_actors(path, actors):
    path = os.path.abspath(path)
    opener = gzip.open if path.endswith(".gz") else io.open
    written = 0
    with opener(path, "wt", encoding="utf-8") as handle:
        for actor in actors:
            if actor.synthetic_reason:
                continue
            handle.write(json.dumps(actor.to_dict(), ensure_ascii=False) + "\n")
            written += 1
    return written


def summarise(actors):
    """Aggregate statistics of a set of actors."""
    stats = {
        "actors": len(actors),
        "events": 0,
        "requests": 0,
        "commands": 0,
        "by_honeypot": collections.defaultdict(lambda: collections.Counter()),
        "by_class": collections.defaultdict(lambda: collections.Counter()),
        "by_honeypot_class": collections.defaultdict(lambda: collections.Counter()),
        "by_segmentation": collections.defaultdict(lambda: collections.Counter()),
        "synthetic": collections.Counter(),
        "rule_hits": collections.Counter(),
        "ua_classifier_only_events": 0,
    }
    for actor in actors.values():
        stats["events"] += actor.n_events
        stats["requests"] += actor.n_requests
        stats["commands"] += actor.n_commands
        hp = stats["by_honeypot"][actor.honeypot]
        hp["actors"] += 1
        hp["events"] += actor.n_events
        hp["requests"] += actor.n_requests
        hp["commands"] += actor.n_commands
        stats["ua_classifier_only_events"] += actor.ua_classifier_only
        seg = stats["by_segmentation"][actor.segmentation]
        seg["actors"] += 1
        seg["events"] += actor.n_events
        seg["requests"] += actor.n_requests
        if actor.synthetic_reason:
            stats["synthetic"][actor.synthetic_reason] += 1
        for reason in actor.synthetic_hits:
            stats["rule_hits"][reason] += 1
        for cls, count in actor.classes.items():
            stats["by_class"][cls]["events"] += count
            stats["by_class"][cls]["actors"] += 1
            stats["by_class"][cls]["requests"] += actor.n_requests
            stats["by_class"][cls]["commands"] += actor.n_commands
            key = "%s|%s" % (actor.honeypot, cls)
            bucket = stats["by_honeypot_class"][key]
            bucket["actors"] += 1
            bucket["events"] += count
    return stats


def print_set(name, stats, baseline=None, written=None):
    print()
    print("  %s" % name)
    print("    actors built    : %d" % stats["actors"])
    if written is not None:
        print("    actors written  : %d  (rejected as synthetic: %d)"
              % (written, stats["actors"] - written))
    print("    requests : %d" % stats["requests"])
    print("    commands : %d" % stats["commands"])
    print("    events   : %d" % stats["events"])
    if stats["synthetic"]:
        print("    primary rejection reason: %s" % dict(stats["synthetic"]))
    if stats["rule_hits"]:
        print("    every rule that fires (an actor may trip several): %s"
              % dict(stats["rule_hits"]))
    print("    events whose User-Agent the collector saw but the client never sent: %d"
          % stats["ua_classifier_only_events"])
    print("    per segmentation:")
    for seg in sorted(stats["by_segmentation"]):
        row = stats["by_segmentation"][seg]
        print("      %-11s actors %7d  requests %7d  events %8d"
              % (seg, row["actors"], row["requests"], row["events"]))
    print("    per honeypot:")
    for hp in sorted(stats["by_honeypot"]):
        row = stats["by_honeypot"][hp]
        print("      %-11s actors %7d  requests %7d  commands %8d  events %8d"
              % (hp, row["actors"], row["requests"], row["commands"], row["events"]))
    if baseline:
        print("    vs %s: actors %+d (%.2f%%)  requests %+d (%.2f%%)"
              % (baseline[0],
                 stats["actors"] - baseline[1],
                 100.0 * (stats["actors"] - baseline[1]) / max(1, baseline[1]),
                 stats["requests"] - baseline[2],
                 100.0 * (stats["requests"] - baseline[2]) / max(1, baseline[2])))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Rebuild honeypot behavioural actors from the collector database, "
                    "split by actor_class and free of synthetic traffic.")
    parser.add_argument("--db", default=DEFAULT_DB,
                        help="collector sqlite database (read-only)")
    parser.add_argument("--out", required=True,
                        help="output directory for the two actor sets and the summary")
    parser.add_argument("--batch", type=int, default=20000,
                        help="rows fetched per batch (default 20000)")
    parser.add_argument("--window-minutes", type=int, default=10,
                        help="IP segmentation window for HTTP sensors (default 10 min)")
    parser.add_argument("--same-ts-min", type=int, default=2,
                        help="minimum number of requests before the identical-timestamp "
                             "rule may fire (default 2)")
    parser.add_argument("--prefix", default="actors",
                        help="file name prefix (default 'actors')")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.out):
        os.makedirs(args.out)

    db = sqlite3.connect("file:%s?mode=ro" % args.db, uri=True)
    db.execute("PRAGMA busy_timeout=120000")

    total_events = db.execute("select count(*) from events").fetchone()[0]
    print("database : %s" % args.db)
    print("events   : %d" % total_events)

    results = {}
    for set_name, classes in (("mixed", None), ("clean", ["real_attacker"])):
        print()
        print("building set '%s' (actor_class=%s) ..."
              % (set_name, ",".join(classes) if classes else "all classes"))
        actors, seen = build_actors(db, classes, args.batch, args.window_minutes)
        print("  %d events aggregated into %d actors" % (seen, len(actors)))
        for actor in actors.values():
            actor.synthetic_hits = actor.synthetic_reasons(args.same_ts_min)
            actor.synthetic_reason = (actor.synthetic_hits[0] if actor.synthetic_hits
                                      else None)
        stats = summarise(actors)
        results[set_name] = (actors, stats)

    mixed_actors, mixed_stats = results["mixed"]
    clean_actors, clean_stats = results["clean"]

    print()
    print("=" * 72)
    print("COMPARISON")
    print("=" * 72)
    n_mixed_kept = sum(1 for a in mixed_actors.values() if not a.synthetic_reason)
    n_clean_kept = sum(1 for a in clean_actors.values() if not a.synthetic_reason)
    print_set("MIXED set  (every actor_class, synthetic traffic removed)", mixed_stats,
              written=n_mixed_kept)
    print_set("CLEAN set  (actor_class='real_attacker', synthetic traffic removed)",
              clean_stats, baseline=("the mixed set", mixed_stats["actors"],
                                     mixed_stats["requests"]),
              written=n_clean_kept)
    print()
    print("  class breakdown of the mixed set (events / actors / requests / commands):")
    for cls in sorted(mixed_stats["by_class"]):
        row = mixed_stats["by_class"][cls]
        print("    %-16s events %8d  actors %7d  requests %7d  commands %8d"
              % (cls, row["events"], row["actors"], row["requests"], row["commands"]))
    print()
    print("  honeypot x class (actors / events):")
    for key in sorted(mixed_stats["by_honeypot_class"]):
        hp, cls = key.split("|", 1)
        row = mixed_stats["by_honeypot_class"][key]
        print("    %-11s %-16s actors %7d  events %8d" % (hp, cls, row["actors"], row["events"]))

    # ---- write the two sets -------------------------------------------
    mixed_path = os.path.join(args.out, "%s_mixed_allclasses.jsonl.gz" % args.prefix)
    clean_path = os.path.join(args.out, "%s_clean_realattacker.jsonl.gz" % args.prefix)
    n_mixed = write_actors(mixed_path, mixed_actors.values())
    n_clean = write_actors(clean_path, clean_actors.values())
    print()
    print("wrote %s (%d actors)" % (mixed_path, n_mixed))
    print("wrote %s (%d actors)" % (clean_path, n_clean))

    # ---- machine readable summary --------------------------------------
    def plain(stats):
        return {
            "actors": stats["actors"],
            "events": stats["events"],
            "requests": stats["requests"],
            "commands": stats["commands"],
            "synthetic_rejected": dict(stats["synthetic"]),
            "synthetic_rule_hits": dict(stats["rule_hits"]),
            "events_with_classifier_only_user_agent": stats["ua_classifier_only_events"],
            "by_honeypot": {k: dict(v) for k, v in stats["by_honeypot"].items()},
            "by_class": {k: dict(v) for k, v in stats["by_class"].items()},
            "by_segmentation": {k: dict(v) for k, v in stats["by_segmentation"].items()},
        }

    summary = {
        "database": args.db,
        "database_events": total_events,
        "window_minutes": args.window_minutes,
        "same_timestamp_min_requests": args.same_ts_min,
        "mixed": plain(mixed_stats),
        "clean": plain(clean_stats),
        "files": {"mixed": mixed_path, "clean": clean_path},
    }
    summary_path = os.path.join(args.out, "%s_by_class_summary.json" % args.prefix)
    with io.open(summary_path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(summary, ensure_ascii=False, indent=1))
    print("wrote %s" % summary_path)
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
