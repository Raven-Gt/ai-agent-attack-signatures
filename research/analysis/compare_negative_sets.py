# -*- coding: utf-8 -*-
"""Compare the published negative set with the class-split rebuild of it.

Three artefacts are compared:

  * the published negative set that ships with the repository
    (data/negative/honeypot/actors.jsonl.gz - 68,874 protocol-level session actors),
  * the per-honeypot export that was cut on 2026-12-02 before events.actor_class existed
    (\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_*.jsonl),
  * the rebuild (research/analysis/export_actors_by_class.py): a mixed set that keeps every
    class and a clean set that keeps only actor_class='real_attacker'.

The script prints the comparison and writes a JSON summary.  Every number it prints comes
from the files it reads, so it can be re-run on any machine that has them.

Usage:

    python research/analysis/compare_negative_sets.py \
        --published data/negative/honeypot/actors.jsonl.gz \
        --old-dir \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90 \
        --mixed \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_mixed_allclasses.jsonl.gz \
        --clean \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_clean_realattacker.jsonl.gz \
        --out \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/negative_set_comparison.json
"""
from __future__ import annotations

import argparse
import collections
import gzip
import io
import json
import os
import sys
from pathlib import Path

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]


def is_gzip(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == bytes([31, 139])
    except Exception:
        return False


def load_actors(path):
    opener = gzip.open if is_gzip(path) else io.open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except Exception:
                continue
            if isinstance(record, dict):
                yield record


def tally(records):
    """Actor / request / command counts, per honeypot and per class."""
    out = {
        "actors": 0,
        "requests": 0,
        "commands": 0,
        "events": 0,
        "ips": set(),
        "by_honeypot": collections.defaultdict(lambda: collections.Counter()),
        "by_class": collections.defaultdict(lambda: collections.Counter()),
        "by_honeypot_class": collections.defaultdict(lambda: collections.Counter()),
        "requests_per_actor": [],
        "classes_of_actor": collections.Counter(),
    }
    for record in records:
        out["actors"] += 1
        out["requests"] += record.get("n_requests") or len(record.get("request_uris") or [])
        out["commands"] += record.get("n_commands") or 0
        out["events"] += record.get("n_events") or 0
        if record.get("src_ip"):
            out["ips"].add(record["src_ip"])
        out["requests_per_actor"].append(record.get("n_requests") or 0)
        honeypot = record.get("source") or record.get("honeypot") or "?"
        bucket = out["by_honeypot"][honeypot]
        bucket["actors"] += 1
        bucket["requests"] += record.get("n_requests") or 0
        bucket["commands"] += record.get("n_commands") or 0
        classes = record.get("actor_classes") or {}
        if not classes:
            classes = {"unclassified": 1}
        for name, count in classes.items():
            out["by_class"][name]["events"] += count
            out["by_class"][name]["actors"] += 1
            out["by_honeypot_class"]["%s|%s" % (honeypot, name)]["actors"] += 1
            out["by_honeypot_class"]["%s|%s" % (honeypot, name)]["events"] += count
        out["classes_of_actor"][max(classes.items(), key=lambda kv: kv[1])[0]] += 1
    return out


def show(title, data):
    print()
    print("  %s" % title)
    print("    actors   : %d" % data["actors"])
    print("    requests : %d" % data["requests"])
    print("    commands : %d" % data["commands"])
    print("    events   : %d" % data["events"])
    print("    ips      : %d" % len(data["ips"]))
    print("    per honeypot:")
    for honeypot in sorted(data["by_honeypot"]):
        row = data["by_honeypot"][honeypot]
        print("      %-11s actors %7d  requests %7d  commands %8d"
              % (honeypot, row["actors"], row["requests"], row["commands"]))
    if data["by_class"]:
        print("    per actor_class:")
        for name in sorted(data["by_class"]):
            row = data["by_class"][name]
            print("      %-16s actors %7d  events %8d"
                  % (name, row["actors"], row["events"]))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Compare the published negative set with the class-split rebuild.")
    parser.add_argument("--published", default=str(ROOT / "data" / "negative" / "honeypot"
                                                   / "actors.jsonl.gz"))
    parser.add_argument("--old-dir", default=None,
                        help="directory holding the pre-split actors_*.jsonl export")
    parser.add_argument("--mixed", required=True)
    parser.add_argument("--clean", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    published = list(load_actors(args.published))
    mixed = list(load_actors(args.mixed))
    clean = list(load_actors(args.clean))

    old = []
    if args.old_dir and os.path.isdir(args.old_dir):
        for name in sorted(os.listdir(args.old_dir)):
            if name.startswith("actors_") and name.endswith(".jsonl"):
                old.extend(load_actors(os.path.join(args.old_dir, name)))

    print("=" * 74)
    print("NEGATIVE SET COMPARISON")
    print("=" * 74)
    show("PUBLISHED session set  (%s)" % args.published, tally(published))
    if old:
        show("PRE-SPLIT per-honeypot export  (%s)" % args.old_dir, tally(old))
    show("REBUILT MIXED set  (every class, synthetic removed)", tally(mixed))
    show("REBUILT CLEAN set  (actor_class='real_attacker', synthetic removed)", tally(clean))

    # ---- what is left of the published set ------------------------------
    print()
    print("  WHAT SURVIVES THE SPLIT")
    mixed_by_session = {}
    for record in mixed:
        if record.get("segmentation") == "session":
            mixed_by_session["%s|%s" % (record.get("source"), record.get("actor_id"))] = record
    real_sessions = 0
    unmatched = 0
    for record in published:
        key = "%s|a_%s_%s" % (record.get("honeypot"), record.get("honeypot"),
                              record.get("session_id"))
        found = mixed_by_session.get(key)
        if found is None:
            unmatched += 1
            continue
        classes = found.get("actor_classes") or {}
        if any(name == "real_attacker" for name in classes):
            real_sessions += 1
    print("    published session actors                      : %d" % len(published))
    print("    ... matched in the rebuilt mixed set          : %d" % (len(published) - unmatched))
    print("    ... of which contain a real_attacker event    : %d" % real_sessions)
    print("    clean-set actors                              : %d" % len(clean))
    print("    clean-set source addresses                    : %d"
          % len(set(r.get("src_ip") for r in clean if r.get("src_ip"))))

    # ---- detail of the clean set ----------------------------------------
    print()
    print("  CLEAN SET DETAIL")
    per_honeypot = collections.Counter(r.get("source") for r in clean)
    for honeypot, count in sorted(per_honeypot.items()):
        print("    %-11s actors %6d" % (honeypot, count))
    uas = collections.Counter()
    for record in clean:
        for ua, count in (record.get("user_agents") or {}).items():
            uas[ua] += count
    print("    user agents (%d distinct):" % len(uas))
    for ua, count in uas.most_common(12):
        print("      %6d  %s" % (count, ua[:88]))
    per_actor = sorted(r.get("n_requests") or 0 for r in clean)
    if per_actor:
        print("    requests per actor: median %d  p90 %d  max %d"
              % (per_actor[len(per_actor) // 2], per_actor[int(len(per_actor) * 0.9)],
                 per_actor[-1]))
    ips = collections.Counter(r.get("src_ip") for r in clean)
    print("    top source addresses:")
    for ip, count in ips.most_common(8):
        print("      %-16s %5d actors" % (ip, count))
    countries = collections.Counter()
    for record in clean:
        for country in (record.get("countries") or []):
            countries[country] += 1
    print("    countries: %s" % dict(countries.most_common(8)))

    summary = {
        "published_session_actors": len(published),
        "published_matched_in_rebuild": len(published) - unmatched,
        "published_actors_with_real_attacker_event": real_sessions,
        "pre_split_export_actors": len(old),
        "rebuilt_mixed_actors": len(mixed),
        "rebuilt_clean_actors": len(clean),
        "rebuilt_clean_requests": sum(r.get("n_requests") or 0 for r in clean),
        "rebuilt_clean_commands": sum(r.get("n_commands") or 0 for r in clean),
        "rebuilt_clean_source_addresses": len(set(r.get("src_ip") for r in clean
                                                  if r.get("src_ip"))),
    }
    if args.out:
        path = os.path.abspath(args.out)
        with io.open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(summary, ensure_ascii=False, indent=1))
        print()
        print("wrote %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
