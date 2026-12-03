# -*- coding: utf-8 -*-
"""Re-derive the SSH (cowrie) population and decide what of it survives the scanner split.

The published SSH measurements come from the cowrie sensor: 63,431 behavioural actors built
from 238,440 commands, of which 6,696 actors have at least three commands, and the F14
command-line feature family is calibrated on that 6,696 (median unique-command ratio 1.0,
median pipe ratio 0.25, median chain ratio 0.5789).

Since the collector gained the events.actor_class column, every cowrie event can be labelled.
This script reads an actor export (the output of research/analysis/export_actors_by_class.py)
and answers three questions:

  1. How much of the SSH population is left once the scanners are removed?
  2. What do the published measurements become on what is left?
  3. Is the SSH population - even before the split - made of people or of scripts?

The F14 features are the repository's own implementation
(research/engine/cmd_features.py), so the numbers are comparable with the published ones.

Usage:

    python research/analysis/analyze_ssh_population.py \
        --actors \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_mixed_allclasses.jsonl.gz \
        --out \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/ssh_population_summary.json
"""
from __future__ import annotations

import argparse
import collections
import gzip
import io
import json
import os
import re
import statistics
import sys
from pathlib import Path

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.cmd_features import f14_command_actor

#: the published population that the F14 family was calibrated on
PUBLISHED_ACTORS = 63431
PUBLISHED_COMMANDS = 238440          # as quoted in measure_command_features.py
PUBLISHED_ACTORS_GE3 = 6696
PUBLISHED_MIN_COMMANDS = 3

#: fingerprints of the IoT botnet campaigns that dominate the cowrie sensor
BOTNET_MARKERS = (
    "busybox",
    "hisilicon",
    "chmod 777",
    "/bin/busybox",
    "enable",
    "shell",
    "wget ",
    "tftp",
    "curl ",
    "chattr",
    "rm -rf",
)

#: the telnet/SSH brute-force prologue every scripted scanner starts with
BRUTE_PROLOGUE = ("sh", "shell", "enable", "system", "busybox", "/bin/busybox", "sh ")

NUMBER_RE = re.compile(r"\d+")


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


def normalise(command):
    """A command template: numbers are collapsed so that replayed scripts match."""
    return NUMBER_RE.sub("#", (command or "").strip().lower())


def template_of(record):
    return tuple(normalise(c) for c in (record.get("commands") or []))


def class_of(record):
    classes = record.get("actor_classes") or {}
    if not classes:
        return "unknown"
    return max(classes.items(), key=lambda kv: kv[1])[0]


def summarise_features(rows):
    """Median / p90 of the F14 features over a list of actors."""
    if not rows:
        return {}
    keys = ["f14_cmd_unique_ratio", "f14_verb_entropy", "f14_top_verb_ratio",
            "f14_pipe_ratio", "f14_redirect_ratio", "f14_chain_ratio", "f14_cd_ratio",
            "f14_recon_ratio", "f14_cred_ratio", "f14_persist_ratio",
            "f14_destructive_ratio", "f14_interactive_ratio"]
    out = {}
    for key in keys:
        values = sorted(row["features"].get(key, 0.0) for row in rows)
        out[key] = {
            "median": values[len(values) // 2],
            "p90": values[int(len(values) * 0.9)],
            "max": values[-1],
        }
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Re-derive the SSH (cowrie) population from an actor export and "
                    "decide what survives the actor_class split.")
    parser.add_argument("--actors", nargs="+", required=True,
                        help="actor export(s) produced by export_actors_by_class.py")
    parser.add_argument("--out", default=None,
                        help="optional path for a JSON summary")
    parser.add_argument("--min-commands", type=int, default=PUBLISHED_MIN_COMMANDS,
                        help="command count that defines the calibrated population "
                             "(default 3)")
    args = parser.parse_args(argv)

    cowrie = []
    for path in args.actors:
        for record in load_actors(path):
            if record.get("source") == "cowrie":
                cowrie.append(record)

    total_actors = len(cowrie)
    total_commands = sum(len(r.get("commands") or []) for r in cowrie)
    total_events = sum(r.get("n_events") or 0 for r in cowrie)
    ips = set(r.get("src_ip") for r in cowrie if r.get("src_ip"))

    print("=" * 74)
    print("SSH (cowrie) POPULATION")
    print("=" * 74)
    print("  actors (sessions)      : %d" % total_actors)
    print("  commands               : %d" % total_commands)
    print("  events                 : %d" % total_events)
    print("  distinct source addrs : %d" % len(ips))
    print("  published figures      : %d actors / %d commands"
          % (PUBLISHED_ACTORS, PUBLISHED_COMMANDS))

    # ---- per class -----------------------------------------------------
    by_class = collections.defaultdict(lambda: {"actors": 0, "commands": 0, "events": 0})
    for record in cowrie:
        bucket = by_class[class_of(record)]
        bucket["actors"] += 1
        bucket["commands"] += len(record.get("commands") or [])
        bucket["events"] += record.get("n_events") or 0
    print()
    print("  per actor_class:")
    for name in sorted(by_class):
        bucket = by_class[name]
        print("    %-16s actors %7d  commands %8d  events %8d"
              % (name, bucket["actors"], bucket["commands"], bucket["events"]))

    scanners = by_class.get("scanner", {"actors": 0, "commands": 0, "events": 0})
    survivors = {k: v for k, v in by_class.items() if k not in ("scanner",)}
    surv_actors = sum(v["actors"] for v in survivors.values())
    surv_commands = sum(v["commands"] for v in survivors.values())
    print()
    print("  after removing the scanners:")
    print("    actors left   : %d  (of %d, %.3f%%)"
          % (surv_actors, total_actors, 100.0 * surv_actors / max(1, total_actors)))
    print("    commands left : %d  (of %d, %.3f%%)"
          % (surv_commands, total_commands, 100.0 * surv_commands / max(1, total_commands)))

    # ---- the calibrated population -------------------------------------
    ge = [r for r in cowrie if len(r.get("commands") or []) >= args.min_commands]
    ge_real = [r for r in ge if class_of(r) == "real_attacker"]
    print()
    print("  actors with >= %d commands : %d  (published: %d)"
          % (args.min_commands, len(ge), PUBLISHED_ACTORS_GE3))
    print("  ... of which real_attacker  : %d" % len(ge_real))

    scored = []
    for record in ge:
        features = f14_command_actor(record.get("commands") or [])
        if features:
            features["actor_id"] = record.get("actor_id")
            scored.append({"features": features, "record": record})
    print("  F14 feature family re-computed on that population:")
    feature_summary = summarise_features(scored)
    for key in ("f14_cmd_unique_ratio", "f14_verb_entropy", "f14_top_verb_ratio",
                "f14_pipe_ratio", "f14_redirect_ratio", "f14_chain_ratio"):
        row = feature_summary.get(key, {})
        print("    %-24s median %8.4f  p90 %8.4f  max %8.4f"
              % (key, row.get("median", 0.0), row.get("p90", 0.0), row.get("max", 0.0)))

    # ---- person or script? --------------------------------------------
    print()
    print("  IS THE SSH POPULATION MADE OF PEOPLE OR OF SCRIPTS?")
    templates = collections.Counter()
    for record in ge:
        templates[template_of(record)] += 1
    replayed = sum(count for count in templates.values() if count > 1)
    print("    distinct command templates among the >= %d command actors : %d"
          % (args.min_commands, len(templates)))
    print("    actors that replay a template seen in another actor        : %d (%.1f%%)"
          % (replayed, 100.0 * replayed / max(1, len(ge))))

    botnet = 0
    prologue = 0
    for record in ge:
        commands = [normalise(c) for c in (record.get("commands") or [])]
        blob = " ".join(commands)
        if any(marker in blob for marker in BOTNET_MARKERS):
            botnet += 1
        if commands and commands[0].strip().split(" ")[0] in BRUTE_PROLOGUE:
            prologue += 1
    print("    actors carrying a botnet / brute-force fingerprint         : %d (%.1f%%)"
          % (botnet, 100.0 * botnet / max(1, len(ge))))
    print("    actors that open with the telnet brute-force prologue      : %d (%.1f%%)"
          % (prologue, 100.0 * prologue / max(1, len(ge))))

    gaps = [r.get("cmd_gap_median_s") for r in ge if r.get("cmd_gap_median_s") is not None]
    spans = [r.get("span_s") for r in ge if r.get("span_s") is not None]
    if gaps:
        gaps_sorted = sorted(gaps)
        print("    median gap between two commands (seconds)                  : %.2f"
              % gaps_sorted[len(gaps_sorted) // 2])
        print("    actors whose median command gap is under 1 second         : %d (%.1f%%)"
              % (sum(1 for g in gaps if g < 1.0), 100.0 * sum(1 for g in gaps if g < 1.0)
                 / max(1, len(gaps))))
    if spans:
        spans_sorted = sorted(spans)
        print("    median session length (seconds)                           : %.1f"
              % spans_sorted[len(spans_sorted) // 2])

    per_ip = collections.Counter(r.get("src_ip") for r in ge)
    print("    distinct source addresses behind them                      : %d" % len(per_ip))
    print("    addresses with 5 or more of these sessions                  : %d"
          % sum(1 for c in per_ip.values() if c >= 5))

    # human-like upper bound: a template nobody else used, no botnet marker,
    # and a median command gap of at least one second
    human_like = 0
    for record in ge:
        template = template_of(record)
        if templates[template] > 1:
            continue
        blob = " ".join(normalise(c) for c in (record.get("commands") or []))
        if any(marker in blob for marker in BOTNET_MARKERS):
            continue
        gap = record.get("cmd_gap_median_s")
        if gap is None or gap < 1.0:
            continue
        human_like += 1
    print()
    print("    upper bound on human-operated shell sessions in this corpus : %d"
          % human_like)

    summary = {
        "actors_file": args.actors,
        "cowrie_actors": total_actors,
        "cowrie_commands": total_commands,
        "cowrie_events": total_events,
        "cowrie_distinct_ips": len(ips),
        "published_actors": PUBLISHED_ACTORS,
        "published_commands": PUBLISHED_COMMANDS,
        "published_actors_ge3": PUBLISHED_ACTORS_GE3,
        "by_class": {k: dict(v) for k, v in by_class.items()},
        "after_scanner_removal": {"actors": surv_actors, "commands": surv_commands},
        "actors_ge_min_commands": len(ge),
        "actors_ge_min_commands_real_attacker": len(ge_real),
        "f14": feature_summary,
        "script_analysis": {
            "distinct_templates": len(templates),
            "replayed_actors": replayed,
            "botnet_fingerprint_actors": botnet,
            "brute_force_prologue_actors": prologue,
            "median_command_gap_s": (sorted(gaps)[len(gaps) // 2] if gaps else None),
            "median_session_span_s": (sorted(spans)[len(spans) // 2] if spans else None),
            "distinct_ips": len(per_ip),
            "ips_with_5plus_sessions": sum(1 for c in per_ip.values() if c >= 5),
            "human_like_upper_bound": human_like,
        },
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
