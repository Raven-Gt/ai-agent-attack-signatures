# -*- coding: utf-8 -*-
"""Detector for the honeypot's own sensor probe traffic inside the SSH command corpus.

Why this exists
---------------
The SSH sensor of the honeynet does not only record what a remote actor types: it also
*generates* its own diagnostic commands against the emulated shell to check that the
emulation still works. Those generated commands land in the same event stream as the
attacker's, so every command-side statistic computed over the raw corpus is inflated by
the sensor's own traffic.

The pattern
-----------
The sensor names every probe after a per-session nonce and a fixed set of check names:

    check_<32 lowercase hex>[_<check name>]

for example:

    printf '\n%s|%s\n' 'check_4acde4b119a657e040def5804b310b1e_small_control' \
           'check_4acde4b119a657e040def5804b310b1e'
    sh -c 'f_check_4acde4b119a657e040def5804b310b1e() { printf ... }; f_check_...'

The detector therefore keys on the nonce token itself:

    PROBE_TOKEN_RE = re.compile(r"check_[0-9a-f]{32}")

The nonce is 32 hex characters (an MD5-shaped id) and it is always followed by one of a
closed set of check names, or by the shell function prefix f_. Two independent facts
identify the traffic as the sensor's own:

1. It is generated. Collapsing the nonce (and the numbers that vary per probe) back to
   a placeholder turns 110,794 distinct commands into a few dozen fixed shapes. A human
   does not type "f_check_4acde4b119a657e040def5804b310b1e() { printf ... }".
2. It is diagnostic. The check names are the sensor's own functional probes (control
   echo, arithmetic, PID, positional parameters, shell function, stderr and exit code,
   pipe, process filter, transport round-trip) - a self-test battery, not an attack step.

The loose form "check_" (case-insensitive) selects exactly the same set of commands as
the tight token form on this corpus; the tight form is used because it cannot collide
with an attacker command that merely happens to contain the word check.

Usage:

    python -m research.analysis.probe_traffic_detector \
        --actors \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_cowrie.jsonl \
        --out   data/aggregate/probe_traffic_detector.json
"""
from __future__ import annotations

import argparse
import collections
import gzip
import io
import json
import re
import sys
from pathlib import Path

def _utf8_stdout():
    """Install one UTF-8 stdout wrapper and keep a reference to it.

    The wrapper owns the underlying buffer, so a second wrapper over the same buffer
    would break as soon as the first one is collected. Both this module and the probe
    detector it imports re-wrap stdout, so the wrapper is created once and shared.
    """
    out = getattr(sys, "__dsh_utf8_stdout__", None)
    if out is None:
        out = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        sys.__dsh_utf8_stdout__ = out
    sys.stdout = out


_utf8_stdout()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

#: the nonce token that names every sensor probe command
PROBE_TOKEN_RE = re.compile(r"check_[0-9a-f]{32}")

#: the looser form, kept to show that it selects the very same commands
PROBE_LOOSE_RE = re.compile(r"check_", re.IGNORECASE)

#: any run of digits, collapsed when a command shape is extracted
NUMBER_RE = re.compile(r"\d+")

#: the check names the sensor appends to the nonce
CHECK_NAMES = (
    "_small_control",
    "_small_math",
    "_small_pid",
    "_small_positional",
    "_small_function",
    "_small_done",
    "_function_value",
    "_transport_done",
    "_begin",
    "_arg1",
    "_arg2",
)

#: placeholders used when a command shape is extracted
NONCE_PLACEHOLDER = "<nonce>"
NUMBER_PLACEHOLDER = "<n>"


def is_probe_command(command):
    """True when the command is one of the honeypot sensor's own probes."""
    return bool(PROBE_TOKEN_RE.search(command or ""))


def split_commands(commands):
    """Split a command list into (probe commands, commands issued by the actor)."""
    probe, actor = [], []
    for command in commands or []:
        (probe if is_probe_command(command) else actor).append(command)
    return probe, actor


def probe_nonce(command):
    """The 32 hex nonce of a probe command, or None."""
    match = PROBE_TOKEN_RE.search(command or "")
    return match.group(0) if match else None


def command_template(command):
    """The command with the nonce collapsed - the shape the sensor emits."""
    return PROBE_TOKEN_RE.sub(NONCE_PLACEHOLDER, command or "")


def command_shape(command):
    """The command with the nonce and the varying numbers collapsed."""
    return NUMBER_RE.sub(NUMBER_PLACEHOLDER, command_template(command))


def is_gzip(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == bytes([31, 139])
    except Exception:
        return False


def load_actors(path):
    """Yield the actor records of an actor export (plain or gzipped JSONL)."""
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


def first_word(command):
    word = (command or "").strip().split(" ")[0]
    return word or ""


def analyse(actor_files, source=None):
    """Split every actor into probe traffic and actor traffic and account for both."""
    actors = []
    for path in actor_files:
        for record in load_actors(path):
            if source and record.get("source") != source:
                continue
            actors.append(record)

    total_commands = 0
    probe_commands = 0
    loose_commands = 0
    distinct_probe = set()
    templates = collections.Counter()
    shapes = collections.Counter()
    nonces = set()
    check_names = collections.Counter()
    actors_with_probe = 0
    actors_fully_probe = 0
    actors_mixed = 0
    actors_without_probe = 0
    probe_only_ips = collections.Counter()
    probe_ips = collections.Counter()
    actor_ips = collections.Counter()

    for record in actors:
        commands = record.get("commands") or []
        probe, actor = split_commands(commands)
        total_commands += len(commands)
        probe_commands += len(probe)
        ip = record.get("src_ip")
        if ip:
            actor_ips[ip] += 1
        if probe:
            actors_with_probe += 1
            if ip:
                probe_ips[ip] += 1
        if commands and not actor:
            actors_fully_probe += 1
            if ip:
                probe_only_ips[ip] += 1
        if probe and actor:
            actors_mixed += 1
        if not probe:
            actors_without_probe += 1
        for command in probe:
            distinct_probe.add(command)
            templates[command_template(command)] += 1
            shapes[command_shape(command)] += 1
            nonce = probe_nonce(command)
            if nonce:
                nonces.add(nonce)
            for name in CHECK_NAMES:
                if name in command:
                    check_names[name] += 1
        for command in commands:
            if PROBE_LOOSE_RE.search(command):
                loose_commands += 1

    return {
        "actor_files": list(actor_files),
        "source_filter": source,
        "actors_total": len(actors),
        "actors_with_commands": sum(1 for a in actors if a.get("commands")),
        "commands_total": total_commands,
        "probe_commands": probe_commands,
        "probe_command_share": (probe_commands / total_commands) if total_commands else 0.0,
        "probe_commands_loose_pattern": loose_commands,
        "probe_commands_distinct": len(distinct_probe),
        "probe_nonces_distinct": len(nonces),
        "probe_templates_distinct": len(templates),
        "probe_shapes_distinct": len(shapes),
        "probe_check_names": dict(check_names),
        "actors_with_probe_commands": actors_with_probe,
        "actors_fully_probe": actors_fully_probe,
        "actors_mixed_probe_and_actor": actors_mixed,
        "actors_without_probe_commands": actors_without_probe,
        "actors_remaining_after_removal": len(actors) - actors_fully_probe,
        "commands_remaining_after_removal": total_commands - probe_commands,
        "distinct_src_ips_total": len(actor_ips),
        "distinct_src_ips_with_probe": len(probe_ips),
        "probe_only_src_ips": len(probe_only_ips),
        "probe_only_src_ip_top": probe_only_ips.most_common(10),
        "probe_shape_top": shapes.most_common(40),
    }


def first_word_table(actor_files, source=None):
    """The most common first words with and without the probe traffic."""
    with_probe = collections.Counter()
    without_probe = collections.Counter()
    for path in actor_files:
        for record in load_actors(path):
            if source and record.get("source") != source:
                continue
            for command in record.get("commands") or []:
                word = first_word(command)
                if not word:
                    continue
                if is_probe_command(command):
                    with_probe[word] += 1
                else:
                    without_probe[word] += 1
    return {
        "with_probe_traffic": with_probe.most_common(15),
        "without_probe_traffic": without_probe.most_common(15),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detect and account for the honeypot sensor's own probe traffic.")
    parser.add_argument("--actors", nargs="+", required=True,
                        help="actor export(s) (plain or gzipped JSONL)")
    parser.add_argument("--source", default=None,
                        help="optional source filter, e.g. cowrie")
    parser.add_argument("--out", default=None, help="optional JSON output path")
    args = parser.parse_args(argv)

    summary = analyse(args.actors, args.source)
    summary["first_words"] = first_word_table(args.actors, args.source)

    print("=" * 78)
    print("HONEYPOT SENSOR PROBE TRAFFIC - DETECTION AND REMOVAL ACCOUNTING")
    print("=" * 78)
    print("  pattern used            : %s" % PROBE_TOKEN_RE.pattern)
    print("  actor export(s)         : %s" % ", ".join(args.actors))
    if args.source:
        print("  source filter           : %s" % args.source)
    print()
    print("  actors                  : %d" % summary["actors_total"])
    print("  commands                : %d" % summary["commands_total"])
    print("  probe commands removed  : %d  (%.2f%% of all commands)"
          % (summary["probe_commands"], 100.0 * summary["probe_command_share"]))
    print("  commands left           : %d" % summary["commands_remaining_after_removal"])
    print()
    print("  the loose pattern check_ selects the same commands : %d  (delta %d)"
          % (summary["probe_commands_loose_pattern"],
             summary["probe_commands_loose_pattern"] - summary["probe_commands"]))
    print("  distinct probe commands : %d" % summary["probe_commands_distinct"])
    print("  distinct nonces         : %d" % summary["probe_nonces_distinct"])
    print("  distinct templates      : %d" % summary["probe_templates_distinct"])
    print("  distinct shapes (nonce and numbers collapsed) : %d"
          % summary["probe_shapes_distinct"])
    print("  check names seen         : %s" % summary["probe_check_names"])
    print()
    print("  actors with probe cmds  : %d" % summary["actors_with_probe_commands"])
    print("  actors that are all probe (removed entirely) : %d"
          % summary["actors_fully_probe"])
    print("  actors with both probe and actor commands    : %d"
          % summary["actors_mixed_probe_and_actor"])
    print("  actors without any probe command            : %d"
          % summary["actors_without_probe_commands"])
    print("  actors left after removal                   : %d"
          % summary["actors_remaining_after_removal"])
    print()
    print("  source addresses: total %d, with probe traffic %d, probe-only %d"
          % (summary["distinct_src_ips_total"], summary["distinct_src_ips_with_probe"],
             summary["probe_only_src_ips"]))
    print()
    print("  most common first words WITH probe traffic:")
    for word, count in summary["first_words"]["with_probe_traffic"]:
        print("    %-20s %8d" % (word, count))
    print("  most common first words WITHOUT probe traffic:")
    for word, count in summary["first_words"]["without_probe_traffic"]:
        print("    %-20s %8d" % (word, count))
    print()
    print("  the sensor's own command shapes (nonce and numbers collapsed):")
    for shape, count in summary["probe_shape_top"]:
        print("    %8d  %s" % (count, shape[:170]))

    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
        print()
        print("wrote %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
