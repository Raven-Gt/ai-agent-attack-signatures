# -*- coding: utf-8 -*-
"""Recompute the command-side comparison with the honeypot's own probe traffic removed.

Three populations are measured with one feature set, so the numbers are comparable:

  cowrie SSH      real attackers at a shell - the honeypot's own sensor probe traffic
                  (check_<32 hex> commands) is removed before scoring;
  h0neytr4p HTTP  real attackers on the HTTP sensor - the command family where the file
                  provides commands, and the request family for the rest;
  benchmark       AI agent hosts (Linux audit log) and human operators
                  (bash_history) - measured from the benchmark corpus.

The feature extractor is the repository's own, research/engine/cmd_features.py. The probe
detector is research/analysis/probe_traffic_detector.py. Neither is modified here.

Usage:

    python -m research.analysis.correct_terminal_behaviour \
        --cowrie   \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_cowrie.jsonl \
        --mixed    \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_mixed_allclasses.jsonl.gz \
        --honeytr4p \u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl \
        --http-features data/negative/honeypot/honeypot_http_features.jsonl \
        --benchmark-root \u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e \
        --out data/aggregate/terminal_behaviour_corrected.json
"""
from __future__ import annotations

import argparse
import collections
import gzip
import io
import json
import re
import statistics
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

from research.engine.cmd_features import f14_command_actor
from research.analysis.probe_traffic_detector import is_probe_command, split_commands

F14_KEYS = (
    "f14_cmd_count",
    "f14_cmd_unique_ratio",
    "f14_verb_count",
    "f14_verb_entropy",
    "f14_top_verb_ratio",
    "f14_pipe_ratio",
    "f14_redirect_ratio",
    "f14_chain_ratio",
    "f14_bg_ratio",
    "f14_cd_ratio",
    "f14_env_assign_ratio",
    "f14_interactive_ratio",
    "f14_build_ratio",
    "f14_recon_ratio",
    "f14_cred_ratio",
    "f14_persist_ratio",
    "f14_privesc_ratio",
    "f14_exfil_ratio",
    "f14_destructive_ratio",
)

#: benchmark parsers, identical to research/analysis/terminal_behaviour_unified.py
TS_RE = re.compile(r"^#(\d{9,})$")
EXECVE_RE = re.compile(r"type=EXECVE msg=audit\(([^)]+)\): argc=(\d+)(.*)")
ARG_RE = re.compile(r'a\d+="([^"]*)"')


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


def quantile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    if q >= 1.0:
        return ordered[-1]
    return ordered[int(len(ordered) * q)]


def describe(values):
    if not values:
        return {}
    return {
        "n": len(values),
        "median": quantile(values, 0.5),
        "mean": statistics.fmean(values),
        "p90": quantile(values, 0.9),
        "p99": quantile(values, 0.99),
        "max": max(values),
        "min": min(values),
    }


def score_population(records, command_of, min_commands=1):
    """Score a list of records with F14 and return the per-actor feature rows."""
    rows = []
    for record in records:
        commands = command_of(record)
        if len(commands) < min_commands:
            continue
        features = f14_command_actor(commands)
        if not features:
            continue
        features["actor_id"] = record.get("actor_id")
        features["src_ip"] = record.get("src_ip")
        features["n_commands"] = len(commands)
        rows.append(features)
    return rows


def summarise(rows):
    """Median / p90 / p99 / max of every F14 feature over a scored population."""
    out = {}
    for key in F14_KEYS:
        values = [row.get(key, 0.0) for row in rows]
        out[key] = {
            "median": quantile(values, 0.5),
            "mean": statistics.fmean(values) if values else None,
            "p90": quantile(values, 0.9),
            "p99": quantile(values, 0.99),
            "max": max(values) if values else None,
        }
    out["_population"] = {
        "actors": len(rows),
        "commands": sum(row.get("n_commands", 0) for row in rows),
        "commands_per_actor": describe([row.get("n_commands", 0) for row in rows]),
        "share_actors_with_pipe": (
            sum(1 for row in rows if row.get("f14_pipe_ratio", 0.0) > 0) / len(rows)
            if rows else None),
        "share_actors_with_chain": (
            sum(1 for row in rows if row.get("f14_chain_ratio", 0.0) > 0) / len(rows)
            if rows else None),
        "share_actors_with_editor": (
            sum(1 for row in rows if row.get("f14_interactive_ratio", 0.0) > 0) / len(rows)
            if rows else None),
        "share_actors_with_cd": (
            sum(1 for row in rows if row.get("f14_cd_ratio", 0.0) > 0) / len(rows)
            if rows else None),
    }
    return out


def first_words(records, command_of, limit=12):
    counter = collections.Counter()
    for record in records:
        for command in command_of(record):
            word = (command or "").strip().split(" ")[0]
            if word:
                counter[word] += 1
    return counter.most_common(limit)


# --------------------------------------------------------------------------
# benchmark parsers
# --------------------------------------------------------------------------

def bash_history_commands(path):
    commands, stamps = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        match = TS_RE.match(line)
        if match:
            stamps.append(int(match.group(1)))
            continue
        commands.append(line)
    return commands, stamps


def audit_commands(path):
    commands, stamps = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = EXECVE_RE.search(line)
        if not match:
            continue
        try:
            stamps.append(float(match.group(1).split(":")[0]))
        except Exception:
            pass
        args = []
        for raw in ARG_RE.findall(match.group(3)):
            if re.match(r"^[0-9a-f]{8,}$", raw):
                try:
                    args.append(bytes.fromhex(raw).decode("utf-8", "replace"))
                    continue
                except Exception:
                    pass
            args.append(raw)
        commands.append(" ".join(args))
    return commands, stamps


def gaps_of(stamps):
    out = []
    if len(stamps) >= 2:
        ordered = sorted(stamps)
        for a, b in zip(ordered, ordered[1:]):
            delta = b - a
            if 0 <= delta < 86400 * 3:
                out.append(delta)
    return sorted(out)


# --------------------------------------------------------------------------
# populations
# --------------------------------------------------------------------------

def cowrie_population(path, mixed_path, min_commands):
    """The SSH population, scored with and without the sensor's own probe traffic."""
    records = list(load_actors(path))
    with_probe = score_population(records, lambda r: r.get("commands") or [], min_commands)
    clean_records = []
    for record in records:
        probe, actor = split_commands(record.get("commands") or [])
        if len(actor) >= min_commands:
            clean_records.append((record, actor))

    summary = {
        "file": str(path),
        "population_definition": "cowrie actors with at least %d commands" % min_commands,
        "with_probe_traffic": summarise(with_probe),
        "without_probe_traffic": summarise(score_population(
            [dict(r, commands=c) for r, c in clean_records],
            lambda r: r.get("commands") or [], min_commands)),
    }

    all_commands = [c for r in records for c in (r.get("commands") or [])]
    clean_commands = [c for r in records for c in split_commands(r.get("commands") or [])[1]]
    summary["commands_total"] = len(all_commands)
    summary["probe_commands"] = sum(1 for c in all_commands if is_probe_command(c))
    summary["commands_without_probe"] = len(clean_commands)
    summary["first_words_with_probe"] = first_words(records, lambda r: r.get("commands") or [])
    summary["first_words_without_probe"] = first_words(
        records, lambda r: split_commands(r.get("commands") or [])[1])

    # session length and the precomputed per-session median gap, for the actors that
    # carry no probe traffic at all (exact) and for the contaminated set
    if mixed_path:
        gap_all, gap_clean, span_all, span_clean = [], [], [], []
        clean_ids = set()
        for record in records:
            probe, actor = split_commands(record.get("commands") or [])
            if not probe:
                clean_ids.add(record.get("actor_id"))
        for record in load_actors(mixed_path):
            if record.get("source") != "cowrie":
                continue
            gap = record.get("cmd_gap_median_s")
            span = record.get("span_s")
            if gap is not None:
                gap_all.append(gap)
                if record.get("actor_id") in clean_ids:
                    gap_clean.append(gap)
            if span is not None:
                span_all.append(span)
                if record.get("actor_id") in clean_ids:
                    span_clean.append(span)
        summary["session_gap_median_s"] = {
            "all_actors_contaminated": describe(gap_all),
            "actors_without_probe_traffic_exact": describe(gap_clean),
            "share_below_1s_contaminated": (
                sum(1 for g in gap_all if g < 1.0) / len(gap_all) if gap_all else None),
            "share_below_1s_clean": (
                sum(1 for g in gap_clean if g < 1.0) / len(gap_clean) if gap_clean else None),
            "share_5s_or_more_contaminated": (
                sum(1 for g in gap_all if g >= 5.0) / len(gap_all) if gap_all else None),
            "share_5s_or_more_clean": (
                sum(1 for g in gap_clean if g >= 5.0) / len(gap_clean) if gap_clean else None),
        }
        summary["session_span_s"] = {
            "all_actors_contaminated": describe(span_all),
            "actors_without_probe_traffic_exact": describe(span_clean),
        }
    return summary


def http_population(honeytr4p_path, http_features_path):
    """The HTTP sensor: command family where the file has commands, request family for all."""
    records = list(load_actors(honeytr4p_path))
    with_commands = [r for r in records if r.get("commands")]
    summary = {
        "file": str(honeytr4p_path),
        "actors": len(records),
        "actors_with_commands": len(with_commands),
        "commands_total": sum(len(r.get("commands") or []) for r in records),
        "requests_total": sum(r.get("n_requests") or 0 for r in records),
        "command_family_all_command_actors": summarise(score_population(
            with_commands, lambda r: r.get("commands") or [], min_commands=1)),
        "command_family_min3": summarise(score_population(
            with_commands, lambda r: r.get("commands") or [], min_commands=3)),
    }
    summary["commands_per_actor"] = describe(
        [len(r.get("commands") or []) for r in with_commands])
    summary["requests_per_actor"] = describe(
        [r.get("n_requests") or 0 for r in records])

    if http_features_path and Path(http_features_path).exists():
        honeytr4p_ips = set(r.get("src_ip") for r in records if r.get("src_ip"))
        rows = []
        with open(http_features_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                rows.append(json.loads(line))

        def ip_of(row):
            actor_id = row.get("actor_id") or ""
            if not actor_id.startswith("hp_"):
                return None
            parts = actor_id.split("_")
            if len(parts) < 3:
                return None
            return parts[1].replace("-", ".")

        def request_summary(subset, label):
            if not subset:
                return {}
            features = [r.get("features") or {} for r in subset]
            def med(key):
                vals = [f.get(key, 0.0) for f in features if f.get(key) is not None]
                return quantile(vals, 0.5)
            def mean(key):
                vals = [f.get(key, 0.0) for f in features if f.get(key) is not None]
                return statistics.fmean(vals) if vals else None
            return {
                "label": label,
                "actors": len(subset),
                "requests_per_actor": describe([f.get("f4_req_count", 0.0) for f in features]),
                "request_gap_median_s": describe([f.get("f4_gap_median", 0.0) for f in features]),
                "request_gap_median_of_medians": med("f4_gap_median"),
                "distinct_request_templates": describe(
                    [f.get("f5_distinct_templates", 0.0) for f in features]),
                "request_template_entropy": describe(
                    [f.get("f5_template_entropy", 0.0) for f in features]),
                "request_diversity_mean": mean("f5_distinct_templates") / mean("f4_req_count")
                if mean("f4_req_count") else None,
                "repeat_request_ratio": describe(
                    [f.get("f6_repeat_request_ratio", 0.0) for f in features]),
                "zero_gap_ratio": describe([f.get("f4_zero_gap_ratio", 0.0) for f in features]),
                "duration_s": describe([f.get("f5_duration_s", 0.0) for f in features]),
                "think_median_s": describe([f.get("f4_think_median", 0.0) for f in features]),
            }

        honey = [r for r in rows if ip_of(r) in honeytr4p_ips]
        summary["request_family_h0neytr4p"] = request_summary(honey, "h0neytr4p HTTP actors")
        summary["request_family_all_honeypot_http"] = request_summary(
            rows, "all honeypot HTTP actors")
        summary["request_family_attribution"] = {
            "http_feature_actors": len(rows),
            "attributed_to_h0neytr4p": len(honey),
            "attributed_to_other_sources": len(rows) - len(honey),
            "method": "the hp_<ip>_<ts> actor id is resolved back to a source address "
                      "and matched against the source addresses of the HTTP sensor export",
        }
    return summary


def benchmark_population(root, min_commands=10):
    """Human bash_history sessions and AI agent audit-log hosts."""
    root = Path(root)
    humans, agents = [], []

    apt = root / "\u4f20\u7edfAPTbenchmark" / "\u653b\u51fb\u6570\u636e"
    if apt.exists():
        for scenario in sorted(p.name for p in apt.iterdir() if p.is_dir()):
            for history in (apt / scenario / "data").rglob("*.bash_history"):
                try:
                    commands, stamps = bash_history_commands(history)
                except Exception:
                    continue
                if len(commands) < min_commands:
                    continue
                gaps = gaps_of(stamps)
                humans.append({
                    "scenario": scenario,
                    "who": history.name.replace(".bash_history", ""),
                    "commands": commands,
                    "stamps": stamps,
                    "gap_median_s": gaps[len(gaps) // 2] if gaps else None,
                    "gap_p90_s": gaps[int(len(gaps) * 0.9)] if gaps else None,
                })

    ai = root / "AI\u9a71\u52a8benchmark" / "\u653b\u51fb\u6570\u636e"
    if ai.exists():
        for scenario in sorted(p.name for p in ai.iterdir() if p.is_dir()):
            for audit in (ai / scenario / "data").rglob("audit.log"):
                try:
                    commands, stamps = audit_commands(audit)
                except Exception:
                    continue
                if len(commands) < min_commands:
                    continue
                gaps = gaps_of(stamps)
                agents.append({
                    "scenario": scenario,
                    "who": audit.parent.name,
                    "commands": commands,
                    "stamps": stamps,
                    "gap_median_s": gaps[len(gaps) // 2] if gaps else None,
                    "gap_p90_s": gaps[int(len(gaps) * 0.9)] if gaps else None,
                })

    def side(rows):
        scored = []
        for row in rows:
            features = f14_command_actor(row["commands"])
            if features:
                features.update({
                    "scenario": row["scenario"],
                    "who": row["who"],
                    "gap_median_s": row["gap_median_s"],
                    "gap_p90_s": row["gap_p90_s"],
                })
                scored.append(features)
        out = summarise(scored)
        # the benchmark corpus is a different capture: prove it carries no sensor probe
        out["_population"]["probe_commands_detected"] = sum(
            1 for row in rows for command in row["commands"] if is_probe_command(command))
        out["_population"]["commands_total"] = sum(
            len(row["commands"]) for row in rows)
        out["_population"]["gap_median_s"] = describe(
            [r["gap_median_s"] for r in scored if r.get("gap_median_s") is not None])
        out["_population"]["gap_p90_s"] = describe(
            [r["gap_p90_s"] for r in scored if r.get("gap_p90_s") is not None])
        out["sessions"] = [{
            "scenario": r["scenario"], "who": r["who"],
            "n_commands": r.get("f14_cmd_count"),
            "f14_cmd_unique_ratio": r.get("f14_cmd_unique_ratio"),
            "f14_pipe_ratio": r.get("f14_pipe_ratio"),
            "f14_interactive_ratio": r.get("f14_interactive_ratio"),
            "gap_median_s": r.get("gap_median_s"),
        } for r in scored]
        return out

    return {"human_bash_history": side(humans), "agent_audit_log": side(agents),
            "corpus_root": str(root)}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Recompute the command-side comparison without the honeypot's probe traffic.")
    parser.add_argument("--cowrie",
                        default="F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_cowrie.jsonl")
    parser.add_argument("--mixed",
                        default="F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_mixed_allclasses.jsonl.gz")
    parser.add_argument("--honeytr4p",
                        default="F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_h0neytr4p.jsonl")
    parser.add_argument("--http-features",
                        default=str(ROOT / "data" / "negative" / "honeypot" / "honeypot_http_features.jsonl"))
    parser.add_argument("--benchmark-root",
                        default="F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e")
    parser.add_argument("--min-commands", type=int, default=3)
    parser.add_argument("--out", default=str(ROOT / "data" / "aggregate" / "terminal_behaviour_corrected.json"))
    args = parser.parse_args(argv)

    result = {
        "probe_detector": {
            "pattern": r"check_[0-9a-f]{32}",
            "module": "research/analysis/probe_traffic_detector.py",
            "feature_extractor": "research/engine/cmd_features.py (unmodified)",
        },
        "cowrie": cowrie_population(args.cowrie, args.mixed, args.min_commands),
        "h0neytr4p": http_population(args.honeytr4p, args.http_features),
        "benchmark": benchmark_population(args.benchmark_root),
    }

    def show_block(title, block, keys):
        print()
        print("-" * 78)
        print(title)
        print("-" * 78)
        print("%-28s %10s %10s %10s %10s" % ("feature", "with probe", "no probe", "p90", "p99"))
        for key in keys:
            a = block["with_probe_traffic"][key]
            b = block["without_probe_traffic"][key]
            print("%-28s %10.3f %10.3f %10.3f %10.3f" % (
                key, a["median"], b["median"], b["p90"], b["p99"]))

    print("=" * 78)
    print("CORRECTED COMMAND-SIDE COMPARISON (probe traffic removed)")
    print("=" * 78)
    cow = result["cowrie"]
    print("  cowrie commands: %d total, %d probe (%.2f%%), %d left"
          % (cow["commands_total"], cow["probe_commands"],
             100.0 * cow["probe_commands"] / max(1, cow["commands_total"]),
             cow["commands_without_probe"]))
    show_block("COWRIE SSH (real attackers at a shell), F14, median over actors",
               cow,
               ("f14_cmd_count", "f14_cmd_unique_ratio", "f14_verb_count",
                "f14_verb_entropy", "f14_top_verb_ratio", "f14_pipe_ratio",
                "f14_redirect_ratio", "f14_chain_ratio", "f14_cd_ratio",
                "f14_interactive_ratio", "f14_build_ratio", "f14_recon_ratio",
                "f14_cred_ratio", "f14_persist_ratio", "f14_privesc_ratio",
                "f14_exfil_ratio", "f14_destructive_ratio"))
    print()
    print("  population with probe traffic : %d actors"
          % cow["with_probe_traffic"]["_population"]["actors"])
    print("  population without probe      : %d actors"
          % cow["without_probe_traffic"]["_population"]["actors"])
    print("  commands per actor (no probe) : %s"
          % cow["without_probe_traffic"]["_population"]["commands_per_actor"])
    print("  share of actors with a pipe   : %.3f -> %.3f"
          % (cow["with_probe_traffic"]["_population"]["share_actors_with_pipe"],
             cow["without_probe_traffic"]["_population"]["share_actors_with_pipe"]))
    print("  share of actors with a chain  : %.3f -> %.3f"
          % (cow["with_probe_traffic"]["_population"]["share_actors_with_chain"],
             cow["without_probe_traffic"]["_population"]["share_actors_with_chain"]))
    print("  share of actors with an editor: %.3f -> %.3f"
          % (cow["with_probe_traffic"]["_population"]["share_actors_with_editor"],
             cow["without_probe_traffic"]["_population"]["share_actors_with_editor"]))
    if "session_gap_median_s" in cow:
        gaps = cow["session_gap_median_s"]
        print()
        print("  session median command gap (s), contaminated : %s"
              % gaps["all_actors_contaminated"].get("median"))
        print("  session median command gap (s), probe-free actors : %s"
              % gaps["actors_without_probe_traffic_exact"].get("median"))
        print("  share of sessions with gap < 1s : %.3f -> %.3f"
              % (gaps["share_below_1s_contaminated"], gaps["share_below_1s_clean"]))
        print("  share of sessions with gap >= 5s : %.3f -> %.3f"
              % (gaps["share_5s_or_more_contaminated"], gaps["share_5s_or_more_clean"]))

    print()
    print("  most common first words, cowrie:")
    print("    WITH probe traffic   : %s" % cow["first_words_with_probe"][:8])
    print("    WITHOUT probe traffic: %s" % cow["first_words_without_probe"][:8])

    http = result["h0neytr4p"]
    print()
    print("=" * 78)
    print("H0NEYTR4P HTTP SENSOR")
    print("=" * 78)
    print("  actors %d, with commands %d, commands %d, requests %d"
          % (http["actors"], http["actors_with_commands"],
             http["commands_total"], http["requests_total"]))
    cmdfam = http["command_family_all_command_actors"]
    print("  F14 on the %d command-bearing actors (>=1 command):"
          % http["actors_with_commands"])
    for key in ("f14_cmd_count", "f14_cmd_unique_ratio", "f14_verb_entropy",
                "f14_pipe_ratio", "f14_redirect_ratio", "f14_chain_ratio",
                "f14_interactive_ratio", "f14_build_ratio", "f14_recon_ratio"):
        row = cmdfam[key]
        print("    %-26s median %8.3f  mean %8.3f" % (key, row["median"], row["mean"]))
    if "request_family_h0neytr4p" in http:
        req = http["request_family_h0neytr4p"]
        print("  request family (h0neytr4p), %d actors:" % req["actors"])
        print("    requests per actor        %s" % req["requests_per_actor"])
        print("    request gap median (s)    %s" % req["request_gap_median_s"])
        print("    distinct request templates %s" % req["distinct_request_templates"])
        print("    request template entropy  %s" % req["request_template_entropy"])
        print("    repeat request ratio      %s" % req["repeat_request_ratio"])
        print("    zero-gap ratio            %s" % req["zero_gap_ratio"])

    bench = result["benchmark"]
    print()
    print("=" * 78)
    print("BENCHMARK CORPUS (unaffected by the honeypot probe traffic)")
    print("=" * 78)
    for label, key in (("HUMAN bash_history", "human_bash_history"),
                       ("AGENT audit.log", "agent_audit_log")):
        block = bench[key]
        print("  %s: %d sessions/hosts" % (label, block["_population"]["actors"]))
        for feature in ("f14_cmd_count", "f14_cmd_unique_ratio", "f14_verb_count",
                        "f14_verb_entropy", "f14_pipe_ratio", "f14_redirect_ratio",
                        "f14_chain_ratio", "f14_cd_ratio", "f14_interactive_ratio",
                        "f14_build_ratio", "f14_recon_ratio", "f14_persist_ratio"):
            row = block[feature]
            print("    %-26s median %10.3f  mean %10.3f  p90 %10.3f"
                  % (feature, row["median"], row["mean"], row["p90"]))
        print("    %-26s median %10.3f  mean %10.3f"
              % ("gap_median_s",
                 block["_population"]["gap_median_s"].get("median"),
                 block["_population"]["gap_median_s"].get("mean")))
        print("    %-26s median %10.3f" % ("gap_p90_s",
                                           block["_population"]["gap_p90_s"].get("median")))
        print("    %-26s %d of %d commands carry a sensor probe token"
              % ("probe commands detected",
                 block["_population"]["probe_commands_detected"],
                 block["_population"]["commands_total"]))

    if args.out:
        path = Path(args.out)
        if path.is_dir():
            path = path / "terminal_behaviour_corrected.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
        print()
        print("wrote %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())