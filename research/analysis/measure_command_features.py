# -*- coding: utf-8 -*-
"""Measure the command-line feature family over the honeypot's shell population.

The SSH and Telnet sensors of the honeypot hold the largest population of real attackers we
have: 63,431 behavioural actors built from 238,440 commands. This script scores that
population with the F14 feature family and reports the distributions, so that the command
side of the detector can be calibrated on real data instead of on assumption.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import sys
from collections import Counter
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.cmd_features import f14_command_actor

KEYS = ["f14_cmd_unique_ratio", "f14_verb_entropy", "f14_top_verb_ratio",
        "f14_pipe_ratio", "f14_redirect_ratio", "f14_chain_ratio", "f14_cd_ratio",
        "f14_interactive_ratio", "f14_build_ratio", "f14_recon_ratio",
        "f14_cred_ratio", "f14_persist_ratio", "f14_destructive_ratio"]


def is_gzip(path):
    try:
        with open(path, "rb") as f:
            return f.read(2) == bytes([31, 139])
    except Exception:
        return False


def load_actors(path):
    """Yield (actor_id, source, commands) from a segmentation output file."""
    pp = Path(path)
    if not pp.exists():
        return
    op = gzip.open if is_gzip(pp) else io.open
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
            yield a


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--actors", nargs="+", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--min-commands", type=int, default=3)
    args = ap.parse_args(argv)

    rows = []
    for path in args.actors:
        for a in load_actors(path):
            cmds = a.get("commands") or []
            if len(cmds) < args.min_commands:
                continue
            f = f14_command_actor(cmds)
            if not f:
                continue
            f["actor_id"] = a.get("actor_id")
            f["src_ip"] = a.get("src_ip")
            f["n_commands"] = len(cmds)
            f["source"] = a.get("source")
            rows.append(f)
    print("actors scored: %d" % len(rows))
    if not rows:
        return 1

    print()
    print("%-28s %8s %8s %8s %8s" % ("feature", "median", "p90", "p99", "max"))
    for k in KEYS:
        vals = sorted(r.get(k, 0.0) for r in rows)
        print("%-28s %8.3f %8.3f %8.3f %8.3f" % (
            k, vals[len(vals) // 2],
            vals[int(len(vals) * 0.9)],
            vals[int(len(vals) * 0.99)],
            vals[-1]))

    print()
    print("command count distribution:")
    cnts = sorted(r["n_commands"] for r in rows)
    for q in (0.5, 0.9, 0.99):
        print("  p%-4.0f %d" % (q * 100, cnts[int(len(cnts) * q)]))
    print("  max  %d" % cnts[-1])

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "command_feature_distribution.json").write_text(
        json.dumps({"n_actors": len(rows),
                   "features": {k: {
                       "median": sorted(r.get(k, 0.0) for r in rows)[len(rows) // 2],
                       "p90": sorted(r.get(k, 0.0) for r in rows)[int(len(rows) * 0.9)],
                       "max": max(r.get(k, 0.0) for r in rows)} for k in KEYS}},
        ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "command_feature_distribution.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())