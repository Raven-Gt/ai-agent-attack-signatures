"""Run the command-line feature family over an independently produced dataset.

The terminal features were derived from the Cowrie traffic our own honeypot recorded.
Running them over somebody else's Cowrie data, produced by a different generator with
a different seed and a different set of behaviour profiles, asks whether the features
measure something about the traffic or only about the traffic we happened to collect.

The dataset also holds out one behaviour category from the training split, which makes
it possible to ask what the features do with a behaviour they were never shown.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import defaultdict
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.cmd_features import f14_command_actor


def load(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        cmds = o.get("commands") or []
        if isinstance(cmds, str):
            try:
                cmds = json.loads(cmds)
            except Exception:
                cmds = []
        if not cmds:
            continue
        out.append({"session": o.get("session_id"), "cat": o.get("attack_cat"), "cmds": cmds})
    return out


KEYS = ["f14_cmd_count", "f14_cmd_unique_ratio", "f14_verb_count", "f14_verb_entropy",
        "f14_top_verb_ratio", "f14_pipe_ratio", "f14_redirect_ratio", "f14_chain_ratio",
        "f14_bg_ratio", "f14_cd_ratio", "f14_env_assign_ratio", "f14_interactive_ratio",
        "f14_build_ratio", "f14_recon_ratio", "f14_cred_ratio", "f14_persist_ratio",
        "f14_privesc_ratio", "f14_exfil_ratio", "f14_destructive_ratio"]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    base = Path(args.root)
    report = {}
    for split in ("train", "eval"):
        p = base / split / "sessions.jsonl"
        if not p.exists():
            print("skip %s" % p)
            continue
        rows = load(p)
        print("=== %s: %d sessions with commands ===" % (split, len(rows)))
        per_cat = defaultdict(list)
        for r in rows:
            per_cat[r["cat"]].append(f14_command_actor(r["cmds"]))

        cats = sorted(per_cat)
        print("  %-24s %s" % ("feature", " ".join("%-20s" % c for c in cats)))
        for k in KEYS:
            line = "  %-24s " % k
            for c in cats:
                vals = sorted(x.get(k, 0.0) for x in per_cat[c])
                med = vals[len(vals) // 2] if vals else 0.0
                line += "%-20.3f " % med
            print(line)
        report[split] = {"sessions": len(rows), "per_category": {}}
        for c in cats:
            v = per_cat[c]
            report[split]["per_category"][c] = {"n": len(v), "medians": {}}
            for k in KEYS:
                vals = sorted(x.get(k, 0.0) for x in v)
                report[split]["per_category"][c]["medians"][k] = vals[len(vals) // 2] if vals else 0.0
        print()

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())