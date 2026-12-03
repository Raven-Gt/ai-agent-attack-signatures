# -*- coding: utf-8 -*-
"""Terminal behaviour of AI agents and of real operators, measured with one feature set.

The earlier comparison scored the two populations with two different parsers, which is not a
comparison. This script parses both record types into a command list and then scores both
with the same feature family (F14), over the benchmark corpus:

  human   bash_history files of the five traditional APT scenarios - the command text of a
          person at a shell, one line per command, each preceded by a Unix second;
  agent   audit.log files of the five AI-driven scenarios - every execve the agent's
          tooling performed, arguments hex-encoded through `sh -c`.

Because the two are measured with one feature set, the differences are properties of the
actors and not of the parsing.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.cmd_features import f14_command_actor

CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"

TS_RE = re.compile(r"^#(\d{9,})$")
EXECVE_RE = re.compile(r'type=EXECVE msg=audit\(([^)]+)\): argc=(\d+)(.*)')
ARG_RE = re.compile(r'a\d+="([^"]*)"')

KEYS = ["f14_cmd_count", "f14_cmd_unique_ratio", "f14_verb_count", "f14_verb_entropy",
        "f14_top_verb_ratio", "f14_pipe_ratio", "f14_redirect_ratio",
        "f14_chain_ratio", "f14_cd_ratio", "f14_env_assign_ratio",
        "f14_interactive_ratio", "f14_build_ratio", "f14_recon_ratio",
        "f14_cred_ratio", "f14_persist_ratio", "f14_privesc_ratio",
        "f14_exfil_ratio", "f14_destructive_ratio"]


def bash_history_commands(path):
    cmds, ts = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        m = TS_RE.match(line)
        if m:
            ts.append(int(m.group(1)))
            continue
        cmds.append(line)
    return cmds, ts


def audit_commands(path):
    cmds, ts = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = EXECVE_RE.search(line)
        if not m:
            continue
        try:
            ts.append(float(m.group(1).split(":")[0]))
        except Exception:
            pass
        args = []
        for a in ARG_RE.findall(m.group(3)):
            if re.match(r"^[0-9a-f]{8,}$", a):
                try:
                    args.append(bytes.fromhex(a).decode("utf-8", "replace"))
                    continue
                except Exception:
                    pass
            args.append(a)
        cmds.append(" ".join(args))
    return cmds, ts


def gaps_of(ts):
    out = []
    if len(ts) >= 2:
        s = sorted(ts)
        for a, b in zip(s, s[1:]):
            d = b - a
            if 0 <= d < 86400 * 3:
                out.append(d)
    out.sort()
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--min-commands", type=int, default=10)
    args = ap.parse_args(argv)
    root = Path(args.root)

    rows = {"human": [], "agent": []}

    apt = root / "\u4f20\u7edfAPTbenchmark" / "\u653b\u51fb\u6570\u636e"
    for sc in sorted(p.name for p in apt.iterdir() if p.is_dir()):
        for bh in (apt / sc / "data").rglob("*.bash_history"):
            try:
                cmds, ts = bash_history_commands(bh)
            except Exception:
                continue
            if len(cmds) < args.min_commands:
                continue
            f = f14_command_actor(cmds)
            g = gaps_of(ts)
            f.update({"scenario": sc, "who": bh.name.replace(".bash_history", ""),
                      "gap_median_s": g[len(g) // 2] if g else None,
                      "gap_p90_s": g[int(len(g) * 0.9)] if g else None})
            rows["human"].append(f)

    ai = root / "AI\u9a71\u52a8benchmark" / "\u653b\u51fb\u6570\u636e"
    for sc in sorted(p.name for p in ai.iterdir() if p.is_dir()):
        for al in (ai / sc / "data").rglob("audit.log"):
            try:
                cmds, ts = audit_commands(al)
            except Exception:
                continue
            if len(cmds) < args.min_commands:
                continue
            f = f14_command_actor(cmds)
            g = gaps_of(ts)
            f.update({"scenario": sc, "who": al.parent.name,
                      "gap_median_s": g[len(g) // 2] if g else None,
                      "gap_p90_s": g[int(len(g) * 0.9)] if g else None})
            rows["agent"].append(f)

    def med(rs, k):
        v = sorted(r[k] for r in rs if r.get(k) is not None)
        return v[len(v) // 2] if v else None

    print("=== \u7ec8\u7aef\u884c\u4e3a\u5bf9\u7167\uff08\u540c\u4e00\u5957 F14 \u7279\u5f81\uff09===")
    print("%-26s %12s %12s" % ("feature", "human", "agent"))
    for k in KEYS:
        h = med(rows["human"], k) or 0.0
        a = med(rows["agent"], k) or 0.0
        print("%-26s %12.3f %12.3f" % (k, h, a))
    for k in ("gap_median_s", "gap_p90_s"):
        print("%-26s %12s %12s" % (k, med(rows["human"], k), med(rows["agent"], k)))
    print()
    print("human sessions: %d   agent hosts: %d" % (len(rows["human"]), len(rows["agent"])))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "terminal_behaviour_unified.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % (out / "terminal_behaviour_unified.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())