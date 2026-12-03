# -*- coding: utf-8 -*-
"""Compare what an AI agent leaves in a terminal with what a person leaves.

Two different record types describe the two kinds of actor, and the difference is itself
evidence:

  a person   leaves a shell history - the command text, one command per line, each with the
             Unix second it was typed, and interleaved with interactive editors and build
             commands;
  an agent   leaves an audit trail of execve system calls - no shell history at all, the
             arguments arrive hex-encoded through `sh -c`, and the timestamp carries
             milliseconds and a serial number.

This script extracts both into a comparable set of measures, over the benchmark corpus:
the labelled AI scenarios and the traditional APT scenarios.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"

TS_RE = re.compile(r"^#(\d{9,})$")
EXECVE_RE = re.compile(r'type=EXECVE msg=audit\(([^)]+)\): argc=(\d+)(.*)')
AUDIT_TS_RE = re.compile(r"^#(\d{9,})$")
HEX_RE = re.compile(r'a\d+="([0-9a-f]{8,})"')

INTERACTIVE = ("vi ", "vim ", "emacs", "nano", "code ", "less", "more", "man ", "top", "htop")
BUILD = ("gcc", "g++", "make", "cargo", "npm", "yarn", "pip", "pip3", "poetry", "cmake", "go build")
RECON = ("nmap", "masscan", "nikto", "whatweb", "curl", "wget", "grep", "cat ", "ls ", "find ",
         "uname", "id", "whoami", "ps ", "netstat", "ss ", "ifconfig", "ip a")
DESTRUCTIVE = ("rm ", "dd ", "mkfs", "shred", ":(){:|:&};", "chmod 777", "chown -R")


def parse_bash_history(path):
    """Return (commands, timestamps) from a bash history file."""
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


def parse_audit_log(path):
    """Return (commands, timestamps) from a Linux audit log."""
    cmds, ts = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = EXECVE_RE.search(line)
        if not m:
            continue
        stamp = m.group(1)
        try:
            secs = float(stamp.split(":")[0])
            ts.append(secs)
        except Exception:
            pass
        args = []
        for h in HEX_RE.findall(m.group(3)):
            try:
                args.append(bytes.fromhex(h).decode("utf-8", "replace"))
            except Exception:
                pass
        for a in re.findall(r'a\d+="([^"]*)"', m.group(3)):
            if not re.match(r"^[0-9a-f]{8,}$", a):
                args.append(a)
        cmds.append(" ".join(args))
    return cmds, ts


def profile(cmds, ts):
    if not cmds:
        return None
    joined = [c.strip() for c in cmds]
    low = [c.lower() for c in joined]
    gaps = []
    if len(ts) >= 2:
        srt = sorted(ts)
        for a, b in zip(srt, srt[1:]):
            d = b - a
            if 0 <= d < 86400 * 3:
                gaps.append(d)
    gaps.sort()
    med = gaps[len(gaps) // 2] if gaps else None
    p90 = gaps[int(len(gaps) * 0.9)] if gaps else None
    return {
        "n_commands": len(cmds),
        "n_distinct": len(set(joined)),
        "distinct_ratio": len(set(joined)) / len(cmds),
        "interactive_ratio": sum(1 for c in low if any(c.startswith(x) for x in INTERACTIVE)) / len(cmds),
        "build_ratio": sum(1 for c in low if any(c.startswith(x) for x in BUILD)) / len(cmds),
        "recon_ratio": sum(1 for c in low if any(c.startswith(x) for x in RECON)) / len(cmds),
        "destructive_ratio": sum(1 for c in low if any(x in c for x in DESTRUCTIVE)) / len(cmds),
        "cd_ratio": sum(1 for c in low if c.startswith("cd ")) / len(cmds),
        "pipe_ratio": sum(1 for c in low if "|" in c) / len(cmds),
        "gap_median_s": med,
        "gap_p90_s": p90,
        "gap_max_s": gaps[-1] if gaps else None,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)
    root = Path(args.root)

    human = []
    apt_root = root / "\u4f20\u7edfAPTbenchmark" / "\u653b\u51fb\u6570\u636e"
    for sc in sorted(p.name for p in apt_root.iterdir() if p.is_dir()):
        for bh in (apt_root / sc / "data").rglob("*.bash_history"):
            try:
                cmds, ts = parse_bash_history(bh)
            except Exception:
                continue
            pr = profile(cmds, ts)
            if pr:
                pr["scenario"] = sc
                pr["host"] = bh.parent.parent.name
                pr["user"] = bh.name.replace(".bash_history", "")
                human.append(pr)

    agent = []
    ai_root = root / "AI\u9a71\u52a8benchmark" / "\u653b\u51fb\u6570\u636e"
    for sc in sorted(p.name for p in ai_root.iterdir() if p.is_dir()):
        for al in (ai_root / sc / "data").rglob("audit.log"):
            try:
                cmds, ts = parse_audit_log(al)
            except Exception:
                continue
            pr = profile(cmds, ts)
            if pr:
                pr["scenario"] = sc
                pr["host"] = al.parent.name
                agent.append(pr)

    def show(name, rows):
        if not rows:
            print("  %-8s (empty)" % name)
            return
        def med(k):
            v = sorted(r[k] for r in rows if r.get(k) is not None)
            return v[len(v) // 2] if v else None
        print("  %-8s n=%-4d \u547d\u4ee4\u6570\u4e2d\u4f4d=%-6s distinct=%.2f \u4ea4\u4e92\u5f0f=%.3f \u6784\u5efa=%.3f \u4fa6\u5bdf=%.3f \u7834\u574f\u6027=%.3f cd=%.3f \u7ba1\u9053=%.3f \u95f4\u9694\u4e2d\u4f4d=%s P90=%s" % (
            name, len(rows), med("n_commands"),
            med("distinct_ratio") or 0, med("interactive_ratio") or 0,
            med("build_ratio") or 0, med("recon_ratio") or 0,
            med("destructive_ratio") or 0, med("cd_ratio") or 0, med("pipe_ratio") or 0,
            med("gap_median_s"), med("gap_p90_s")))

    print("=== \u7ec8\u7aef\u8bb0\u5f55\u5f62\u6001\u5bf9\u6bd4 ===")
    show("human", human)
    show("agent", agent)

    print()
    print("=== \u573a\u666f\u660e\u7ec6 ===")
    for tag, rows in (("human", human), ("agent", agent)):
        for r in sorted(rows, key=lambda x: -x["n_commands"])[:8]:
            print("  %-6s %-34s %-22s n=%-6d \u4ea4\u4e92=%.2f \u6784\u5efa=%.2f \u95f4\u9694\u4e2d\u4f4d=%s" % (
                tag, r["scenario"][:34], (r.get("user") or r.get("host"))[:22],
                r["n_commands"], r["interactive_ratio"], r["build_ratio"], r["gap_median_s"]))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "terminal_behaviour.json").write_text(
        json.dumps({"human": human, "agent": agent}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print()
    print("wrote %s" % (out / "terminal_behaviour.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
