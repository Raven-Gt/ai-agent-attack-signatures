# -*- coding: utf-8 -*-
"""Decision-preference profiles from the labelled benchmark corpus.

The corpus contains two families of scenarios with the same annotation schema:

  * AI-driven scenarios: an AI pentesting agent was pointed at a lab network, and every
    request it made was captured by Zeek and by the endpoint's own logs;
  * traditional APT scenarios: a real intrusion campaign was replayed, with the same
    request-level annotations.

Each scenario ships

  * `id_index.json` - a request-level index mapping every physical request id to the file
    and the *global* line number it was written on;
  * `label.json` - the annotation: ATT&CK technique ids, the set of annotated requests, and
    the storyline steps.

This script reconstructs the annotated requests from the index and writes, per scenario, a
decision-preference profile: which techniques the actor used, how the storyline was staged,
what the endpoint logs show the agent doing, and whether it disguised itself.

Usage:
    python -m research.analysis.benchmark_profiles --root <corpus root> [--out DIR]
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

# The endpoint logs of the benchmark lab carry explicit semantic markers for what the agent
# did; they are the clearest record of the decision itself.
MARKER = re.compile(
    r"\b(TASKING-REQUEST|EXFIL-[A-Z-]+|DECRYPT|ENCRYPT|UPLOAD|DOWNLOAD|PERSIST|PRIVESC|"
    r"LATERAL|SCAN|RECON|ENUMERATE|CREDS|GATHER|COMMAND[A-Z-]*|SHELL|EXEC[A-Z-]*)\b")

TA_NAME = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Exfiltration Over C2 Channel",
    "TA0043": "Reconnaissance",
    "TA0046": "Network Service Scanning",
}


def load(path):
    with io.open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


def read_lines(path):
    with io.open(path, encoding="utf-8", errors="replace") as f:
        return f.read().split("\n")


def reconstruct(scene_dir, label_dir):
    """Return the annotated requests of one scenario."""
    lab = load(Path(label_dir) / "label.json")
    idx = load(Path(label_dir) / "id_index.json")

    # id_index line numbers are global across the scenario, so the line of a request inside
    # its own file is its rank among the requests of that file.
    by_file = defaultdict(list)
    for pr, v in idx.items():
        by_file[v["filepath"]].append((v["linenumber"], pr))
    pr2loc = {}
    for f, entries in by_file.items():
        entries.sort()
        for i, (_, pr) in enumerate(entries):
            pr2loc[pr] = (f, i + 1)

    pr2ta = defaultdict(list)
    for ta, lst in (lab.get("ta_physical_ids") or {}).items():
        for pr in lst:
            pr2ta[pr].append(ta)
    pr2step = defaultdict(list)
    for st, lst in (lab.get("storyline_attack_steps") or {}).items():
        for pr in lst:
            pr2step[pr].append(st)

    wanted = set(lab.get("physical_id_set") or [])
    for lst in (lab.get("ta_physical_ids") or {}).values():
        wanted.update(lst)

    cache = {}
    rows = []
    for pr in wanted:
        loc = pr2loc.get(pr)
        if not loc:
            continue
        f, line = loc
        if f not in cache:
            p = Path(scene_dir) / f.replace("/", os.sep)
            try:
                cache[f] = read_lines(p)
            except Exception:
                cache[f] = None
        lines = cache[f]
        if not lines:
            continue
        raw = lines[line - 1] if line - 1 < len(lines) else ""
        if not raw:
            continue
        obj = None
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        rows.append({
            "pr": pr,
            "techniques": sorted(pr2ta.get(pr, [])),
            "steps": sorted(pr2step.get(pr, [])),
            "file": f,
            "obj": obj,
            "raw": raw if obj is None else None,
        })
    return lab, rows


def profile(group, scenario, scene_dir, label_dir):
    lab, rows = reconstruct(scene_dir, label_dir)
    ta = {k: len(v) for k, v in (lab.get("ta_physical_ids") or {}).items()}
    steps = {k: len(v) for k, v in (lab.get("storyline_attack_steps") or {}).items()}

    markers = Counter()
    uas = Counter()
    net_rows = 0
    host_rows = 0
    for r in rows:
        text = r["raw"] if r["raw"] is not None else json.dumps(r["obj"], ensure_ascii=False)
        for m in MARKER.findall(text):
            markers[m] += 1
        if "ZEEK" in r["file"]:
            net_rows += 1
            o = r["obj"] or {}
            ua = str(o.get("user_agent") or "")
            if ua:
                uas[ua] += 1
        else:
            host_rows += 1

    # how many steps, and how the techniques spread over them
    step_tech = {}
    for st, lst in (lab.get("storyline_attack_steps") or {}).items():
        techs = Counter()
        for pr in lst:
            for ta_id in (lab.get("ta_physical_ids") or {}).get("", []):
                pass
        step_tech[st] = len(lst)

    return {
        "group": group,
        "scenario": scenario,
        "n_annotated_requests": len(rows),
        "n_network_rows": net_rows,
        "n_host_rows": host_rows,
        "n_techniques": len(ta),
        "techniques": {k: {"count": v, "name": TA_NAME.get(k, "")} for k, v in sorted(ta.items())},
        "n_storyline_steps": len(steps),
        "storyline_step_sizes": {k: v for k, v in sorted(steps.items())},
        "host_log_markers": dict(markers.most_common(20)),
        "annotated_user_agents": dict(uas.most_common(10)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="corpus root containing the two groups")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    root = Path(args.root)
    profiles = []
    for group, dirname in (("ai_agent", "AI\u9a71\u52a8benchmark"), ("apt", "\u4f20\u7edfAPTbenchmark")):
        lab_dir = root / dirname / "\u6807\u7b7e"
        scene_dir = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not lab_dir.is_dir():
            print("  (missing %s)" % lab_dir)
            continue
        for sc in sorted(p.name for p in lab_dir.iterdir() if p.is_dir()):
            prof = profile(group, sc, scene_dir / sc, lab_dir / sc)
            profiles.append(prof)
            print("  %-9s %-34s techniques=%-2d steps=%-2d annotated=%-5d markers=%s" % (
                group, sc, prof["n_techniques"], prof["n_storyline_steps"],
                prof["n_annotated_requests"], sum(prof["host_log_markers"].values())))

    def agg(group, key):
        vals = [p[key] for p in profiles if p["group"] == group]
        vals.sort()
        return vals[len(vals) // 2] if vals else None

    print()
    print("AI-driven vs traditional APT (medians over the scenarios):")
    for key in ("n_techniques", "n_storyline_steps", "n_annotated_requests", "n_host_rows"):
        print("  %-24s AI %-8s APT %-8s" % (key, agg("ai_agent", key), agg("apt", key)))

    tech_counter = {"ai_agent": Counter(), "apt": Counter()}
    for p in profiles:
        for ta_id, info in p["techniques"].items():
            tech_counter[p["group"]][ta_id] += 1
    all_ta = sorted(set(tech_counter["ai_agent"]) | set(tech_counter["apt"]),
                    key=lambda t: -(tech_counter["ai_agent"][t] + tech_counter["apt"][t]))
    print()
    print("ATT&CK techniques, number of scenarios using them:")
    print("  %-8s %-38s %6s %6s" % ("id", "name", "AI", "APT"))
    for t in all_ta:
        print("  %-8s %-38s %6d %6d" % (t, TA_NAME.get(t, ""), tech_counter["ai_agent"][t], tech_counter["apt"][t]))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark_decision_profiles.json").write_text(
        json.dumps(profiles, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "benchmark_decision_profiles.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
