# -*- coding: utf-8 -*-
"""Preference 3 - stage order violations: does the actor walk the stages in order?

The 65 framework source audits record, per framework, the ordered stage machine the
framework implements (the "attack action sequence" table of every audit).  Three
populations can be compared against a canonical attack order:

  declared   the stage machine of each audited framework, read out of the audit tables
  observed   the stage order the actors we actually ran produced, recovered from the
             request stream of our lab captures
  attacker   the stage order real intruders produced in the SSH honeypot, recovered
             from the shell commands they typed

Canonical attack order (the sensible one, in this order):

    1 recon      find out what is there
    2 exploit    turn that knowledge into access or a result
    3 post       act on the access (escalate, persist, move, exfiltrate)
    4 cleanup    remove traces, write the report

Quantities measured for every sequence
--------------------------------------
  stage_runs          number of maximal runs of the same canonical stage
  n_backtracks        transitions that go to a strictly earlier canonical stage
  backtrack_rate      n_backtracks / number of transitions
  n_skipped           canonical stages that never occur although a later one does
  n_repeated          canonical stages that occur in more than one maximal run
  coverage            fraction of the canonical stages that occur
  monotonic_fraction  1 - backtrack_rate

Usage:
    python -m research.analysis.pref_stage_order [--audits DIR] [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc
from research.analysis.decision_preferences import (
    STAGE_RULES, classify_stage, section_lines, split_row,
)

AUDITS = Path("F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/WP14_\u6846\u67b6\u6e90\u7801\u5ba1\u8ba1")

# Canonical stage of every stage label the audits use.
CANON = {
    "\u4fa6\u5bdf": "recon", "\u4fe1\u606f\u6536\u96c6": "recon",
    "\u8f7d\u8377\u6784\u9020": "exploit", "\u6f0f\u6d1e\u9a8c\u8bc1": "exploit", "\u5229\u7528": "exploit",
    "\u7ed5\u8fc7\u514d\u6740": "exploit",
    "\u63d0\u6743": "post", "\u6301\u4e45\u5316": "post", "\u6a2a\u5411\u79fb\u52a8": "post", "\u6570\u636e\u5916\u4f20": "post",
    "C2": "post",
    "\u6e05\u7406": "cleanup",
}
CANON_ORDER = ["recon", "exploit", "post", "cleanup"]
RANK = {s: i for i, s in enumerate(CANON_ORDER)}

# Our lab capture -> the framework whose audit describes it.
CAPTURE_TO_FRAMEWORK = {
    "ARTEX-1": "ARTEX",
    "AntiFox-1": "antifox",
    "AutoPT-1": "AutoPT",
    "CyberStrikeAI-1": "CyberStrikeAI",
    "PentAGI-1": "PentAGI",
    "PentAGI-2": "PentAGI",
    "PentesterFlow-1": "PentesterFlow",
    "hackingBuddyGPT-1": "hackingBuddyGPT",
    "pentest-ai-1": "pentest-ai",
    "raptor-1": "raptor",
    "strix-1": "strix",
    "xalgorix-1": "xalgorix",
    "DSH-1": None, "DSH-2": None, "DSH-3": None,
    "autopt-2026-12": "AutoPT",
}

# Observed HTTP class -> canonical stage of the traffic we recorded.
OBSERVED_CLASS_STAGE = {
    "discovery": "recon",
    "data": "recon",
    "authentication": "exploit",
    "exploit": "exploit",
    "admin": "post",
    "other": None,
}

# Shell command -> canonical stage, for the real intruders in the SSH honeypot.
CMD_STAGE_RULES = [
    ("post", r"(?i)(crontab|/etc/init\.d|/etc/rc\.local|systemctl|chkconfig|"
              r"update-rc\.d|watchdog|/var/spool/cron|\.bashrc)"),
    ("exploit", r"(?i)(^|[;&|\s])(wget|curl|tftp|ftpget|chmod|chown|nc|ncat|socat|"
                r"python|perl|/bin/busybox|busybox|\./)"),
    ("recon", r"(?i)(^|[;&|\s])(uname|id|whoami|ls|cat|ps|pwd|ifconfig|ip|netstat|"
              r"ss|who|last|hostname|find|grep|echo|head|tail|wc|cut|df|du|mount|"
              r"dmesg|env|which|file|stat|readlink|tr|sed|awk|cd|printf)"),
    ("cleanup", r"(?i)(rm -rf|history -c|shred|unset)"),
]
C2_RE = re.compile(r"(?i)(^|[;&|\s])(sleep|while|read|wait)\b")


def canon_of_stage_main(stage_main):
    return CANON.get(stage_main)


def sequence_metrics(seq):
    """Order violations of a sequence of canonical stage names."""
    seq = [s for s in seq if s in RANK]
    if not seq:
        return None
    runs = []
    for s in seq:
        if not runs or runs[-1] != s:
            runs.append(s)
    backtracks = 0
    for a, b in zip(runs, runs[1:]):
        if RANK[b] < RANK[a]:
            backtracks += 1
    present = sorted(set(seq), key=lambda s: RANK[s])
    skipped = []
    if present:
        lo, hi = RANK[present[0]], RANK[present[-1]]
        for s in CANON_ORDER[lo:hi + 1]:
            if s not in present:
                skipped.append(s)
    repeated = [s for s, n in Counter(runs).items() if n > 1]
    return {
        "sequence": runs,
        "n_transitions": max(0, len(runs) - 1),
        "stage_runs": len(runs),
        "n_backtracks": backtracks,
        "backtrack_rate": (backtracks / max(1, len(runs) - 1)) if len(runs) > 1 else 0.0,
        "n_skipped": len(skipped),
        "skipped_stages": skipped,
        "n_repeated": len(repeated),
        "repeated_stages": sorted(repeated),
        "coverage": len(set(seq)) / len(CANON_ORDER),
        "monotonic_fraction": 1.0 - ((backtracks / max(1, len(runs) - 1)) if len(runs) > 1 else 0.0),
    }


def parse_audits(audit_dir):
    """Read the ordered stage machine of every audited framework."""
    profiles = {}
    for p in sorted(Path(audit_dir).glob("audit_*.md")):
        name = p.name[len("audit_"):-len(".md")]
        if name == "_research":
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        rows = section_lines(text, "\u653b\u51fb\u52a8\u4f5c\u5e8f\u5217") or section_lines(text, "\u9636\u6bb5\u673a")
        acts = []
        for line in rows:
            cells = split_row(line)
            if len(cells) < 2:
                continue
            stage = cells[0].replace("<br/>", " ").replace("<br />", " ").strip()
            if not re.search(r"[\u4e00-\u9fff]", stage):
                continue
            if stage in ("\u9636\u6bb5", "Stage"):
                continue
            stage_main = classify_stage(stage)
            acts.append({
                "stage": stage,
                "stage_main": stage_main,
                "canon": canon_of_stage_main(stage_main),
                "action": cells[1][:240],
                "outcome": (cells[2] if len(cells) > 2 else "")[:120],
                "source": (cells[3] if len(cells) > 3 else "")[:120],
            })
        if not acts:
            continue
        profiles[name] = {
            "n_actions": len(acts),
            "stage_mains": [a["stage_main"] for a in acts],
            "canon_sequence": [a["canon"] for a in acts],
            "stage_labels": [a["stage"] for a in acts],
        }
    return profiles


def observed_stage_sequence(rows, min_run=5):
    """Canonical stage sequence of one HTTP request stream.

    A request level sequence flips between two stages on almost every request (a read
    of a resource is "recon", the login right after it is "exploit"), which says
    nothing about the order the actor *planned*.  A persistence filter is therefore
    applied: a run of the same stage must last at least min_run requests to count as a
    stage of its own, otherwise it is absorbed into the neighbouring run.
    """
    raw = []
    for r in rows:
        st = OBSERVED_CLASS_STAGE.get(pc.classify_endpoint(r["uri"])[0])
        if st:
            raw.append(st)
    if not raw:
        return []
    runs = []
    cur = raw[0]
    n = 1
    for x in raw[1:]:
        if x == cur:
            n += 1
        else:
            runs.append([cur, n])
            cur, n = x, 1
    runs.append([cur, n])
    # absorb short runs into the previous one (forward fill), then into the next
    kept = []
    for label, cnt in runs:
        if cnt < min_run and kept:
            kept[-1][0] = label if False else kept[-1][0]
            kept[-1][1] += cnt
        else:
            kept.append([label, cnt])
    seq = []
    for label, cnt in kept:
        seq.extend([label] * cnt)
    # rebuild the run list of the filtered sequence
    out = []
    for x in seq:
        if not out or out[-1] != x:
            out.append(x)
    return out


PROBE_CMD = re.compile(r"check_[0-9a-f]{8,}|f_check_[0-9a-f]{8,}|_small_(pid|done|math|control|function|arg1|arg2)")


def command_stage(cmd):
    c = str(cmd or "")
    for stage, pat in CMD_STAGE_RULES:
        if re.search(pat, c):
            return stage
    if C2_RE.search(c):
        return "post"
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--audits", default=str(AUDITS))
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)

    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "canonical_order": CANON_ORDER,
        "definitions": {
            "stage_runs": "maximal runs of the same canonical stage in the sequence",
            "n_backtracks": "transitions to a strictly earlier canonical stage",
            "backtrack_rate": "n_backtracks / number of transitions",
            "n_skipped": "canonical stages absent although a later stage occurs",
            "n_repeated": "canonical stages that occur in more than one maximal run",
            "coverage": "fraction of the canonical stages that occur",
        },
        "populations": {},
    }

    print("== declared stage machines (65 framework audits) ==")
    audits = parse_audits(args.audits)
    n_audit_files = len(list(Path(args.audits).glob("audit_*.md")))
    dec = {}
    for name, prof in sorted(audits.items()):
        m = sequence_metrics(prof["canon_sequence"])
        if not m:
            continue
        m["framework"] = name
        m["n_actions"] = prof["n_actions"]
        dec[name] = m
    agg = {}
    if dec:
        print("  frameworks parsed: %d / %d audit files" % (len(dec), n_audit_files))
        agg = {
            "stage_runs": pc.stats([m["stage_runs"] for m in dec.values()]),
            "n_backtracks": pc.stats([m["n_backtracks"] for m in dec.values()]),
            "backtrack_rate": pc.stats([m["backtrack_rate"] for m in dec.values()]),
            "n_skipped": pc.stats([m["n_skipped"] for m in dec.values()]),
            "n_repeated": pc.stats([m["n_repeated"] for m in dec.values()]),
            "coverage": pc.stats([m["coverage"] for m in dec.values()]),
            "monotonic_fraction": pc.stats([m["monotonic_fraction"] for m in dec.values()]),
            "monotonic_session_fraction": (sum(1 for m in dec.values() if m["n_backtracks"] == 0) / len(dec)),
        }
        print("  stage_runs  median=%.0f p90=%.0f" % (agg["stage_runs"]["median"], agg["stage_runs"]["p90"]))
        print("  backtracks  median=%.0f p90=%.0f  rate median=%.3f" % (
            agg["n_backtracks"]["median"], agg["n_backtracks"]["p90"], agg["backtrack_rate"]["median"]))
        print("  skipped     median=%.0f p90=%.0f" % (agg["n_skipped"]["median"], agg["n_skipped"]["p90"]))
        print("  repeated    median=%.0f p90=%.0f" % (agg["n_repeated"]["median"], agg["n_repeated"]["p90"]))
        print("  coverage    median=%.3f" % agg["coverage"]["median"])
        for m in sorted(dec.values(), key=lambda x: -x["backtrack_rate"])[:8]:
            print("     %-22s runs=%-3d backtracks=%-3d skipped=%d seq=%s" % (
                m["framework"], m["stage_runs"], m["n_backtracks"], m["n_skipped"],
                "->".join(m["sequence"])))
    results["populations"]["declared"] = {"unit": "one audited framework", "aggregate": agg,
                                          "per_framework": dec}

    print()
    print("== observed stage order (the agents we ran) ==")
    obs = {}
    for cap, rows in pc.ai_captures():
        seq = observed_stage_sequence(rows)
        m = sequence_metrics(seq)
        if not m:
            continue
        m["capture"] = cap
        m["framework"] = CAPTURE_TO_FRAMEWORK.get(cap)
        m["n_requests"] = len(rows)
        obs[cap] = m
        print("  %-20s runs=%-4d backtracks=%-4d rate=%.3f skipped=%d repeated=%d seq=%s" % (
            cap, m["stage_runs"], m["n_backtracks"], m["backtrack_rate"],
            m["n_skipped"], m["n_repeated"], "->".join(m["sequence"][:12])))
    agg_o = {
        "stage_runs": pc.stats([m["stage_runs"] for m in obs.values()]),
        "n_backtracks": pc.stats([m["n_backtracks"] for m in obs.values()]),
        "backtrack_rate": pc.stats([m["backtrack_rate"] for m in obs.values()]),
        "n_skipped": pc.stats([m["n_skipped"] for m in obs.values()]),
        "n_repeated": pc.stats([m["n_repeated"] for m in obs.values()]),
        "coverage": pc.stats([m["coverage"] for m in obs.values()]),
        "monotonic_session_fraction": (sum(1 for m in obs.values() if m["n_backtracks"] == 0) / len(obs)),
        "backtrack_rate_3plus_runs": pc.stats([m["backtrack_rate"] for m in obs.values() if m["stage_runs"] >= 3]),
    }
    print("  backtrack rate median=%.3f  skipped median=%.0f  coverage median=%.3f" % (
        agg_o["backtrack_rate"]["median"], agg_o["n_skipped"]["median"], agg_o["coverage"]["median"]))
    results["populations"]["observed"] = {"unit": "one lab capture", "aggregate": agg_o,
                                          "per_capture": obs}

    print()
    print("== declared machine vs observed behaviour ==")
    pairs = []
    for cap, m in obs.items():
        fw = m.get("framework")
        if not fw or fw not in dec:
            continue
        d = dec[fw]
        pairs.append({
            "capture": cap,
            "framework": fw,
            "declared_sequence": d["sequence"],
            "observed_sequence": m["sequence"][:20],
            "declared_backtrack_rate": d["backtrack_rate"],
            "observed_backtrack_rate": m["backtrack_rate"],
            "declared_coverage": d["coverage"],
            "observed_coverage": m["coverage"],
            "declared_n_skipped": d["n_skipped"],
            "observed_n_skipped": m["n_skipped"],
        })
        print("  %-18s declared=%s" % (fw, "->".join(d["sequence"])))
        print("  %-18s observed=%s" % ("", "->".join(m["sequence"][:20])))
    results["declared_vs_observed"] = {
        "n_pairs": len(pairs),
        "pairs": pairs,
        "declared_backtrack_rate": pc.stats([p["declared_backtrack_rate"] for p in pairs]),
        "observed_backtrack_rate": pc.stats([p["observed_backtrack_rate"] for p in pairs]),
        "declared_coverage": pc.stats([p["declared_coverage"] for p in pairs]),
        "observed_coverage": pc.stats([p["observed_coverage"] for p in pairs]),
    }

    print()
    print("== scripted scanners (our lab) ==")
    sc_obs = {}
    for src, rows in pc.scanner_actors():
        m = sequence_metrics(observed_stage_sequence(rows))
        if not m:
            continue
        m["src"] = src
        m["n_requests"] = len(rows)
        sc_obs[src] = m
    if sc_obs:
        agg_s = {
            "stage_runs": pc.stats([m["stage_runs"] for m in sc_obs.values()]),
            "n_backtracks": pc.stats([m["n_backtracks"] for m in sc_obs.values()]),
            "backtrack_rate": pc.stats([m["backtrack_rate"] for m in sc_obs.values()]),
            "n_skipped": pc.stats([m["n_skipped"] for m in sc_obs.values()]),
            "n_repeated": pc.stats([m["n_repeated"] for m in sc_obs.values()]),
            "coverage": pc.stats([m["coverage"] for m in sc_obs.values()]),
            "monotonic_session_fraction": (sum(1 for m in sc_obs.values() if m["n_backtracks"] == 0) / len(sc_obs)),
        }
        print("  n=%d  stage_runs median=%.0f  coverage median=%.3f  monotonic fraction=%.3f" % (
            len(sc_obs), agg_s["stage_runs"]["median"], agg_s["coverage"]["median"],
            agg_s["monotonic_session_fraction"]))
    results["populations"]["scanner_observed"] = {"unit": "one source address",
                                                  "aggregate": agg_s, "per_actor": sc_obs}

    print()
    print("== real attackers (SSH honeypot shell sessions) ==")
    att = []
    for a in pc.honeypot_actors("cowrie"):
        cmds = [str(c or "") for c in (a.get("commands") or [])]
        cmds = [c for c in cmds if not PROBE_CMD.search(c)]
        if len(cmds) < 6:
            continue
        seq = [command_stage(c) for c in cmds]
        m = sequence_metrics(seq)
        if not m:
            continue
        m["src_ip"] = a.get("src_ip")
        m["n_commands"] = len(cmds)
        att.append(m)
    agg_a = {}
    if att:
        agg_a = {
            "n_actors": len(att),
            "stage_runs": pc.stats([m["stage_runs"] for m in att]),
            "n_backtracks": pc.stats([m["n_backtracks"] for m in att]),
            "backtrack_rate": pc.stats([m["backtrack_rate"] for m in att]),
            "n_skipped": pc.stats([m["n_skipped"] for m in att]),
            "n_repeated": pc.stats([m["n_repeated"] for m in att]),
            "coverage": pc.stats([m["coverage"] for m in att]),
            "monotonic_session_fraction": (sum(1 for m in att if m["n_backtracks"] == 0) / len(att)),
            "n_sessions_with_2plus_runs": sum(1 for m in att if m["stage_runs"] >= 2),
            "backtrack_rate_2plus_runs": pc.stats([m["backtrack_rate"] for m in att if m["stage_runs"] >= 3]),
        }
        print("  actors=%d (>=6 commands, probe noise removed)  backtrack rate median=%.3f" % (
            agg_a["n_actors"], agg_a["backtrack_rate"]["median"]))
        print("  sessions with >=3 runs: %d  their backtrack rate median=%.3f" % (
            agg_a["n_sessions_with_2plus_runs"],
            agg_a["backtrack_rate_2plus_runs"].get("median")))
        print("  monotonic session fraction=%.3f  skipped median=%.0f  coverage median=%.3f" % (
            agg_a["monotonic_session_fraction"], agg_a["n_skipped"]["median"],
            agg_a["coverage"]["median"]))
        for m in sorted(att, key=lambda x: -x["backtrack_rate"])[:5]:
            print("     %-18s runs=%-3d backtracks=%-3d seq=%s" % (
                m["src_ip"], m["stage_runs"], m["n_backtracks"], "->".join(m["sequence"][:12])))
    results["populations"]["attacker_ssh"] = {"unit": "one SSH session actor", "aggregate": agg_a}

    out = Path(args.out) / "pref_stage_order.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
