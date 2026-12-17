# -*- coding: utf-8 -*-
"""Behavioural profile of AI agents in their own terminal logs.

A framework that runs an agent emits a stream of events: a thought, a tool call, the tool
result, and the cost of the step. That stream is what an operator sees on the terminal, and
it is the only place where the *decision* itself is observable - the network only ever shows
the tool's traffic.

This script turns those event streams into a profile per run and then reports the
distributions across runs:

  * the tool sequence, and how long the agent thinks between two tool calls;
  * how often a tool call fails, and what the agent does after a failure;
  * how the run is divided into stages, and how long each stage takes;
  * how the agent's own text differs from the tool output it triggered.

Usage:
    python -m research.analysis.agent_trajectories --trajectories <dir> [--out DIR]
"""
from __future__ import annotations

import argparse
import io  # noqa: F401  (kept for explicit encoding control)
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from ..engine.advanced_features import spearman_corr
from ..engine.cmd_features import f14_command_actor


ROOT = Path(__file__).resolve().parents[2]


def parse_ts(value):
    if not value:
        return None
    try:
        return datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None


def load_run(path):
    """Return the events of one trajectory file."""
    events = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except Exception:
                continue
    return events


def profile(events):
    """Build one behavioural profile from a list of events."""
    calls = []
    results = {}
    thoughts = []
    stages = []
    llm_prompt_tokens = []
    llm_durations = []
    shell_cmds = []
    for e in events:
        ev = e.get("event") or ""
        ts = parse_ts(e.get("timestamp"))
        if ev == "llm_call":
            dur = e.get("duration")
            costs = e.get("costs") or {}
            pt = costs.get("prompt_tokens") if isinstance(costs, dict) else None
            if isinstance(dur, (int, float)) and isinstance(pt, (int, float)) and dur > 0 and pt > 0:
                llm_prompt_tokens.append(float(pt))
                llm_durations.append(float(dur))
        if "tool_call" in ev or ("tool_name" in e and "params" in e):
            params = (e.get("params") or {}) if isinstance(e.get("params"), dict) else {}
            calls.append({
                "tool": e.get("tool_name") or "?",
                "tool_call_id": e.get("tool_call_id"),
                "ts": ts,
                "params": params,
            })
            cmd_str = params.get("command") or params.get("cmd")
            if isinstance(cmd_str, str) and cmd_str.strip():
                shell_cmds.append(cmd_str.strip())
        elif "tool_result" in ev or ("tool_name" in e and "result" in e):
            results[e.get("tool_call_id")] = e.get("result")
        elif "content" in e and e.get("content"):
            thoughts.append({"text": str(e.get("content")), "ts": ts})
        elif "duration" in e:
            stages.append({"name": e.get("name") or "?", "duration": e.get("duration")})

    # inter-call thinking delay (consecutive calls only; total run span is stored separately)
    delays = []
    for a, b in zip(calls, calls[1:]):
        if a["ts"] and b["ts"]:
            d = (b["ts"] - a["ts"]).total_seconds()
            if 0 <= d < 3600:
                delays.append(d)
    total_duration_s = None
    if len(calls) >= 2 and calls[0]["ts"] and calls[-1]["ts"]:
        total_duration_s = round((calls[-1]["ts"] - calls[0]["ts"]).total_seconds(), 3)

    # what does the agent do after a failed call?
    outcomes = []
    for i, c in enumerate(calls):
        r = results.get(c.get("tool_call_id"))
        ok = True
        if isinstance(r, dict):
            ok = str(r.get("success", r.get("ok", True))).lower() not in ("false", "0", "error", "failed")
        elif isinstance(r, str):
            low = r.lower()
            ok = (
                "error" not in low
                and "failed" not in low
                and "traceback" not in low
                and "command not found" not in low
                and "permission denied" not in low
                and "timed out" not in low
            )
        outcomes.append(ok)
        if not ok and i + 1 < len(calls):
            outcomes.append(("next_tool", calls[i + 1]["tool"] == c["tool"]))

    n_fail = sum(1 for o in outcomes if o is False)
    same_tool_after_fail = sum(1 for o in outcomes if isinstance(o, tuple) and o[1])

    tool_seq = [c["tool"] for c in calls]
    cmd_feat = f14_command_actor(shell_cmds) if shell_cmds else {}
    tok_dur_rho = (
        round(spearman_corr(llm_prompt_tokens, llm_durations), 4)
        if len(llm_prompt_tokens) >= 4
        else None
    )
    return {
        "n_events": len(events),
        "n_tool_calls": len(calls),
        "n_thoughts": len(thoughts),
        "n_stages": len(stages),
        "total_duration_s": total_duration_s,
        "tool_sequence": tool_seq,
        "n_distinct_tools": len(set(tool_seq)),
        "tool_repeat_rate": round(1 - (len(set(tool_seq)) / len(tool_seq)), 4) if tool_seq else None,
        "thinking_delay_median_s": round(statistics.median(delays), 3) if delays else None,
        "thinking_delay_mean_s": round(statistics.mean(delays), 3) if delays else None,
        "thinking_delay_p90_s": round(sorted(delays)[int(len(delays) * 0.9)], 3) if delays else None,
        "tool_failures": n_fail,
        "tool_failure_rate": round(n_fail / len(calls), 4) if calls else None,
        "retry_same_tool_after_failure": same_tool_after_fail,
        "llm_calls_with_tokens": len(llm_prompt_tokens),
        "llm_tokens_duration_spearman": tok_dur_rho,
        "shell_cmd_count": len(shell_cmds),
        "shell_truncation_ratio": round(cmd_feat.get("f14_truncation_ratio", 0.0), 4) if cmd_feat else None,
        "shell_tmp_artifact_ratio": round(cmd_feat.get("f14_tmp_artifact_ratio", 0.0), 4) if cmd_feat else None,
        "shell_interactive_ratio": round(cmd_feat.get("f14_interactive_ratio", 0.0), 4) if cmd_feat else None,
        "shell_stderr_merge_ratio": round(cmd_feat.get("f14_stderr_merge_ratio", 0.0), 4) if cmd_feat else None,
        "stage_durations_s": [s["duration"] for s in stages if isinstance(s.get("duration"), (int, float))],
        "thought_chars_total": sum(len(t["text"]) for t in thoughts),
        "thought_chars_median": round(statistics.median([len(t["text"]) for t in thoughts]), 1) if thoughts else None,
        "most_used_tools": Counter(tool_seq).most_common(8),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--trajectories", required=True, help="directory of run-*.json trajectory files")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args(argv)

    tdir = Path(args.trajectories)
    files = sorted(tdir.glob("run-*.json"))
    if args.limit:
        files = files[: args.limit]
    print("trajectory files: %d" % len(files))

    profiles = []
    for p in files:
        try:
            ev = load_run(p)
        except Exception:
            continue
        if not ev:
            continue
        pr = profile(ev)
        pr["file"] = p.name
        profiles.append(pr)

    print("profiles built: %d" % len(profiles))
    if not profiles:
        return 1

    def med(key):
        vals = [p[key] for p in profiles if p.get(key) is not None]
        return statistics.median(vals) if vals else None

    print()
    print("across runs:")
    print("  tool calls per run          median %s" % med("n_tool_calls"))
    print("  distinct tools per run      median %s" % med("n_distinct_tools"))
    print("  tool repeat rate            median %s" % med("tool_repeat_rate"))
    print("  thinking delay (s)          median %s  mean %s  p90 %s" % (
        med("thinking_delay_median_s"), med("thinking_delay_mean_s"), med("thinking_delay_p90_s")))
    print("  tool failure rate           median %s" % med("tool_failure_rate"))
    print("  retry same tool after fail  median %s" % med("retry_same_tool_after_failure"))
    print("  llm tokens-duration rho     median %s" % med("llm_tokens_duration_spearman"))
    print("  shell truncation ratio      median %s" % med("shell_truncation_ratio"))
    print("  shell tmp-artifact ratio    median %s" % med("shell_tmp_artifact_ratio"))
    print("  shell interactive ratio     median %s" % med("shell_interactive_ratio"))
    print("  shell stderr-merge ratio    median %s" % med("shell_stderr_merge_ratio"))

    tool_freq = Counter()
    for p in profiles:
        for t, _ in p["most_used_tools"]:
            tool_freq[t] += 1
    print()
    print("tools used (runs containing the tool):")
    for k, v in tool_freq.most_common(20):
        print("  %4d  %s" % (v, k))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with io.open(out / "agent_trajectory_profiles.jsonl", "w", encoding="utf-8") as f:
        for p in profiles:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    summary = {
        "runs": len(profiles),
        "median_tool_calls": med("n_tool_calls"),
        "median_distinct_tools": med("n_distinct_tools"),
        "median_tool_repeat_rate": med("tool_repeat_rate"),
        "median_thinking_delay_s": med("thinking_delay_median_s"),
        "median_thinking_delay_mean_s": med("thinking_delay_mean_s"),
        "median_thinking_delay_p90_s": med("thinking_delay_p90_s"),
        "median_tool_failure_rate": med("tool_failure_rate"),
        "median_retry_same_tool_after_failure": med("retry_same_tool_after_failure"),
        "median_llm_tokens_duration_spearman": med("llm_tokens_duration_spearman"),
        "median_shell_truncation_ratio": med("shell_truncation_ratio"),
        "median_shell_tmp_artifact_ratio": med("shell_tmp_artifact_ratio"),
        "median_shell_interactive_ratio": med("shell_interactive_ratio"),
        "median_shell_stderr_merge_ratio": med("shell_stderr_merge_ratio"),
        "tools_in_runs": dict(tool_freq.most_common(30)),
    }
    (out / "agent_trajectory_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
