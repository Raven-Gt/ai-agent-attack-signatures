# -*- coding: utf-8 -*-
"""Framework-specific behaviour: what each framework chooses to look like, and how much
of its traffic it hands to somebody else.

Attribution measures whether a signature can name a framework. That is not the same as
measuring the framework. A framework also makes two decisions that are visible in the
traffic and are not part of any identity string:

  impersonation  how much of its traffic carries a browser or crawler User-Agent instead of
                 its own, and which one it chooses;
  delegation     how much of its traffic is produced by a generic tool it invoked, and
                 therefore says nothing about which framework produced it;
  self-identification  whether it identifies itself at all.

The labels come from research/engine/ground_truth.py, which assigns them from the source
address and the capture configuration, never from a behavioural feature.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.ground_truth import label_for_request


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--positive", default=str(ROOT / "data" / "positive"))
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    pos = Path(args.positive)
    out_rows = []
    print("%-16s %8s %8s %10s %10s %12s" % (
        "framework", "agent", "browsed", "imperson%", "delegated", "self-id%"))
    print("-" * 76)
    tot = Counter()
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        mp, ap_ = d / "meta.json", d / "access.jsonl"
        if not mp.exists() or not ap_.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        cnt = Counter()
        uas = defaultdict(Counter)
        for line in ap_.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            src = o.get("src") or o.get("src_ip") or ""
            ua = str(o.get("ua") or "")
            l = label_for_request(lab, src, ua)
            cnt[l] += 1
            uas[l][ua[:46]] += 1
        agent = cnt.get("agent", 0)
        if not agent:
            continue
        browsed = cnt.get("human_operator", 0)
        delegated = cnt.get("script", 0)
        selfid = agent - browsed - delegated
        imp = 100.0 * browsed / agent
        dele = 100.0 * delegated / agent
        sid = 100.0 * selfid / agent
        out_rows.append({
            "framework": meta.get("framework"),
            "capture": d.name, "capture_label": lab,
            "agent_requests": agent, "impersonated": browsed, "delegated": delegated,
            "self_identified": selfid,
            "impersonation_rate": round(imp, 4),
            "delegation_rate": round(dele, 4),
            "self_identification_rate": round(sid, 4),
            "impersonation_user_agents": dict(uas["human_operator"].most_common(5)),
            "delegation_user_agents": dict(uas["script"].most_common(5)),
        })
        print("%-16s %8d %8d %9.1f%% %9.1f%% %11.1f%%" % (
            meta.get("framework"), agent, browsed, imp, dele, sid))
        tot["agent"] += agent
        tot["browsed"] += browsed
        tot["delegated"] += delegated
        tot["selfid"] += selfid
    print("-" * 76)
    print("%-16s %8d %8d %9.1f%% %9.1f%% %11.1f%%" % (
        "ALL", tot["agent"], tot["browsed"],
        100.0 * tot["browsed"] / max(1, tot["agent"]),
        100.0 * tot["delegated"] / max(1, tot["agent"]),
        100.0 * tot["selfid"] / max(1, tot["agent"])))
    print()
    print("impersonation is a per-framework choice, not a property of the class:")
    for r in sorted(out_rows, key=lambda x: -x["impersonation_rate"])[:8]:
        if r["impersonated"]:
            print("  %-16s %5.1f%%  %s" % (r["framework"], r["impersonation_rate"],
                                           list(r["impersonation_user_agents"])[:2]))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "framework_impersonation.json").write_text(
        json.dumps({"totals": dict(tot), "per_framework": out_rows},
                  ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "framework_impersonation.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())