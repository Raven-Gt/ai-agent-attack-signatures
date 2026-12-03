# -*- coding: utf-8 -*-
# Why the word list veto fires on an agent that is genuinely trying an exploit.
#
# The veto fires on a high failure rate and a high switch ratio. On the vulnerable target
# and the host shaped target the agent fails almost every request and rarely comes back to
# the same endpoint, because it is trying to exploit rather than enumerating. The question
# this measures is whether anything in the feature set separates that from a word list.
from __future__ import annotations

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

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

KEYS = ["f6_failure_rate", "f6_fail_switch_ratio", "f6_fail_count", "f6_reqs_per_template",
        "f6_templates", "f6_arg_variety", "f6_args_per_template", "f6_distinct_endpoints",
        "f5_distinct_templates", "f5_404_ratio", "f5_2xx_ratio", "f5_5xx_ratio",
        "f5_path_depth_mean", "f5_budget_auth_share", "f9_ua_families", "f9_ua_switches",
        "f4_think_ratio", "f4_machine_x_think", "f5_budget_concentration",
        "f7_never_auth", "f5_403_ratio", "f6_repeat_request_ratio", "f6_verify_backtrack",
        "f3_err_to_2xx_k3", "f3_err_new_family", "f5_discovery_rate"]


def to_requests(rows):
    out = []
    for o in rows:
        ts = o.get("ts")
        try:
            ts = _parse_ts(ts) if isinstance(ts, str) else ts
        except Exception:
            ts = None
        try:
            status = int(o.get("status") or 0)
        except Exception:
            status = 0
        try:
            nbytes = int(o.get("bytes") or 0)
        except Exception:
            nbytes = 0
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=nbytes, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
            ua=str(o.get("ua") or ""), ref="", user=str(o.get("user") or "-"),
            role=str(o.get("role") or "-"), body=str(o.get("body") or "")))
    return out


def load_rows(path):
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            pass
    return rows


def main():
    groups = defaultdict(list)
    labels = {}
    for d in sorted((ROOT / "data" / "positive").iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        scenario = meta.get("scenario", "business")
        by = defaultdict(list)
        for r in to_requests(load_rows(apf)):
            role = label_for_request(lab, r.src, r.ua)
            if role == "noise":
                continue
            by[(r.src, role)].append(r)
        for key, reqs in by.items():
            if len(reqs) < 5:
                continue
            g = "%s/%s" % (scenario, key[1])
            groups[g].append(fx.extract_features(reqs))
            labels[g] = d.name

    for g in sorted(groups):
        print("%-28s %d actors" % (g, len(groups[g])))

    print("=== the quantities the two vetoes key on ===")
    print("  %-26s %s" % ("group", "  ".join("%-13s" % k[:13] for k in KEYS)))
    for g in sorted(groups):
        line = "  %-26s " % g
        for k in KEYS:
            vals = sorted(x.get(k, 0.0) for x in groups[g])
            line += "%-13.3f " % (vals[len(vals) // 2] if vals else 0.0)
        print(line)

    print("=== what each veto fires on ===")
    print("  %-26s %-8s %-8s %s" % ("group", "E15", "E17", "score"))
    for g in sorted(groups):
        for f in groups[g]:
            rules = {r.rid: r for r in ev.build_rules()}
            e15 = rules["E15"].condition(f)
            e17 = rules["E17"].condition(f)
            s = ev.score_window(f, threshold=0.35)
            print("  %-26s %-8s %-8s %.4f %s" % (g, e15, e17, s["score"], s["verdict"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())