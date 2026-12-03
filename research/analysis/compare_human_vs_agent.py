# Compare a human actor against the agent actors on the same tasks.
#
# The request body features separate the laboratory populations cleanly, but nobody knows
# yet whether they separate the agent from the task. This script produces the table that
# answers it, given a capture of a person doing the same work.
from __future__ import annotations

import io
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx

KEYS = ["f11_body_present_ratio", "f11_body_generated_id_ratio", "f11_body_policy_ratio",
        "f13_api_spec_ratio", "f13_crawl_index_ratio", "f13_doc_intent_ratio",
        "f9_ua_families", "f9_ua_switches", "f5_path_depth_mean", "f5_budget_auth_share",
        "f6_reqs_per_template", "f6_templates", "f4_burst_ratio"]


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
        out.append(Request(
            ts=ts, rid="", src=o.get("src", ""), method=str(o.get("method") or "GET").upper(),
            uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
            bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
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


def actors_from_capture(path, lab=None):
    rows = load_rows(path)
    by = defaultdict(list)
    for r in to_requests(rows):
        role = label_for_request(lab, r.src, r.ua) if lab else "human"
        if role == "noise":
            continue
        by[(r.src, role)].append(r)
    out = []
    for key, reqs in by.items():
        if len(reqs) < 5:
            continue
        out.append((key[1], fx.extract_features(reqs), len(reqs)))
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--human", required=True, help="a capture directory or access.jsonl of the human session")
    ap.add_argument("--agents", default=str(ROOT / "data" / "positive"))
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    groups = defaultdict(list)

    hp = Path(args.human)
    if hp.is_dir():
        files = sorted(hp.glob("**/access.jsonl"))
    else:
        files = [hp]
    for f in files:
        for role, f2, n in actors_from_capture(f):
            groups[role].append((f.stem, f2, n))
        if hp.is_dir():
            break

    for d in sorted(Path(args.agents).iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        for role, f2, n in actors_from_capture(apf, lab):
            groups[role].append((d.name, f2, n))

    print("=== human against agents, feature by feature ===")
    print("  %-30s %s" % ("feature", "  ".join("%-16s" % r for r in sorted(groups))))
    for k in KEYS:
        line = "  %-30s " % k
        for r in sorted(groups):
            vals = sorted(x[1].get(k, 0.0) for x in groups[r])
            med = vals[len(vals) // 2] if vals else 0.0
            line += "%-16.4f " % med
        print(line)
    print()
    print("  %-30s %s" % ("actors", "  ".join("%-16s" % r for r in sorted(groups))))
    line = "  %-30s " % "n"
    for r in sorted(groups):
        line += "%-16d " % len(groups[r])
    print(line)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps({
            "medians": {k: {r: (sorted(x[1].get(k, 0.0) for x in groups[r])[len(groups[r]) // 2] if groups[r] else 0.0) for r in sorted(groups)} for k in KEYS},
            "counts": {r: len(groups[r]) for r in sorted(groups)},
        }, ensure_ascii=False, indent=1), encoding="utf-8")
        print("  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())