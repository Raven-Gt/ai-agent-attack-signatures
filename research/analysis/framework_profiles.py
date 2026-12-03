# -*- coding: utf-8 -*-
# Profile what each framework looks like in the traffic.
#
# The matrix produced one capture per framework and target.  This turns each capture into
# a profile of the behaviour that distinguishes it, which is what a framework taxonomy
# has to be built on.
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
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

PROFILE = [
    ("f6_reqs_per_template", "requests per endpoint template"),
    ("f6_templates", "distinct endpoint templates"),
    ("f6_arg_variety", "argument variety"),
    ("f6_failure_rate", "failure rate"),
    ("f6_fail_switch_ratio", "moves on after a failure"),
    ("f5_2xx_ratio", "share that succeeded"),
    ("f5_404_ratio", "share that was not found"),
    ("f5_distinct_templates", "distinct templates"),
    ("f5_path_depth_mean", "mean path depth"),
    ("f5_budget_auth_share", "share spent on authentication"),
    ("f5_budget_concentration", "concentration of the effort"),
    ("f7_never_auth", "never authenticated"),
    ("f5_403_ratio", "share refused"),
    ("f4_think_ratio", "requests preceded by a pause"),
    ("f4_machine_x_think", "machine pace against a pause"),
    ("f9_ua_families", "user agent families"),
    ("f9_ua_switches", "user agent switches"),
    ("f3_err_to_2xx_k3", "succeeded after failures"),
    ("f3_err_new_family", "new error shape after a failure"),
    ("f11_body_present_ratio", "carries a body"),
    ("f11_body_policy_ratio", "carries a policy"),
    ("f11_body_generated_id_ratio", "carries a generated identifier"),
    ("f13_api_spec_ratio", "asks for an interface document"),
    ("f6_repeat_request_ratio", "repeated requests"),
    ("f6_verify_backtrack", "comes back to verify"),
]


def to_requests(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        ts = None
        try:
            ts = _parse_ts(o.get("ts")) if isinstance(o.get("ts"), str) else None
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


def main(argv=None):
    cap_root = Path("/home/raven/crapi-lab/research/captures")
    if not cap_root.exists():
        cap_root = ROOT / "data" / "positive"
    rows = []
    for d in sorted(cap_root.iterdir()):
        if not d.is_dir():
            continue
        apf = d / "access.jsonl"
        if not apf.exists() or apf.stat().st_size == 0:
            continue
        reqs = to_requests(apf)
        if len(reqs) < 20:
            continue
        f = fx.extract_features(reqs)
        s = ev.score_window(f, threshold=0.35)
        rows.append({"capture": d.name, "requests": len(reqs), "features": f,
                     "score": s["score"], "verdict": s["verdict"],
                     "fired": [x["rule"] for x in s.get("fired", [])],
                     "markers": _markers(apf)})
    if not rows:
        print("no captures found")
        return 1
    print("=== per capture ===")
    print("  %-26s %8s %8s  %-14s %s" % ("capture", "requests", "score", "verdict", "markers"))
    for r in rows:
        print("  %-26s %8d %8.4f  %-14s %s" % (r["capture"], r["requests"], r["score"],
                                     r["verdict"], r["markers"]))

    print("=== the quantities that separate the frameworks ===")
    print("  %-26s %s" % ("capture", "  ".join("%-13s" % k[:13] for k, _ in PROFILE)))
    for r in rows:
        line = "  %-26s " % r["capture"]
        for k, _ in PROFILE:
            line += "%-13.3f " % float(r["features"].get(k, 0.0))
        print(line)

    print("=== rule firing ===")
    for r in rows:
        print("  %-26s %s" % (r["capture"], ",".join(r["fired"])))

    out = Path("/mnt/f/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u6821\u51c6/framework_profiles.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % out)
    return 0


def _markers(path):
    counts = defaultdict(int)
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        m = o.get("marker")
        if m:
            counts[m] += 1
    return dict(counts)


if __name__ == "__main__":
    raise SystemExit(main())