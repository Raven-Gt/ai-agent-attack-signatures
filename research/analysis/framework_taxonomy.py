# -*- coding: utf-8 -*-
# Place every framework on the axes that describe how it works.
#
# The axes come out of the fingerprint measurement: the features that hold still when
# the framework meets a different target, and separate one framework from another on
# the same target, are the ones that say how the framework behaves.
#
# Three axes are used.  The carrier says who made the requests.  The strategy says what
# the actor does with an endpoint.  The identity says whether the actor presents itself
# the same way each time.
from __future__ import annotations

import io
import json
import math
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
from research.engine.actor_roles import is_tool_ua
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

# The features that the fingerprint measurement found to describe the framework.
FINGERPRINT = [
    "f9_has_scanner", "f9_ua_typo_ratio", "f7_admin_role_ratio", "f9_has_browser",
    "f9_ua_families", "f9_ua_block_ratio", "f7_unauth_ratio", "f6_fail_switch_ratio",
    "f3_err_new_template", "f4_burst_ratio", "f4_machine_speed", "f13_doc_intent_ratio",
]

# The axis each feature belongs to.
AXIS = {
    "carrier": ["f9_has_scanner", "f9_ua_families", "f9_ua_block_ratio", "f9_has_browser"],
    "strategy": ["f6_fail_switch_ratio", "f3_err_new_template", "f13_doc_intent_ratio"],
    "identity": ["f7_admin_role_ratio", "f7_unauth_ratio", "f4_burst_ratio", "f4_machine_speed"],
}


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
    root = ROOT / "data" / "positive"
    rows = []
    for d in sorted(root.iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        scen = meta.get("scenario", "business")
        name = meta.get("framework") or d.name
        reqs = to_requests(apf)
        if len(reqs) < 30:
            continue
        f = fx.extract_features(reqs)
        s = ev.score_window(f, threshold=0.35)
        n_tool = sum(1 for r in reqs if is_tool_ua(r.ua))
        delegated = (n_tool / len(reqs)) if reqs else 0.0
        rows.append({"framework": name, "scenario": scen, "capture": d.name,
                     "requests": len(reqs), "delegated_ratio": round(delegated, 4),
                     "features": {k: float(f.get(k, 0.0)) for k in FINGERPRINT},
                     "score": s["score"], "verdict": s["verdict"],
                     "fired": [x["rule"] for x in s.get("fired", [])]})

    if not rows:
        print("no captures")
        return 1

    print("=== every capture, with the fingerprint features ===")
    print("  %-22s %-10s %-9s %s" % ("framework", "scenario", "requests", "  ".join("%-11s" % k[2:13] for k in FINGERPRINT)))
    for r in rows:
        print("  %-22s %-10s %-9d %s" % (r["framework"], r["scenario"], r["requests"],
                                     "  ".join("%-11.3f" % r["features"][k] for k in FINGERPRINT)))


    print("=== the axis values ===")
    print("  %-22s %-10s %-10s %-30s %-10s" % ("framework", "scenario", "delegated", "carrier", "strategy"))
    for r in rows:
        carrier = _axis(r, "carrier")
        strategy = _axis(r, "strategy")
        print("  %-22s %-10s %-10.3f %-30s %-10s" % (r["framework"], r["scenario"],
                                     r["delegated_ratio"], carrier, strategy))


    # the boundaries are the quartiles of what was measured
    def _q(vals, frac):
        v = sorted(vals)
        if not v:
            return 0.0
        k = min(len(v) - 1, max(0, int(round(frac * (len(v) - 1)))))
        return v[k]
    BOUNDS.update({
        # the carrier axis has a meaning of its own: almost all tool traffic, almost none
        # of it, or a mixture.  The other boundaries are taken from the measurement.
        "delegated": 0.85,
        "own": 0.15,
        "spec": _q([r["features"]["f13_doc_intent_ratio"] for r in rows], 0.50),
        "switch": _q([r["features"]["f6_fail_switch_ratio"] for r in rows], 0.50),
        "ua": _q([r["features"]["f9_ua_families"] for r in rows], 0.50),
    })
    print("=== the boundaries, taken from what was measured ===")
    for k in sorted(BOUNDS):
        print("  %-12s %.3f" % (k, BOUNDS[k]))
    print("")
    print("=== the classification ===")
    for r in rows:
        print("  %-22s %-10s %s" % (r["framework"], r["scenario"], _classify(r)))

    out = Path("/mnt/f/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6/\u6821\u51c6/framework_taxonomy.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % out)
    return 0


def _axis(row, name):
    vals = [(k, row["features"][k]) for k in AXIS[name]]
    top = max(vals, key=lambda kv: kv[1])
    return "%s=%.3f" % (top[0][2:], top[1])


BOUNDS = {}


def _classify(row):
    d = row["delegated_ratio"]
    b = BOUNDS
    carrier = ("delegated" if d >= b["delegated"] else
              ("own" if d <= b["own"] else "mixed"))
    fs = row["features"]
    # the boundary is the median of what was measured, so the split describes the
    # frameworks that exist rather than a number chosen in advance
    switch = fs["f6_fail_switch_ratio"]
    spec = fs["f13_doc_intent_ratio"]
    if spec >= b["spec"]:
        strategy = "list driven"
    elif switch <= b["switch"]:
        strategy = "hypothesis testing"
    else:
        strategy = "enumeration"
    ident = "rotating" if fs["f9_ua_families"] >= b["ua"] else "constant"
    return "%s / %s / %s" % (carrier, strategy, ident)


if __name__ == "__main__":
    raise SystemExit(main())