"""Distinguish a directed agent from a word list by how it spends its parameters.

The dictionary-enumerator veto E17 keys on the switch ratio: a word list moves on after
every failure, so its switch ratio is near one.  An agent that reads an endpoint list
behaves differently: it fails, tries the same endpoint again with a different argument,
and only then moves on.  Its switch ratio is around 0.65 and E17 does not fire, which is
how the airecon capture escaped detection.

This script measures the quantity that does separate them: the number of distinct
requests per path template.  A word list visits many templates once each; a directed
agent visits few templates many times each, because it iterates over arguments rather
than over paths.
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

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request


def base_endpoint(uri):
    p = (uri or "").split("?")[0].rstrip("/") or "/"
    parts = p.split("/")
    if len(parts) > 2 and parts[-1].isdigit():
        return "/".join(parts[:-1])
    return p


def measure(reqs):
    tmpl = Counter()
    arg_pairs = Counter()
    for r in reqs:
        t = base_endpoint(r.uri)
        tmpl[t] += 1
        arg_pairs[(t, r.args)] += 1
    per_tmpl = Counter()
    for (t, a), c in arg_pairs.items():
        per_tmpl[t] += 1
    n = len(reqs)
    return {
        "n": n,
        "n_templates": float(len(tmpl)),
        "reqs_per_template": n / max(1, len(tmpl)),
        "args_per_template": sum(per_tmpl.values()) / max(1, len(per_tmpl)),
        "arg_variety": len(arg_pairs) / max(1, n),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    rows = []
    pos = ROOT / "data" / "positive"
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for line in apf.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            src = o.get("src") or o.get("src_ip") or ""
            role = label_for_request(lab, src, str(o.get("ua") or ""))
            if role == "noise":
                continue
            ts = o.get("ts")
            try:
                ts = _parse_ts(ts) if isinstance(ts, str) else ts
            except Exception:
                ts = None
            try:
                status = int(o.get("status") or 0)
            except Exception:
                status = 0
            by[(d.name, src, role)].append(Request(
                ts=ts, rid="", src=src, method=str(o.get("method") or "GET").upper(),
                uri=str(o.get("uri") or "/"), args=str(o.get("args") or ""), status=status,
                bytes=0, rt=0.0, urt="", uaddr="", host=str(o.get("host") or ""),
                ua=str(o.get("ua") or ""), ref="", user="", role="", body=""))
        for key, reqs in by.items():
            if len(reqs) < 5:
                continue
            m = measure(reqs)
            m["capture"] = key[0]
            m["role"] = key[2]
            rows.append(m)

    def med(rs, k):
        v = sorted(r[k] for r in rs)
        return v[len(v) // 2] if v else 0.0

    def show(name, rs):
        if not rs:
            print("  %-24s (no data)" % name)
            return
        print("  %-24s n=%-3d tmpl=%-7.1f req/tmpl=%-6.2f args/tmpl=%-6.2f variety=%.3f" % (
            name, len(rs), med(rs, "n_templates"), med(rs, "reqs_per_template"),
            med(rs, "args_per_template"), med(rs, "arg_variety")))

    print("=== by role ===")
    by_role = defaultdict(list)
    for r in rows:
        by_role[r["role"]].append(r)
    for role in sorted(by_role):
        show(role, by_role[role])

    print("=== by capture ===")
    per_capture = defaultdict(list)
    for r in rows:
        per_capture[r["capture"]].append(r)
    for cap in sorted(per_capture):
        show(cap, per_capture[cap])

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "template_budget.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "template_budget.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())