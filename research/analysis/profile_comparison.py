# -*- coding: utf-8 -*-
"""Compare the weight profiles against an independent label set.

The business simulation labels every actor it observes (probe, explorer, hunter, agent,
scanner) with code that never saw our rule set.  That makes it a genuine held-out opinion
about the same traffic, and therefore the right place to ask whether a re-weighting helps
or only looks good on the data it was derived from.

For each profile the script reports how the detector's verdict relates to the simulation's
label, and the agreement rate.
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

from research.engine import evidence as ev

IS_AGENT = {"agent"}
NOT_AGENT = {"scanner", "probe", "explorer", "hunter"}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cross-check", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    payload = json.loads(Path(args.cross_check).read_text(encoding="utf-8"))
    scored = payload["scored"]
    print("actors: %d" % len(scored))

    report = {}
    for profile in ("v1", "decisive"):
        rows = []
        for x in scored:
            f = x.get("features") or {}
            s = ev.score_window(f, threshold=0.35, profile=profile)
            rows.append((x, s))
        print()
        print("=== profile: %s ===" % profile)
        by_label = defaultdict(lambda: [0, 0])
        for x, s in rows:
            by_label[x["label"]][0] += 1
            if s["score"] >= 0.35:
                by_label[x["label"]][1] += 1
        for lbl in sorted(by_label):
            tot, fl = by_label[lbl]
            print("  %-10s n=%-4d flagged=%-4d (%.0f%%)" % (lbl, tot, fl, 100.0 * fl / tot))
        fl = sum(1 for _, s in rows if s["score"] >= 0.35)
        print("  flagged overall: %d/%d (%.0f%%)" % (fl, len(rows), 100.0 * fl / len(rows)))
        agree = sum(1 for x, s in rows
                    if (s["score"] >= 0.35) == (x["label"] in IS_AGENT))
        print("  agreement with the simulation's agent label: %d/%d (%.1f%%)" % (
            agree, len(rows), 100.0 * agree / len(rows)))
        report[profile] = {
            "by_label": {k: v for k, v in by_label.items()},
            "flagged": fl, "total": len(rows), "agreement": agree,
        }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "profile_comparison_aurelia.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "profile_comparison_aurelia.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
