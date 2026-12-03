# -*- coding: utf-8 -*-
"""Score the three populations with every weight profile, at every threshold.

This is the table that decides which profile to ship: for each profile it reports the AI
recall, the false-positive rate on real attackers, and the false-positive rate on scripted
scanners, so the trade-off is explicit rather than implied.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import evidence as ev


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default=str(ROOT / "data" / "aggregate" / "population_features.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    rows = []
    with io.open(args.features, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    pops = sorted({r["population"] for r in rows})
    print("actors: %d   populations: %s" % (len(rows), pops))

    out_rows = []
    for profile in ("v1", "decisive"):
        for thr in (0.25, 0.30, 0.35, 0.40, 0.50):
            acc = defaultdict(lambda: [0, 0])
            for r in rows:
                s = ev.score_window(r.get("features") or {}, threshold=thr, profile=profile)
                acc[r["population"]][0] += 1
                if s["score"] >= thr:
                    acc[r["population"]][1] += 1
            rec = {"profile": profile, "threshold": thr}
            for p in pops:
                tot, fl = acc[p]
                rec[p] = {"total": tot, "flagged": fl, "rate": fl / max(1, tot)}
            out_rows.append(rec)
            print("  %-9s thr=%.2f  " % (profile, thr) + "  ".join(
                "%s %d/%d=%.1f%%" % (p, acc[p][1], acc[p][0], 100.0 * acc[p][1] / max(1, acc[p][0]))
                for p in pops))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "profile_threshold_table.json").write_text(
        json.dumps(out_rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "profile_threshold_table.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
