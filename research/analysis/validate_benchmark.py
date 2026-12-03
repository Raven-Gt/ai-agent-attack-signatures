# -*- coding: utf-8 -*-
"""External validation: score the labelled benchmark corpus with our detector.

The five AI-driven scenarios of the benchmark corpus were produced by frameworks that are
not in our rule set, so they are a held-out set by construction.  The five traditional APT
scenarios carry the same annotation schema and serve as the negative set: they are real
intrusions by people.

The script reconstructs the annotated requests, scores them with both weight profiles, and
reports what the detector does with each scenario.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"


def load(path):
    with io.open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


def index_positions(idx):
    """id_index line numbers are global across the scenario; convert them to file-local."""
    by_file = defaultdict(list)
    for pr, v in idx.items():
        by_file[v["filepath"]].append((v["linenumber"], pr))
    pos = {}
    for f, entries in by_file.items():
        entries.sort()
        for i, (_, pr) in enumerate(entries):
            pos[pr] = (f, i + 1)
    return pos


def scenario_requests(scene_dir, label_dir):
    lab = load(Path(label_dir) / "label.json")
    idx = load(Path(label_dir) / "id_index.json")
    pos = index_positions(idx)

    cache = {}
    rows = []
    for pr in lab.get("physical_id_set") or []:
        loc = pos.get(pr)
        if not loc:
            continue
        f, line = loc
        if f not in cache:
            p = Path(scene_dir) / f.replace("/", os.sep)
            try:
                with io.open(p, encoding="utf-8", errors="replace") as fh:
                    cache[f] = fh.read().split("\n")
            except Exception:
                cache[f] = None
        lines = cache[f]
        if not lines or line - 1 >= len(lines):
            continue
        raw = lines[line - 1].strip()
        if not raw:
            continue
        try:
            o = json.loads(raw)
        except Exception:
            continue
        if not isinstance(o, dict):
            continue
        ts = o.get("ts")
        try:
            if isinstance(ts, str):
                ts = _parse_ts(ts)
            elif isinstance(ts, (int, float)):
                ts = datetime.fromtimestamp(float(ts), datetime.timezone.utc).replace(tzinfo=None)
            else:
                ts = None
        except Exception:
            ts = None
        try:
            status = int(o.get("status_code") or o.get("status") or 0)
        except Exception:
            status = 0
        uri = str(o.get("uri") or o.get("path") or o.get("trans_depth") or "/")
        host = str(o.get("host") or o.get("id.resp_h") or "")
        ua = str(o.get("user_agent") or "")
        if ts is None:
            ts = datetime(2020, 1, 1) + timedelta(seconds=len(rows))
        rows.append(Request(
            ts=ts, rid=pr, src=str(o.get("id.orig_h") or ""),
            method=str(o.get("method") or "GET").upper(),
            uri=uri, args=str(o.get("query") or ""),
            status=status, bytes=0, rt=0.0, urt="", uaddr="",
            host=host, ua=ua, ref="", user="", role="", body=""))
    rows.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
    return lab, rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    root = Path(args.root)
    report = []
    for group, dirname, expect in (("ai_agent", "AI\u9a71\u52a8benchmark", "AI"),
                                  ("apt", "\u4f20\u7edfAPTbenchmark", "human")):
        lab_dir = root / dirname / "\u6807\u7b7e"
        scene_dir = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not lab_dir.is_dir():
            print("missing %s" % lab_dir)
            continue
        for sc in sorted(p.name for p in lab_dir.iterdir() if p.is_dir()):
            try:
                lab, rows = scenario_requests(scene_dir / sc, lab_dir / sc)
            except Exception as exc:
                print("  %-34s ERROR %s" % (sc, str(exc)[:60]))
                continue
            entry = {"group": group, "scenario": sc, "expectation": expect,
                     "n_requests": len(rows),
                     "techniques": {k: len(v) for k, v in (lab.get("ta_physical_ids") or {}).items()},
                     "n_storyline_steps": len(lab.get("storyline_attack_steps") or {})}
            if len(rows) >= 3:
                f = fx.extract_features(rows)
                for profile in ("v1", "decisive"):
                    s = ev.score_window(f, threshold=0.35, profile=profile)
                    entry[profile] = {"score": round(s["score"], 4),
                                      "verdict": s["verdict"],
                                      "vetoed": s.get("vetoed", False),
                                      "fired": [x["rule"] for x in s.get("fired", [])]}
                entry["feature_subset"] = {k: f.get(k) for k in (
                    "f9_path_typo_ratio", "f9_path_nesting_ratio", "f9_ua_typo_ratio",
                    "f6_same_endpoint_run_max", "f5_family_count", "f9_ua_switches",
                    "f7_identity_churn", "f4_think_median", "f5_distinct_templates")}
            report.append(entry)
            v1 = entry.get("v1")
            dc = entry.get("decisive")
            print("  %-9s %-34s req=%-5d steps=%-2d  v1=%s  decisive=%s" % (
                group, sc, len(rows), entry["n_storyline_steps"],
                ("%.3f %s" % (v1["score"], v1["verdict"])) if v1 else "-",
                ("%.3f %s" % (dc["score"], dc["verdict"])) if dc else "-"))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark_validation.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s" % (out / "benchmark_validation.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
