# Evaluate a veto that rules out an actor which reads neither documentation kind.
#
# The reverse rules in the engine all veto actors that look too mechanical. The gap is
# a rule that would veto actors that look too human, and E16 was meant to fill it but
# its quantity turned out to point the wrong way. The document intent ratio points the
# right way: a person reads neither the interface definition nor the crawl index, while
# thirteen of the fifteen agent actors read the interface definition.
#
# This is measured on all six populations before any of it goes into the engine, because a
# veto that costs an agent detection is not worth having.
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
from research.engine import evidence as ev

CRAWL = r"F:/UserData/Desktop/北京中关村/数据文件/蜜罐行为体_全源/crawler_negatives"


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


def main():
    acts = []
    for d in sorted((ROOT / "data" / "positive").iterdir()):
        if not d.is_dir():
            continue
        mp = d / "meta.json"
        apf = d / "access.jsonl"
        if not mp.exists() or not apf.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for r in to_requests(load_rows(apf)):
            role = label_for_request(lab, r.src, r.ua)
            if role == "noise":
                continue
            by[(r.src, role)].append(r)
        for key, reqs in by.items():
            if len(reqs) < 5:
                continue
            acts.append((d.name, key[1], fx.extract_features(reqs)))

    for f in sorted(Path(CRAWL).glob("*.jsonl")):
        reqs = to_requests(load_rows(f))
        if len(reqs) < 5:
            continue
        acts.append((f.stem, "crawler", fx.extract_features(reqs)))

    print("=== E19 候选：否决「完全不读任何文档」的行为体 ===")
    print("  %-22s %-16s %-8s %-10s %-8s %s" % ("capture", "role", "score", "doc_intent", "veto?", "verdict"))
    for cap, role, f in acts:
        s = ev.score_window(f, threshold=0.35)
        di = f.get("f13_doc_intent_ratio", 0.0)
        veto = (di == 0.0 and f.get("f13_api_spec_ratio", 0.0) == 0.0
                and f.get("f13_crawl_index_ratio", 0.0) == 0.0)
        print("  %-22s %-16s %-8.4f %-10.4f %-8s %s" % (cap, role, s["score"], di, veto, s["verdict"]))

    print("=== 加上这个否决器之后的六个群体 ===")
    agg = defaultdict(lambda: [0, 0, 0])
    for cap, role, f in acts:
        s = ev.score_window(f, threshold=0.35)
        di = f.get("f13_doc_intent_ratio", 0.0)
        veto = (di == 0.0 and f.get("f13_api_spec_ratio", 0.0) == 0.0
                and f.get("f13_crawl_index_ratio", 0.0) == 0.0)
        a = agg[role]
        a[2] += 1
        if s["score"] >= 0.35 and not veto:
            a[0] += 1
        if veto:
            a[1] += 1
    for role in sorted(agg):
        h, v, n = agg[role]
        print("  %-18s 检出 %d/%d   被否决 %d/%d" % (role, h, n, v, n))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())