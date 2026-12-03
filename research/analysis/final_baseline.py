# -*- coding: utf-8 -*-
"""The final baseline: every population, scored with the capture-scoped ground truth.

The lab captures carry their own role labels (research/engine/ground_truth.py) and the same
address plays different roles in different captures, so the lab populations must be grouped
inside a capture, never by address alone. The field populations carry no such labels and are
grouped by address.

Usage:
    python -m research.analysis.final_baseline --out DIR
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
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

def _resolve_data_root() -> str:
    """Locate the data directory whether the script runs on Windows or inside WSL.

    The corpora live under a path whose name is Chinese, so the script cannot rely on a
    relative path; it needs the drive letter form on Windows and the /mnt/f form inside WSL.
    """
    override = os.environ.get("WP14_DATA_ROOT")
    if override:
        return override
    candidates = [
        "/mnt/f/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6",
        "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6",
    ]
    for c in candidates:
        if Path(c).is_dir():
            return c
    return candidates[-1]


DATA = _resolve_data_root()





def mkreq(o):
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
        rt = float(o.get("rt") or 0.0)
    except Exception:
        rt = 0.0
    return Request(
        ts=ts, rid=str(o.get("rid") or ""),
        src=str(o.get("src") or o.get("src_ip") or ""),
        method=str(o.get("method") or "GET").upper(),
        uri=str(o.get("uri") or o.get("ruri") or o.get("path") or "/"),
        args=str(o.get("args") or ""), status=status, bytes=0, rt=rt,
        urt="", uaddr="", host=str(o.get("host") or ""),
        ua=str(o.get("ua") or o.get("user_agent") or ""),
        ref="", user="", role="", body="")


def read_lines(path):
    pp = Path(path)
    if not pp.exists():
        return
    head = b""
    try:
        with open(pp, "rb") as f:
            head = f.read(2)
    except Exception:
        pass
    op = gzip.open if head == bytes([31, 139]) else io.open
    with op(pp, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                yield line


def lab_actors():
    """Lab captures: group inside the capture, by the ground truth role."""
    out = []
    pos = ROOT / "data" / "positive"
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        mp, ap = d / "meta.json", d / "access.jsonl"
        if not mp.exists() or not ap.exists():
            continue
        meta = json.loads(mp.read_text(encoding="utf-8"))
        lab = meta.get("capture_label")
        by = defaultdict(list)
        for line in ap.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            src = o.get("src") or o.get("src_ip") or ""
            lbl = label_for_request(lab, src, str(o.get("ua") or ""))
            if lbl == "noise":
                continue
            by[(src, lbl)].append(mkreq(o))
        for (src, lbl), rs in by.items():
            if len(rs) >= 5:
                out.append((d.name, meta.get("framework"), lbl, src, rs))
    return out


def field_actors(path):
    """Field traffic: group by source address, no role labels available."""
    by = defaultdict(list)
    for line in read_lines(path):
        try:
            o = json.loads(line)
        except Exception:
            continue
        if not isinstance(o, dict):
            continue
        by[str(o.get("src") or o.get("src_ip") or "?")].append(mkreq(o))
    return [(None, None, "field", ip, rs) for ip, rs in by.items() if len(rs) >= 5]


def clean_actor_actors(path):
    """Expand the clean negative set into request sequences.

    The clean set is written as one record per behavioural actor with its request URIs and
    its User-Agents; the status codes are not kept per request, so the failure based features
    are zero for this population. It is the honest representation of the traffic that is
    actually in the honeypot.
    """
    out = []
    for line in read_lines(path):
        try:
            a = json.loads(line)
        except Exception:
            continue
        if not isinstance(a, dict):
            continue
        uris = a.get("request_uris") or []
        uas = list((a.get("user_agents") or {}).keys())
        if len(uris) < MIN_CLEAN_REQUESTS:
            continue
        ua = uas[0] if uas else ""
        t0 = a.get("t_start")
        try:
            ts = _parse_ts(t0) if isinstance(t0, str) else None
        except Exception:
            ts = None
        reqs = []
        for i, u in enumerate(uris):
            r = mkreq({"ts": (ts.isoformat() if ts else None), "src": a.get("src_ip") or "",
                       "method": "GET", "uri": str(u or "/"), "status": 0, "ua": ua})
            reqs.append(r)
        out.append((None, None, "field", a.get("src_ip") or "?", reqs))
    return out

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    groups = {"lab_agent": [], "lab_script": [], "lab_human": []}
    for cap, fw, lbl, src, rs in lab_actors():
        key = {"agent": "lab_agent", "script": "lab_script",
               "human_operator": "lab_human"}.get(lbl)
        if key:
            groups[key].append((cap, fw, lbl, src, rs))
    groups["field_scanner"] = field_actors(ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz")
    groups["field_attacker"] = field_actors(DATA + "/aurelia\u6807\u7b7e/aurelia_app.jsonl")

    # Extract the features once per actor and reuse them across thresholds and profiles:
    # feature extraction is the expensive part, scoring is cheap.
    cache = {}
    for name, actors in groups.items():
        feats = []
        for cap, fw, lbl, src, rs in actors:
            rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
            feats.append(fx.extract_features(rs))
        cache[name] = feats
        print("  %-16s actors=%-5d features extracted" % (name, len(feats)))

    table = []
    for thr in (0.25, 0.30, 0.35, 0.40, 0.50):
        for profile in ("v1", "decisive"):
            row = {"profile": profile, "threshold": thr}
            for name, feats in cache.items():
                n = fl = 0
                for f in feats:
                    s = ev.score_window(f, threshold=thr, profile=profile)
                    n += 1
                    if s["verdict"] == "ai_suspect":
                        fl += 1
                row[name] = {"n": n, "flagged": fl, "rate": fl / max(1, n)}
            table.append(row)
            print("  %-9s thr=%.2f  " % (profile, thr) + "  ".join(
                "%s %d/%d=%.0f%%" % (k.replace("lab_", "").replace("field_", ""),
                row[k]["flagged"], row[k]["n"], 100.0 * row[k]["rate"])
                for k in ("lab_agent", "lab_script", "lab_human", "field_scanner", "field_attacker")))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "final_baseline.json").write_text(json.dumps(table, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    print()
    print("wrote %s" % (out / "final_baseline.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())