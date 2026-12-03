# -*- coding: utf-8 -*-
"""Windowed validation of the detector on the externally labelled benchmark corpus.

Why this script exists
----------------------
Two earlier attempts failed for structural reasons, not for detector reasons:

1. Scoring only the annotated requests (physical_id_set) gave every AI
   scenario a score of 0.10-0.21.  The annotation marks *attack semantics*
   (a web shell upload, an exfiltration) while the detector scores the *whole
   behaviour* (how much was enumerated, what happened after a failure, whether
   the identity changed).  An annotated subset carries none of the enumeration
   evidence, so nothing can fire on it.

2. Grouping the actors by source address alone is too coarse: the gtg-50014
   scenario has 602,139 connections from 9 source addresses, so one actor mixes
   attack traffic with background traffic and the features get diluted.

This script therefore rebuilds the behavioural actors from the **complete**
Zeek capture and segments them with a **time window**:

    actor = (id.orig_h, floor(ts / window))

Segments with fewer than --min-transactions transactions are dropped.  Two
window sizes are measured (600 s and 3600 s) so the sensitivity of the result
to the window is visible.

Two transaction spines are measured for every scenario:

conn
    one transaction per conn.json row (the complete capture, every protocol,
    every direction).  http.json is joined by uid to attach the request uri /
    method / user agent / host and the HTTP status code.
http
    one transaction per http.json row, i.e. the request-only view the detector
    was designed for.  A keep-alive connection contributes one transaction per
    request (trans_depth).

The detector side is untouched: this module only calls the public pipeline
(research.pipeline.feature_extraction / research.engine.evidence).

Note on the Zeek history field
------------------------------
The task description assumed conn.history carries comma separated HTTP status
pairs ("404_204,304_...").  In this corpus it does not: every history value is a
standard Zeek connection-state string ("ShADadFf", "Dd", "Sr", ...).  The HTTP
status codes therefore come from http.json (status_code), joined to the conn log
by uid.

Note on conn.json ordering
-------------------------
conn.json is **not** written in timestamp order.  The engine computes
math.log10(gap + 0.01) over inter-request gaps, which raises
"ValueError: math domain error" on a negative gap.  Every actor is therefore
sorted by timestamp before the features are extracted.

Attribution of the labelled attack traffic
-------------------------------------------
The corpus also ships a request level annotation (label.json + id_index.json).
Every labelled request id ("pr-<hex>") is resolved to the Zeek record it was read
from (file + physical line number), and from there to the actor that carries it.
That makes it possible to report the score of the actor that actually performed
the attack, not only the score of every actor in the capture.

Usage
-----
    python -m research.analysis.validate_benchmark_windowed --out OUTDIR
"""

from __future__ import annotations

import argparse
import io
import json
import re
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.engine.capture import Request
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev

CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"
OUT_NAME = "benchmark_windowed_validation.json"
PROFILES = ("v1", "decisive")

# Features each rule reads, with the threshold the rule applies to it.
# Used to explain *why* a rule did or did not fire for a given actor.
RULE_FEATURES = {
    "E1": [("f5_duration_s", ">", 900.0), ("f5_distinct_templates", ">=", 40.0),
           ("f5_404_ratio", ">", 0.25)],
    "E2": [("f4_burst_ratio", ">", 0.25), ("f4_think_ratio", ">", 0.10),
           ("f4_think_max", ">", 120.0)],
    "E3": [("f7_distinct_users", ">=", 4.0)],
    "E4": [("f10_user_count", ">=", 3.0), ("f10_machine_named_ratio", ">", 0.40)],
    "E5": [("f3_err_count", ">=", 8.0), ("f3_err_new_family", ">", 0.45)],
    "E6": [("f3_err_count", ">=", 8.0), ("f3_family_prune", ">", 0.35)],
    "E7": [("f6_enum_max_ids", ">=", 3.0), ("f5_distinct_templates", ">=", 50.0)],
    "E8": [("f8_egress_in_window", ">=", 5.0), ("f8_egress_distinct", ">=", 3.0)],
    "E9": [("f9_ua_families", ">=", 3.0)],
    "E10": [("f2_probe_score", ">", 0.0)],
    "E11": [("f3_404_tolerance", ">", 0.85), ("f5_404_ratio", ">", 0.35)],
    "E12": [("f6_verify_backtrack", ">", 0.02)],
    "E14": [("f13_config_ratio", ">=", 0.35), ("f5_2xx_ratio", "<=", 0.05)],
    "E15": [("f5_distinct_templates", ">=", 200.0), ("f5_404_ratio", ">=", 0.85),
            ("f5_2xx_ratio", "<=", 0.05), ("f5_rpm", ">=", 60.0)],
    "E16": [("f9_ua_typo_ratio", ">", 0.05), ("f9_path_typo_ratio", ">", 0.10)],
}

RULE_NAMES = {r.rid: r.name for r in ev.build_rules()}

# Features tracked as extremes across all actors of a scenario / window, so that
# the report can say which features are the highest for a scenario even when no
# rule fires on them.
KEY_FEATURES = (
    "f5_distinct_templates", "f5_family_count", "f5_404_ratio", "f5_2xx_ratio",
    "f5_401_ratio", "f5_403_ratio", "f5_duration_s", "f5_rpm", "f5_method_count",
    "f3_err_count", "f3_err_new_family", "f3_family_prune", "f3_404_tolerance",
    "f3_distinct_err_families",
    "f6_enum_max_ids", "f6_verify_backtrack", "f6_distinct_endpoints",
    "f7_distinct_users", "f7_never_auth",
    "f9_ua_families", "f9_ua_switch_rate",
    "f10_user_count", "f10_machine_named_ratio",
    "f4_burst_ratio", "f4_think_ratio", "f4_think_max", "f4_gap_cv",
    "f13_config_ratio", "f13_api_ratio",
)

# id_index.json maps every physical request id ("pr-<hex>") to the file and the
# physical line number it was read from.  The pattern has to work for both the
# compact one-entry-per-line layout and the pretty printed layout.
ID_INDEX_RE = re.compile(
    r'"pr-([0-9a-f]+)"\s*:\s*\{\s*"linenumber"\s*:\s*(\d+)\s*,'
    r'\s*"filepath"\s*:\s*"([^"]+)"')


def cond_met(value, op, thr):
    """Evaluate one rule condition against one feature value."""
    if op == ">":
        return value > thr
    if op == ">=":
        return value >= thr
    if op == "<=":
        return value <= thr
    if op == "<":
        return value < thr
    return False


# --------------------------------------------------------------------------- io
def iter_jsonl(path: Path):
    """Stream a Zeek JSON log (one JSON object per line)."""
    with io.open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if isinstance(o, dict):
                yield o


def iter_jsonl_lines(path: Path):
    """Stream a Zeek JSON log and keep the *physical* line number.

    The corpus id_index.json addresses records by their physical line number
    in the file, so the line counter must not drift on blank or broken lines.
    """
    with io.open(path, encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            s = line.strip()
            if not s:
                continue
            try:
                o = json.loads(s)
            except Exception:
                continue
            if isinstance(o, dict):
                yield i + 1, o


def find_capture(scene_dir: Path):
    """Locate the Zeek capture directory of a scenario.

    The AI scenarios keep it in data/ZEEK-<name>/, the traditional APT
    scenarios in data/SENSOR-NET-01/.  The directory is found by looking
    for the one that contains conn.json.
    """
    cands = []
    for root in (scene_dir / "data", scene_dir):
        if not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            if d.is_dir() and (d / "conn.json").exists():
                cands.append(d)
    if not cands:
        return None
    for pref in ("ZEEK", "SENSOR"):
        for d in cands:
            if d.name.upper().startswith(pref):
                return d
    return cands[0]


def split_uri(u: str):
    """Split a raw request target into path and query string."""
    if "?" in u:
        p, q = u.split("?", 1)
        return p, q
    return u, ""


# ------------------------------------------------------------------- transaction
def _base_tx(src, ts, rid, method, uri, status, ua, host, ref, rt, byts, svc):
    path, query = split_uri(uri or "")
    return {
        "src": src, "ts": float(ts), "rid": rid,
        "method": method or "", "uri": path, "args": query,
        "status": int(status or 0), "ua": ua or "", "host": host or "",
        "ref": ref or "", "rt": float(rt or 0.0), "bytes": int(byts or 0),
        "svc": svc or "",
    }


def build_transactions(cap: Path, http_by_uid, want_conn: bool, want_http: bool,
                       ann_conn_lines=None, ann_http_lines=None, http_uid_by_line=None):
    """Build the transaction lists of one scenario for both spines.

    conn spine : one transaction per conn.json row (the complete capture).
    http.json is joined by uid; the first request of the connection
    (trans_depth == 1) supplies uri / method / user agent / host and the
    HTTP status code.

    http spine : one transaction per http.json row, so a keep-alive
    connection contributes one transaction per request.

    The HTTP status codes come from http.json (status_code): the Zeek
    history field of this corpus carries connection-state flags, not HTTP
    status pairs.

    Returns (conn_tx, http_tx, ann_uids).  ann_uids holds the Zeek uids that
    carry a labelled attack request, so every transaction can be marked.
    """
    conn_tx = []
    http_tx = []
    conn_meta = {}
    want_conn_lines = ann_conn_lines or set()
    ann_uids = set()
    for lineno, c in iter_jsonl_lines(cap / "conn.json"):
        uid = c.get("uid")
        ts = c.get("ts")
        if ts is None:
            continue
        if uid in http_by_uid:
            conn_meta[uid] = c
        if lineno in want_conn_lines:
            ann_uids.add(uid)
        if not want_conn:
            continue
        rows = http_by_uid.get(uid) or []
        h = rows[0] if rows else None
        conn_tx.append(_base_tx(
            src=c.get("id.orig_h") or "", ts=ts, rid=uid,
            method=(h.get("method") if h else ""),
            uri=(h.get("uri") if h else ""),
            status=(h.get("status_code") if h else 0),
            ua=(h.get("user_agent") if h else ""),
            host=(h.get("host") if h else ""),
            ref=(h.get("referrer") if h else ""),
            rt=c.get("duration"), byts=c.get("orig_bytes"),
            svc=c.get("service")))
    for lineno, uid in (http_uid_by_line or {}).items():
        if uid:
            ann_uids.add(uid)
    for t in conn_tx:
        t["ann"] = t["rid"] in ann_uids
    if want_http:
        for uid, rows in http_by_uid.items():
            m = conn_meta.get(uid) or {}
            for h in rows:
                ts = h.get("ts")
                if ts is None:
                    continue
                depth = h.get("trans_depth") or 1
                http_tx.append(_base_tx(
                    src=m.get("id.orig_h") or h.get("id.orig_h") or "",
                    ts=ts, rid="%s#d%s" % (uid, depth),
                    method=h.get("method"), uri=h.get("uri"),
                    status=h.get("status_code"), ua=h.get("user_agent"),
                    host=h.get("host"), ref=h.get("referrer"),
                    rt=m.get("duration"), byts=m.get("orig_bytes"),
                    svc=m.get("service")))
    for t in http_tx:
        t["ann"] = t["rid"].split("#d")[0] in ann_uids
    return conn_tx, http_tx, ann_uids


def load_http(cap: Path, ann_http_lines=None):
    """Load http.json grouped by uid.

    Returns (by_uid, n_rows, uid_by_line).  uid_by_line only holds the lines
    that the annotation points at, so the physical line number of a labelled
    request can be resolved to its Zeek uid.
    """
    by_uid = defaultdict(list)
    uid_by_line = {}
    p = cap / "http.json"
    if not p.exists():
        return by_uid, 0, uid_by_line
    want = ann_http_lines or set()
    n = 0
    for lineno, h in iter_jsonl_lines(p):
        n += 1
        by_uid[h.get("uid")].append(h)
        if lineno in want:
            uid_by_line[lineno] = h.get("uid")
    for u in by_uid:
        by_uid[u].sort(key=lambda h: (h.get("trans_depth") or 0, h.get("ts") or 0.0))
    return by_uid, n, uid_by_line


def load_annotations(scen_dir: Path, cap: Path, family_dir: Path):
    """Resolve the labelled request ids of a scenario to Zeek records.

    The annotation (label.json) lists physical request ids ("pr-<hex>").
    id_index.json maps every such id to the file and the physical line it was
    read from.  Only the records that live in the Zeek capture of this scenario
    can be located in the transaction spine, so the result is split into
    conn.json lines, http.json lines and everything else (host logs, other
    Zeek logs).
    """
    out = {"n_ids": 0, "conn_lines": set(), "http_lines": set(), "other_files": {}}
    lab_dir = family_dir / "\u6807\u7b7e" / scen_dir.name
    lab_path = lab_dir / "label.json"
    idx_path = scen_dir / "id_index.json"
    if not lab_path.exists() or not idx_path.exists():
        return out
    lab = json.loads(lab_path.read_text(encoding="utf-8"))
    ids = set(lab.get("physical_id_set") or [])
    for lst in (lab.get("ta_physical_ids") or {}).values():
        ids.update(lst)
    out["n_ids"] = len(ids)
    if not ids:
        return out
    resolved = {}
    buf = ""
    with io.open(idx_path, encoding="utf-8", errors="replace") as fh:
        while True:
            chunk = fh.read(1 << 23)
            if not chunk:
                break
            buf += chunk
            last = 0
            for m in ID_INDEX_RE.finditer(buf):
                last = m.end()
                key = "pr-" + m.group(1)
                if key in ids:
                    resolved[key] = (int(m.group(2)), m.group(3))
            buf = buf[last:]
            if len(buf) > (1 << 20):
                buf = buf[-(1 << 19):]
    for m in ID_INDEX_RE.finditer(buf):
        key = "pr-" + m.group(1)
        if key in ids:
            resolved[key] = (int(m.group(2)), m.group(3))
    conn_name = (cap / "conn.json").name
    http_name = (cap / "http.json").name
    other = Counter()
    for key, (lineno, filepath) in resolved.items():
        norm = filepath.replace(chr(92), "/")
        parts = norm.split("/")
        tail = parts[-1]
        parent = parts[-2] if len(parts) > 1 else ""
        if tail == conn_name and parent == cap.name:
            out["conn_lines"].add(lineno)
        elif tail == http_name and parent == cap.name:
            out["http_lines"].add(lineno)
        else:
            other[filepath] += 1
    out["other_files"] = dict(other.most_common())
    out["n_resolved"] = len(resolved)
    return out


# ------------------------------------------------------------------- segmentation
def segment(txs, window: int):
    """Split the transactions into behavioural actors.

    An actor is (id.orig_h, floor(ts / window)): one source address inside
    one time bucket.
    """
    buckets = defaultdict(list)
    for t in txs:
        buckets[(t["src"], int(t["ts"] // window))].append(t)
    return buckets


def to_requests(txs):
    """Turn transactions into engine Request objects (real datetimes, UTC)."""
    out = []
    for t in txs:
        out.append(Request(
            ts=datetime.fromtimestamp(t["ts"], tz=timezone.utc),
            rid=t["rid"], src=t["src"], method=t["method"], uri=t["uri"],
            args=t["args"], status=t["status"], bytes=t["bytes"], rt=t["rt"],
            urt="", uaddr="", host=t["host"], ua=t["ua"], ref=t["ref"],
            user="-", role="-", body=""))
    return out


def score_actor(txs, threshold: float):
    """Score one behavioural actor with both weight profiles."""
    txs = sorted(txs, key=lambda t: (t["ts"], t["rid"]))
    feats = fx.extract_features(to_requests(txs))
    res = {}
    for prof in PROFILES:
        res[prof] = ev.score_window(feats, threshold=threshold, profile=prof)
    return feats, res


# ------------------------------------------------------------------------ report
def rule_diagnostics(feats, res, profile):
    """Explain the rules of one profile for one actor."""
    fired = {f["rule"]: f for f in res[profile]["fired"]}
    rows = []
    for rid, conds in RULE_FEATURES.items():
        rows.append({
            "rule": rid,
            "name": RULE_NAMES.get(rid, ""),
            "fired": rid in fired,
            "weight": fired[rid]["weight"] if rid in fired else None,
            "why": fired[rid]["why"] if rid in fired else None,
            "features": [{"name": n, "op": op, "threshold": thr,
                          "value": float(feats.get(n, 0.0) or 0.0)} for n, op, thr in conds],
        })
    return rows


def profile_stats(scores, threshold):
    """Aggregate one profile over the actors of a scenario."""
    if not scores:
        return {"n_actors": 0, "n_flagged": 0, "max_score": 0.0, "mean_score": 0.0,
                "median_score": 0.0, "n_vetoed": 0}
    vals = [s["score"] for s in scores]
    return {
        "n_actors": len(vals),
        "n_flagged": sum(1 for v in vals if v >= threshold),
        "max_score": round(max(vals), 4),
        "mean_score": round(sum(vals) / len(vals), 4),
        "median_score": round(statistics.median(vals), 4),
        "n_vetoed": sum(1 for s in scores if s.get("vetoed")),
    }


def git_rev():
    try:
        return subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                       stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        return ""


# --------------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description="Windowed validation on the labelled benchmark corpus")
    ap.add_argument("--root", default=CORPUS, help="corpus root")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"),
                    help="output directory for the JSON result")
    ap.add_argument("--min-transactions", type=int, default=5)
    ap.add_argument("--threshold", type=float, default=0.35)
    ap.add_argument("--windows", default="600,3600",
                    help="comma separated window sizes in seconds")
    ap.add_argument("--spines", default="conn,http",
                    help="comma separated transaction spines (conn,http)")
    args = ap.parse_args(argv)

    root = Path(args.root)
    windows = [int(x) for x in args.windows.split(",") if x.strip()]
    spines = [x.strip() for x in args.spines.split(",") if x.strip()]
    threshold = args.threshold

    print("=" * 110)
    print("WINDOWED VALIDATION - labelled benchmark corpus")
    print("  corpus          : %s" % root)
    print("  threshold       : %.2f      min_transactions: %d" % (threshold, args.min_transactions))
    print("  windows         : %s" % ", ".join("%ds" % w for w in windows))
    print("  spines          : %s" % ", ".join(spines))
    print("  detector commit : %s" % (git_rev() or "n/a"))
    print("=" * 110)

    scenarios = []
    t_start = time.time()
    for dirname, group in (("AI\u9a71\u52a8benchmark", "AI"), ("\u4f20\u7edfAPTbenchmark", "APT")):
        sc_root = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not sc_root.is_dir():
            print("!! missing %s" % sc_root)
            continue
        for sc in sorted(p.name for p in sc_root.iterdir() if p.is_dir()):
            scene = sc_root / sc
            cap = find_capture(scene)
            if cap is None:
                print("!! no capture (conn.json) for %s" % sc)
                continue
            t0 = time.time()
            ann = load_annotations(scene, cap, sc_root.parent)
            http_by_uid, n_http, http_uid_by_line = load_http(cap, ann["http_lines"])
            conn_tx, http_tx, ann_uids = build_transactions(
                cap, http_by_uid, want_conn="conn" in spines, want_http="http" in spines,
                ann_conn_lines=ann["conn_lines"], ann_http_lines=ann["http_lines"],
                http_uid_by_line=http_uid_by_line)
            n_conn = sum(1 for _ in iter_jsonl(cap / "conn.json"))
            t_parse = time.time() - t0

            all_ts = [x["ts"] for x in conn_tx] or [x["ts"] for x in http_tx]
            span = (max(all_ts) - min(all_ts)) if all_ts else 0.0
            rec = {
                "group": group,
                "scenario": sc,
                "capture_dir": cap.name,
                "n_conn_rows": n_conn,
                "n_http_rows": n_http,
                "n_http_uids": len(http_by_uid),
                "capture_span_s": round(span, 3),
                "capture_start": datetime.fromtimestamp(min(all_ts), tz=timezone.utc).isoformat() if all_ts else "",
                "capture_end": datetime.fromtimestamp(max(all_ts), tz=timezone.utc).isoformat() if all_ts else "",
                "parse_seconds": round(t_parse, 2),
                "annotation": {
                    "n_labelled_ids": ann["n_ids"],
                    "n_resolved_ids": ann.get("n_resolved", 0),
                    "n_conn_lines": len(ann["conn_lines"]),
                    "n_http_lines": len(ann["http_lines"]),
                    "n_annotated_uids": len(ann_uids),
                    "labelled_records_outside_capture": ann["other_files"],
                },
                "spines": {},
            }

            tx_by_spine = {"conn": conn_tx, "http": http_tx}
            for spine in spines:
                tx = tx_by_spine.get(spine) or []
                rec["spines"][spine] = {"n_transactions": len(tx), "windows": {}}
                for win in windows:
                    buckets = segment(tx, win)
                    kept = {k: v for k, v in buckets.items() if len(v) >= args.min_transactions}
                    dropped = {k: v for k, v in buckets.items() if len(v) < args.min_transactions}
                    ordered_keys = sorted(kept, key=lambda k: (k[0], k[1]))
                    scores = {p: [] for p in PROFILES}
                    actors = []
                    actor_feats = {}
                    rule_counts = {p: Counter() for p in PROFILES}
                    reach = {}
                    for rid, conds in RULE_FEATURES.items():
                        reach[rid] = {"conditions": [
                            {"name": n, "op": op, "threshold": thr, "n_actors_met": 0,
                             "best_value": None, "best_actor": None} for n, op, thr in conds]}
                    extremes = {}
                    for fname in KEY_FEATURES:
                        extremes[fname] = {"max": None, "max_actor": None, "min": None, "min_actor": None}
                    for key in ordered_keys:
                        rs = kept[key]
                        feats, res = score_actor(rs, threshold)
                        actor_feats[key] = feats
                        n_ann = sum(1 for x in rs if x.get("ann"))
                        entry = {
                            "src": key[0],
                            "bucket": key[1],
                            "bucket_start": datetime.fromtimestamp(key[1] * win, tz=timezone.utc).isoformat(),
                            "n_transactions": len(rs),
                            "n_annotated": n_ann,
                            "t_start": round(min(x["ts"] for x in rs), 3),
                            "t_end": round(max(x["ts"] for x in rs), 3),
                        }
                        for p in PROFILES:
                            sc2 = res[p]
                            scores[p].append(sc2)
                            for f in sc2["fired"]:
                                rule_counts[p][f["rule"]] += 1
                            entry[p] = {
                                "score": round(sc2["score"], 4),
                                "flagged": sc2["score"] >= threshold,
                                "vetoed": bool(sc2.get("vetoed")),
                                "veto_reason": sc2.get("veto_reason", ""),
                                "rules": [f["rule"] for f in sc2["fired"]],
                            }
                        actors.append(entry)
                        for fname in KEY_FEATURES:
                            fv = float(feats.get(fname, 0.0) or 0.0)
                            ex = extremes[fname]
                            if ex["max"] is None or fv > ex["max"]:
                                ex["max"] = round(fv, 4)
                                ex["max_actor"] = {"src": key[0], "bucket": key[1],
                                                   "n_transactions": len(rs)}
                            if ex["min"] is None or fv < ex["min"]:
                                ex["min"] = round(fv, 4)
                                ex["min_actor"] = {"src": key[0], "bucket": key[1],
                                                   "n_transactions": len(rs)}
                        for rid, conds in RULE_FEATURES.items():
                            for i, (fname, op, thr) in enumerate(conds):
                                val = float(feats.get(fname, 0.0) or 0.0)
                                cond = reach[rid]["conditions"][i]
                                if cond_met(val, op, thr):
                                    cond["n_actors_met"] += 1
                                better = cond["best_value"] is None
                                if not better:
                                    if op in ("<=", "<"):
                                        better = val < cond["best_value"]
                                    else:
                                        better = val > cond["best_value"]
                                if better:
                                    cond["best_value"] = round(val, 4)
                                    cond["best_actor"] = {"src": key[0], "bucket": key[1],
                                                          "n_transactions": len(rs)}

                    wrec = {
                        "window_s": win,
                        "n_buckets": len(buckets),
                        "n_buckets_dropped": len(dropped),
                        "n_transactions_capture": len(tx),
                        "n_transactions_actors": sum(len(v) for v in kept.values()),
                        "n_transactions_dropped": sum(len(v) for v in dropped.values()),
                        "n_actors": len(kept),
                        "profiles": {p: profile_stats(scores[p], threshold) for p in PROFILES},
                        "rule_firing": {p: dict(sorted(rule_counts[p].items())) for p in PROFILES},
                        "actors": actors,
                    }
                    for rid in reach:
                        reach[rid]["n_actors_fired"] = rule_counts["v1"].get(rid, 0)
                    wrec["rule_reach"] = reach
                    wrec["feature_extremes"] = extremes
                    ann_actors = [a for a in actors if a["n_annotated"] > 0]
                    ann_prof = {}
                    for p in PROFILES:
                        sub = [a[p]["score"] for a in ann_actors]
                        ann_prof[p] = {
                            "n_actors": len(ann_actors),
                            "n_flagged": sum(1 for a in ann_actors if a[p]["flagged"]),
                            "max_score": round(max(sub), 4) if sub else 0.0,
                            "mean_score": round(sum(sub) / len(sub), 4) if sub else 0.0,
                            "actors": [{"src": a["src"], "bucket": a["bucket"],
                                        "n_transactions": a["n_transactions"],
                                        "n_annotated": a["n_annotated"],
                                        "score": a[p]["score"], "rules": a[p]["rules"],
                                        "vetoed": a[p]["vetoed"]} for a in ann_actors],
                        }
                    wrec["annotated"] = {
                        "n_annotated_transactions": sum(a["n_annotated"] for a in actors),
                        "n_actors_with_annotated": len(ann_actors),
                        "profiles": ann_prof,
                    }
                    diag = {}
                    for p in PROFILES:
                        if not scores[p]:
                            continue
                        best_i = max(range(len(scores[p])), key=lambda i: scores[p][i]["score"])
                        key = ordered_keys[best_i]
                        feats = actor_feats[key]
                        diag[p] = {
                            "top_actor": {"src": actors[best_i]["src"],
                                          "bucket": actors[best_i]["bucket"],
                                          "n_transactions": actors[best_i]["n_transactions"],
                                          "n_annotated": actors[best_i]["n_annotated"]},
                            "score": actors[best_i][p]["score"],
                            "rules": actors[best_i][p]["rules"],
                            "vetoed": actors[best_i][p]["vetoed"],
                            "rule_diagnostics": rule_diagnostics(feats, {p: scores[p][best_i]}, p),
                            "top_features": sorted(
                                ({"name": k, "value": round(float(v), 4)}
                                 for k, v in feats.items()), key=lambda d: -d["value"])[:18],
                        }
                    wrec["diagnostics"] = diag
                    rec["spines"][spine]["windows"][str(win)] = wrec

            scenarios.append(rec)
            print("  [ok] %-4s %-38s %-14s conn=%-7d http=%-6d ann_uids=%-5d %.1fs" % (
                group, sc, rec["capture_dir"], rec["n_conn_rows"], rec["n_http_rows"],
                len(ann_uids), time.time() - t0))

    # ------------------------------------------------------------- summary
    summary = {}
    for spine in spines:
        summary[spine] = {}
        for win in windows:
            key = str(win)
            per_group = {}
            for group in ("AI", "APT"):
                scs = [s for s in scenarios if s["group"] == group]
                n_scen_total = 0
                n_scen_flagged = {p: 0 for p in PROFILES}
                n_actors_total = 0
                n_actors_flagged = {p: 0 for p in PROFILES}
                n_tx = 0
                n_ann_actors = 0
                n_ann_flagged = {p: 0 for p in PROFILES}
                n_ann_scen_flagged = {p: 0 for p in PROFILES}
                for s in scs:
                    w = s["spines"].get(spine, {}).get("windows", {}).get(key)
                    if not w:
                        continue
                    n_scen_total += 1
                    n_actors_total += w["n_actors"]
                    n_tx += w["n_transactions_actors"]
                    n_ann_actors += w["annotated"]["n_actors_with_annotated"]
                    for p in PROFILES:
                        if w["profiles"][p]["n_flagged"] > 0:
                            n_scen_flagged[p] += 1
                        n_actors_flagged[p] += w["profiles"][p]["n_flagged"]
                        n_ann_flagged[p] += w["annotated"]["profiles"][p]["n_flagged"]
                        if w["annotated"]["profiles"][p]["n_flagged"] > 0:
                            n_ann_scen_flagged[p] += 1
                per_group[group] = {
                    "n_scenarios": n_scen_total,
                    "n_actors": n_actors_total,
                    "n_transactions": n_tx,
                    "scenarios_with_flagged_actor": {p: n_scen_flagged[p] for p in PROFILES},
                    "scenario_rate": {p: (round(n_scen_flagged[p] / n_scen_total, 4)
                                          if n_scen_total else 0.0) for p in PROFILES},
                    "actors_flagged": {p: n_actors_flagged[p] for p in PROFILES},
                    "annotated_actors": {
                        "n_actors_with_annotated": n_ann_actors,
                        "actors_flagged": {p: n_ann_flagged[p] for p in PROFILES},
                        "actor_rate": {p: (round(n_ann_flagged[p] / n_ann_actors, 4)
                                           if n_ann_actors else 0.0) for p in PROFILES},
                        "scenarios_with_flagged_annotated_actor": {p: n_ann_scen_flagged[p] for p in PROFILES},
                    },
                    "actor_rate": {p: (round(n_actors_flagged[p] / n_actors_total, 4)
                                       if n_actors_total else 0.0) for p in PROFILES},
                    "per_scenario": {
                        s["scenario"]: {
                            "n_actors": s["spines"][spine]["windows"][key]["n_actors"],
                            "n_flagged": {p: s["spines"][spine]["windows"][key]["profiles"][p]["n_flagged"]
                                          for p in PROFILES},
                            "max_score": {p: s["spines"][spine]["windows"][key]["profiles"][p]["max_score"]
                                          for p in PROFILES},
                            "mean_score": {p: s["spines"][spine]["windows"][key]["profiles"][p]["mean_score"]
                                           for p in PROFILES},
                        } for s in scs
                        if spine in s["spines"] and key in s["spines"][spine]["windows"]
                    },
                }
            summary[spine][key] = per_group

    # ------------------------------------------------------------- printing
    for spine in spines:
        for win in windows:
            key = str(win)
            print()
            print("-" * 110)
            print("SPINE=%s   WINDOW=%ss   threshold=%.2f   min_transactions=%d" % (
                spine, win, threshold, args.min_transactions))
            print("-" * 110)
            print("%-40s %-4s %8s %9s %7s %9s | %-23s | %-23s" % (
                "scenario", "grp", "actors", "tx", "bkt_drop", "conn_rows",
                "v1: flag/max/mean", "decisive: flag/max/mean"))
            for s in scenarios:
                w = s["spines"].get(spine, {}).get("windows", {}).get(key)
                if not w:
                    continue
                pv = w["profiles"]["v1"]
                pd = w["profiles"]["decisive"]
                print("%-40s %-4s %8d %9d %7d %9d | %5d %6.3f %6.3f   | %5d %6.3f %6.3f" % (
                    s["scenario"][:40], s["group"], w["n_actors"], w["n_transactions_actors"],
                    w["n_buckets_dropped"], s["n_conn_rows"],
                    pv["n_flagged"], pv["max_score"], pv["mean_score"],
                    pd["n_flagged"], pd["max_score"], pd["mean_score"]))

            print()
            print("SUMMARY  spine=%s window=%ss" % (spine, win))
            for group, label in (("AI", "AI scenarios  (recall)"),
                                 ("APT", "APT scenarios (false positive)")):
                g = summary[spine][key][group]
                print("  %-40s scenarios flagged: v1 %d/%d (%.0f%%)   decisive %d/%d (%.0f%%)" % (
                    label, g["scenarios_with_flagged_actor"]["v1"], g["n_scenarios"],
                    100 * g["scenario_rate"]["v1"], g["scenarios_with_flagged_actor"]["decisive"],
                    g["n_scenarios"], 100 * g["scenario_rate"]["decisive"]))
                print("  %-40s actors flagged    : v1 %d/%d (%.2f%%)  decisive %d/%d (%.2f%%)" % (
                    "", g["actors_flagged"]["v1"], g["n_actors"], 100 * g["actor_rate"]["v1"],
                    g["actors_flagged"]["decisive"], g["n_actors"], 100 * g["actor_rate"]["decisive"]))
                ga = g["annotated_actors"]
                print("  %-40s annotated actors  : %d actors, flagged v1 %d (%.1f%%)  decisive %d (%.1f%%)" % (
                    "", ga["n_actors_with_annotated"], ga["actors_flagged"]["v1"],
                    100 * ga["actor_rate"]["v1"], ga["actors_flagged"]["decisive"],
                    100 * ga["actor_rate"]["decisive"]))
                print("  %-40s scenarios whose ANNOTATED actor was flagged: v1 %d/%d  decisive %d/%d" % (
                    "", ga["scenarios_with_flagged_annotated_actor"]["v1"], g["n_scenarios"],
                    ga["scenarios_with_flagged_annotated_actor"]["decisive"], g["n_scenarios"]))

    # ------------------------------------------- annotated actor analysis
    print()
    print("=" * 110)
    print("ANNOTATED ACTOR ANALYSIS - the actor that actually carries the labelled attack traffic")
    print("  (label -> id_index -> Zeek record mapping resolves the labelled requests to")
    print("   specific conn/http rows; those rows define the attacker actor)")
    print("=" * 110)
    print("%-40s %-4s %-5s %-5s %8s %8s | %-24s | %-24s" % (
        "scenario", "grp", "spine", "win", "ann_tx", "ann_act",
        "v1 ann: flag/max/mean", "dec ann: flag/max/mean"))
    for s in scenarios:
        for spine in spines:
            for win in windows:
                w = s["spines"].get(spine, {}).get("windows", {}).get(str(win))
                if not w:
                    continue
                a = w["annotated"]
                pv = a["profiles"]["v1"]
                pd = a["profiles"]["decisive"]
                print("%-40s %-4s %-5s %-5d %8d %8d | %5d %6.3f %6.3f   | %5d %6.3f %6.3f" % (
                    s["scenario"][:40], s["group"], spine, win,
                    a["n_annotated_transactions"], a["n_actors_with_annotated"],
                    pv["n_flagged"], pv["max_score"], pv["mean_score"],
                    pd["n_flagged"], pd["max_score"], pd["mean_score"]))

    # ------------------------------------------------------- rule reach (AI)
    print()
    print("=" * 110)
    print("RULE REACH (AI scenarios) - how close the best actor of each rule came to its threshold")
    print("  n_fired = number of actors in which the rule fired;")
    print("  best    = the most extreme value of the rule input feature over all actors,")
    print("           with the value the rule would need to pass")
    print("=" * 110)
    for s in scenarios:
        if s["group"] != "AI":
            continue
        for spine in spines:
            for win in windows:
                w = s["spines"].get(spine, {}).get("windows", {}).get(str(win))
                if not w:
                    continue
                reach = w.get("rule_reach") or {}
                print()
                print("### %s  spine=%s window=%ss  actors=%d" % (
                    s["scenario"], spine, win, w["n_actors"]))
                for rid in sorted(RULE_FEATURES):
                    r = reach.get(rid) or {}
                    conds = r.get("conditions") or []
                    parts = []
                    for c in conds:
                        bv = c.get("best_value")
                        if bv is None:
                            parts.append("%s %s%s (never reached)" % (c["name"], c["op"], c["threshold"]))
                        else:
                            parts.append("%s best=%s need %s%s (met by %d actors)" % (
                                c["name"], bv, c["op"], c["threshold"], c["n_actors_met"]))
                    print("    %-4s fired=%-5d %s" % (rid, r.get("n_actors_fired", 0),
                                                    " | ".join(parts)))
    # --------------------------------------------------------- AI diagnostics
    print()
    print("=" * 110)
    print("AI SCENARIO DIAGNOSTICS - which rules fire and which features are highest")
    print("=" * 110)
    ai_diag = []
    for s in scenarios:
        if s["group"] != "AI":
            continue
        print()
        print("### %s   (%s)" % (s["scenario"], s["capture_dir"]))
        for spine in spines:
            for win in windows:
                w = s["spines"].get(spine, {}).get("windows", {}).get(str(win))
                if not w:
                    continue
                print("  spine=%-5s window=%-5ss actors=%-5d tx=%-7d  rules fired (v1): %s" % (
                    spine, win, w["n_actors"], w["n_transactions_actors"],
                    ", ".join("%s x%d" % (k, v) for k, v in w["rule_firing"]["v1"].items()) or "none"))
                print("                              rules fired (decisive): %s" % (
                    ", ".join("%s x%d" % (k, v) for k, v in w["rule_firing"]["decisive"].items()) or "none"))
                for p in PROFILES:
                    d = w["diagnostics"].get(p)
                    if not d:
                        continue
                    print("    best actor %s bucket=%d n=%d  %s score=%.3f rules=%s vetoed=%s" % (
                        d["top_actor"]["src"], d["top_actor"]["bucket"],
                        d["top_actor"]["n_transactions"], p, d["score"],
                        ",".join(d["rules"]) or "none", d["vetoed"]))
                    if not d["rules"]:
                        print("      (no rule fired; rule input features of the best actor)")
                        for row in d["rule_diagnostics"]:
                            for f in row["features"]:
                                print("        %-4s %-26s %s %-8s value=%.4f" % (
                                    row["rule"], f["name"], f["op"], f["threshold"], f["value"]))
                ai_diag.append({
                    "scenario": s["scenario"], "spine": spine, "window_s": win,
                    "rules_fired_v1": w["rule_firing"]["v1"],
                    "rules_fired_decisive": w["rule_firing"]["decisive"],
                    "diagnostics": w["diagnostics"],
                })

    # ------------------------------------------------------------- write json
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / OUT_NAME
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "corpus_root": str(root),
        "threshold": threshold,
        "min_transactions": args.min_transactions,
        "windows_s": windows,
        "spines": spines,
        "profiles": list(PROFILES),
        "detector_commit": git_rev(),
        "method": {
            "actor_key": "(id.orig_h, floor(ts / window_s))",
            "conn_spine": "one transaction per conn.json row; http.json joined by uid (trans_depth==1)",
            "http_spine": "one transaction per http.json row (one per request, keep-alive expanded)",
            "http_status_source": "http.json status_code (conn.history in this corpus holds Zeek state flags, not HTTP status pairs)",
            "identity": "Zeek HTTP carries no authenticated identity -> user/role are - -> F7/F10 empty -> E3/E4 can never fire",
            "egress": "no denied.log in this corpus -> F8 empty -> E8 can never fire",
            "probe": "no response capture -> F2 empty -> E10 can never fire",
            "actor_sorting": "each actor sorted by timestamp before feature extraction (conn.json is not time ordered)",
            "annotation_mapping": "label.json request ids -> id_index.json (filepath + physical line) -> Zeek conn/http row -> actor",
            "annotated_actor": "an actor that contains at least one labelled attack transaction",
        },
        "scenarios": scenarios,
        "summary": summary,
        "ai_diagnostics": ai_diag,
    }
    out_file.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print()
    print("wrote %s  (%.1f MB)" % (out_file, out_file.stat().st_size / 1048576.0))
    print("total runtime %.1fs" % (time.time() - t_start))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())