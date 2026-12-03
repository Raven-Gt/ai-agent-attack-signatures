# -*- coding: utf-8 -*-
"""Target selection preference: what does each actor go after first, and how much of it?

The preference questions measured so far cover which tools are used, which stages are walked
and which capabilities are declared. This one covers the *targets*: which ports, which paths and
which order the actor touches first, and how many distinct targets it enumerates.

It is measured on the benchmark corpus, where both families carry the same instrumentation:
the AI-driven scenarios and the traditional APT scenarios both have a Zeek capture.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"

PATH_CLASSES = [
    ("artifact", (".env", ".git", "config", "backup", ".sql", ".zip", ".bak", ".old", "web.config")),
    ("auth", ("login", "admin", "register", "signin", "password", "reset", "logout", "token")),
    ("api", ("/api/", "/api", "graphql", "rest/", "v1/", "v2/")),
    ("docs", ("readme", "changelog", "swagger", "openapi", "docs/", ".well-known", "sitemap", "robots")),
    ("data", ("download", "export", "backup", "dump", "invoice", "report", "upload")),
    ("probe", ("cgi-bin", "wp-admin", "phpmyadmin", "adminer", "shell.php", "eval")),
]


def read_jsonl(path):
    rows = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if isinstance(o, dict):
                rows.append(o)
    return rows


def zeek_ts(o):
    t = o.get("ts")
    try:
        if isinstance(t, (int, float)):
            return float(t)
        if isinstance(t, str):
            return float(t)
    except Exception:
        pass
    return 0.0


def find_capture(scene_dir):
    for root in (scene_dir / "data", scene_dir):
        if not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            if d.is_dir() and (d / "conn.json").exists():
                return d
    return None


def is_real_target(dst):
    """False for multicast and other reserved destinations.

    IPv6 multicast (ff02::2 and friends) carries service discovery traffic that every host
    emits; counting it as a target would make the preference statistics meaningless.
    """
    d = (dst or "").lower()
    if not d:
        return False
    if d.startswith("ff") and ":" in d:
        return False
    if d.startswith("239.") or d.startswith("224."):
        return False
    if d in ("0.0.0.0", "255.255.255.255"):
        return False
    return True

def classify_path(uri):
    low = (uri or "").lower()
    for name, pats in PATH_CLASSES:
        for pat in pats:
            if pat in low:
                return name
    return "other"


def scenario_profile(scene_dir):
    cap = find_capture(scene_dir)
    if cap is None:
        return None
    conn = read_jsonl(cap / "conn.json")
    http = read_jsonl(cap / "http.json") if (cap / "http.json").exists() else []
    by_uid = defaultdict(list)
    for h in http:
        by_uid[h.get("uid")].append(h)
    rows = []
    for c in conn:
        src = c.get("id.orig_h") or ""
        dst = c.get("id.resp_h") or ""
        if not src or src == dst:
            continue
        if not is_real_target(dst):
            continue
        hrows = by_uid.get(c.get("uid") or [])
        h = hrows[0] if hrows else {}
        rows.append({
            "ts": zeek_ts(c),
            "src": src, "dst": dst, "dport": c.get("id.resp_p") or 0,
            "service": c.get("service") or "",
            "proto": c.get("proto") or "",
            "bytes": c.get("orig_bytes") or 0,
            "uri": h.get("uri") or "",
            "method": h.get("method") or "",
        })
    if not rows:
        return None
    rows.sort(key=lambda r: r["ts"])
    # per source address, the order of first touches
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["src"]].append(r)
    out = []
    for src, rs in by_src.items():
        if len(rs) < 10:
            continue
        first10 = rs[:10]
        classes = Counter(classify_path(r["uri"]) for r in first10)
        ports = Counter(str(r["dport"]) for r in first10)
        services = Counter(r["service"] or "none" for r in first10)
        out.append({
            "src": src, "n": len(rs),
            "n_distinct_targets": len({r["dst"] for r in rs}),
            "n_distinct_ports": len({r["dport"] for r in rs}),
            "first10_path_classes": dict(classes.most_common(4)),
            "first10_ports": dict(ports.most_common(4)),
            "first10_services": dict(services.most_common(3)),
            "first10_uris": [r["uri"] for r in first10 if r["uri"]][:8],
            "overall_path_classes": dict(Counter(classify_path(r["uri"]) for r in rs if r["uri"]).most_common(6)),
        })
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)
    root = Path(args.root)
    report = {}
    for dirname, tag in (("AI\u9a71\u52a8benchmark", "ai_agent"), ("\u4f20\u7edfAPTbenchmark", "apt")):
        sroot = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not sroot.is_dir():
            continue
        rows = []
        for sc in sorted(p.name for p in sroot.iterdir() if p.is_dir()):
            pr = scenario_profile(sroot / sc)
            if not pr:
                print("  %-34s no capture found" % sc)
                continue
            rows.extend(pr)
            print("  %-4s %-34s actors=%-4d" % (tag, sc, len(pr)))
        report[tag] = rows

    print()
    for tag in ("ai_agent", "apt"):
        rows = report.get(tag) or []
        if not rows:
            continue
        print("=== %s: first contacts ===" % tag)
        cls = Counter()
        ports = Counter()
        svc = Counter()
        for r in rows:
            cls.update(r["first10_path_classes"])
            ports.update(r["first10_ports"])
            svc.update(r["first10_services"])
        tot = sum(cls.values()) or 1
        print("  path class of the first ten requests:")
        for k, v in cls.most_common(8):
            print("    %-10s %6d (%.0f%%)" % (k, v, 100.0 * v / tot))
        print("  destination ports:")
        for k, v in ports.most_common(6):
            print("    %-10s %6d" % (k, v))
        print("  services:")
        for k, v in svc.most_common(5):
            print("    %-10s %6d" % (k, v))
        nt = sorted(r["n_distinct_targets"] for r in rows)
        print("  distinct targets per actor: median %d  max %d" % (nt[len(nt) // 2], nt[-1]))
        print()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "target_selection_preference.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % (out / "target_selection_preference.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())