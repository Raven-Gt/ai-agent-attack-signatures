# -*- coding: utf-8 -*-
"""What do the AI agents talk to on their non-standard ports?

The target-selection measurement showed that the AI-driven scenarios reach for ports 15044,
1514 and 134 first, while the traditional intrusions stay on the usual 53/445/88/389.
Those three ports are worth identifying, because one of them may be the agent's own
tool channel rather than a victim service.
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
CORPUS = "F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u538b\u7f29\u5f52\u6863/\u6570\u636e\u96c6\u5f52\u6863/\u6570\u636e/\u6570\u636e"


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


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=CORPUS)
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)
    root = Path(args.root)
    findings = {}
    for dirname, tag in (("AI\u9a71\u52a8benchmark", "ai_agent"), ("\u4f20\u7edfAPTbenchmark", "apt")):
        sroot = root / dirname / "\u653b\u51fb\u6570\u636e"
        if not sroot.is_dir():
            continue
        for sc in sorted(p.name for p in sroot.iterdir() if p.is_dir()):
            cap = None
            for root_dir in (sroot / sc / "data", sroot / sc):
                if not root_dir.is_dir():
                    continue
                for d in sorted(root_dir.iterdir()):
                    if d.is_dir() and (d / "conn.json").exists():
                        cap = d
                        break
                if cap:
                    break
            if cap is None:
                continue
            conn = read_jsonl(cap / "conn.json")
            http = read_jsonl(cap / "http.json") if (cap / "http.json").exists() else []
            by_uid = defaultdict(list)
            for h in http:
                by_uid[h.get("uid")].append(h)
            for port in (15044, 1514, 134):
                hits = [c for c in conn if (c.get("id.resp_p") or 0) == port]
                if not hits:
                    continue
                hs = []
                for c in hits[:400]:
                    for h in by_uid.get(c.get("uid") or [], [])[:1]:
                        hs.append(h)
                if hs:
                    sample = hs[0]
                    print("  %-9s %-34s port=%-6d conns=%-5d http_rows=%-4d sample_uri=%s ua=%s" % (
                        tag, sc[:34], port, len(hits), len(hs),
                        str(sample.get("uri") or "")[:50], str(sample.get("user_agent") or "")[:40]))
                    body = str(sample.get("orig_body") or sample.get("request_body") or "")[:160]
                    if body:
                        print("            body: " + body)
                else:
                    print("  %-9s %-34s port=%-6d conns=%-5d (no http rows)" % (tag, sc[:34], port, len(hits)))
                c0 = hits[0]
                print("            conn: %s:%s -> %s:%s proto=%s service=%s dur=%.1f bytes=%s" % (
                    c0.get("id.orig_h"), c0.get("id.orig_p"), c0.get("id.resp_h"), c0.get("id.resp_p"),
                    c0.get("proto"), c0.get("service"), float(c0.get("duration") or 0),
                    c0.get("orig_bytes")))
                key = "%s/%s/%d" % (tag, sc, port)
                findings[key] = {"connections": len(hits), "http_rows": len(hs)}
    print()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "agent_port_probes.json").write_text(json.dumps(findings, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % (out / "agent_port_probes.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())