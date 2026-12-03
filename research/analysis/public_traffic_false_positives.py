"""Run the behavioural detector over the public internet traffic corpus.

The signature rules were validated against this corpus and matched nothing. The
behavioural detector was never run over it, which is the gap that matters: the question
a deployment asks first is not "can it find the agent" but "how often will it cry wolf".

The corpus is public internet traffic, so every actor in it is a real address doing
something real, and none of it is an AI agent. Any actor the detector flags here is a
false positive, and the rate over eighty thousand actors is the number worth knowing.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev


def _col(d, *names):
    """The corpus uses capitalised column names; look a field up case insensitively."""
    for n in names:
        if n in d:
            return d[n]
        for k in d:
            if k.lower() == n.lower():
                return d[k]
    return None

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--parquet", required=True)
    ap.add_argument("--limit", type=int, default=0, help="0 means the whole file")
    ap.add_argument("--threshold", type=float, default=0.35)
    ap.add_argument("--out", default="")
    ap.add_argument("--max-actor-requests", type=int, default=20000, help="actors larger than this are excluded and counted")
    ap.add_argument("--window-seconds", type=int, default=600, help="split each address into windows; 0 keeps one actor per address")
    args = ap.parse_args(argv)

    import pyarrow.parquet as pq

    pf = pq.ParquetFile(args.parquet)
    cols = pf.schema_arrow.names
    print("columns: %s" % cols)
    print("rows: %d" % pf.metadata.num_rows)

    by_src = defaultdict(list)
    t0 = time.time()
    total = 0
    for batch in pf.iter_batches(batch_size=200000):
        d = batch.to_pydict()
        names = list(d.keys())
        # resolve the column names once per batch, case insensitively
        idx = {}
        for want, alts in (("src", ("SrcIp", "src_ip", "src")),
                          ("ts", ("TimeStamp", "ts", "timestamp")),
                          ("method", ("Method", "method")),
                          ("path", ("Path", "uri", "path")),
                          ("args", ("UriParam", "args")),
                          ("ua", ("UserAgent", "ua")),
                          ("host", ("host",)),
                          ("status", ("status",)),
                          ("bytes", ("bytes",)),
                          ("rt", ("rt",))):
            for n in names:
                if n.lower() in [a.lower() for a in alts]:
                    idx[want] = n
                    break
        n = len(d[names[0]])
        for i in range(n):
            total += 1
            src = str(d[idx["src"]][i]) if "src" in idx else ""
            if not src:
                continue
            ts = d[idx["ts"]][i] if "ts" in idx else None
            if isinstance(ts, str):
                try:
                    ts = _parse_ts(ts)
                except Exception:
                    ts = None
            uri = str(d[idx["path"]][i]) if "path" in idx else "/"
            args_s = str(d[idx["args"]][i]) if "args" in idx else ""
            try:
                status = int(d[idx["status"]][i]) if "status" in idx else 0
            except Exception:
                status = 0
            try:
                nbytes = int(d[idx["bytes"]][i]) if "bytes" in idx else 0
            except Exception:
                nbytes = 0
            try:
                rt = float(d[idx["rt"]][i]) if "rt" in idx else 0.0
            except Exception:
                rt = 0.0
            try:
                method = str(d[idx["method"]][i]).upper()
            except Exception:
                method = "GET"
            try:
                ua = str(d[idx["ua"]][i])
            except Exception:
                ua = ""
            try:
                host = str(d[idx["host"]][i])
            except Exception:
                host = ""
            by_src[src].append(Request(
                ts=ts, rid="", src=src, method=method,
                uri=uri, args=args_s, status=status, bytes=nbytes, rt=rt, urt="",
                uaddr="", host=host, ua=ua,
                ref="", user="", role="", body=""))
        if args.limit and total >= args.limit:
            break
        print("  read %d rows, %d actors, %.1fs" % (total, len(by_src), time.time() - t0))

    print("read %d rows into %d actors in %.1fs" % (total, len(by_src), time.time() - t0))

    # The decision unit is one actor: all the requests from one address inside one window.
    # On the public internet an address carries a median of four requests, so the unit has
    # to be a window rather than the whole address.
    MAXA = args.max_actor_requests
    buckets = defaultdict(list)
    if args.window_seconds:
        for src, reqs in by_src.items():
            for r in reqs:
                if r.ts is None:
                    buckets[(src, 0)].append(r)
                else:
                    buckets[(src, int(r.ts.timestamp()) // args.window_seconds)].append(r)
    else:
        for src, reqs in by_src.items():
            buckets[(src, 0)] = reqs
    print("  actor units after windowing: %d" % len(buckets))

    scored = []
    excluded = 0
    too_small = 0
    for key, reqs in buckets.items():
        if len(reqs) > MAXA:
            excluded += 1
            continue
        if len(reqs) < 5:
            too_small += 1
            continue
        f = fx.extract_features(reqs)
        s = ev.score_window(f, threshold=args.threshold)
        scored.append({"src": key[0], "window": key[1], "n": len(reqs), "score": s["score"],
                      "verdict": s["verdict"],
                      "fired": [x["rule"] for x in s.get("fired", [])]})
    print("  units scored            : %d" % len(scored))
    print("  units below 5 requests  : %d" % too_small)
    print("  units above the cap     : %d" % excluded)
    flagged = [s for s in scored if s["score"] >= args.threshold]
    print()
    print("=== behavioural detector over public internet traffic ===")

    print("  actors flagged at %.2f : %d  (%.4f%%)" % (args.threshold, len(flagged),
          100.0 * len(flagged) / max(1, len(scored))))
    from collections import Counter
    c = Counter()
    for s in flagged:
        for r in s["fired"]:
            c[r] += 1
    if c:
        print("  rules that fired         : %s" % dict(c.most_common()))
    top = sorted(scored, key=lambda s: -s["score"])[:10]
    print("  highest scores          : %s" % [(t["src"], round(t["score"], 4), t["n"]) for t in top])
    print("  every flagged actor      :")
    for s in sorted(flagged, key=lambda s: -s["score"]):
        print("    %-18s n=%-7d score=%.4f %s" % (s["src"], s["n"], s["score"], ",".join(s["fired"])))

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps({
            "corpus": args.parquet, "rows": total, "actors_scored": len(scored),
            "threshold": args.threshold, "flagged": len(flagged),
            "flag_rate_percent": 100.0 * len(flagged) / max(1, len(scored)),
            "rule_firings": dict(c),
            "flagged_actors": flagged,
        }, ensure_ascii=False, indent=1), encoding="utf-8")
        print("  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())