"""Export the traffic of the actors the detector flags on public internet traffic.

These actors are the negative sample the project does not have. The laboratory negative
set contains real attackers and tool driven scanners; it contains no crawler, and a
crawler is what a real deployment will mostly see. Taking the traffic of the actors the
detector wrongly flags on public traffic gives a negative set drawn from the
population that actually produces the false positives, which is the only kind that can
calibrate a threshold against.

The export is written in the same shape as the laboratory captures so the evaluation
code can read it without a separate path.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--parquet", required=True)
    ap.add_argument("--addresses", required=True, help="a json file listing the source addresses to export")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    addresses = set(json.loads(Path(args.addresses).read_text(encoding="utf-8")))
    print("exporting %d addresses" % len(addresses))

    import pyarrow.parquet as pq

    pf = pq.ParquetFile(args.parquet)
    wanted = ["SrcIp", "TimeStamp", "Method", "Path", "UriParam", "UserAgent", "Header"]
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    handles = {}
    counts = defaultdict(int)
    for batch in pf.iter_batches(batch_size=200000, columns=wanted):
        d = batch.to_pydict()
        names = list(d.keys())
        idx = {}
        for want, alts in (("src", ("SrcIp",)), ("ts", ("TimeStamp",)),
                          ("method", ("Method",)), ("path", ("Path",)),
                          ("args", ("UriParam",)), ("ua", ("UserAgent",)),
                          ("header", ("Header",))):
            for n in names:
                if n.lower() in [a.lower() for a in alts]:
                    idx[want] = n
                    break
        n = len(d[names[0]])
        for i in range(n):
            src = str(d[idx["src"]][i]) if "src" in idx else ""
            if src not in addresses:
                continue
            ts = d[idx["ts"]][i] if "ts" in idx else None
            if isinstance(ts, datetime):
                ts = ts.replace(tzinfo=timezone.utc).isoformat()
            elif ts is None:
                ts = ""
            try:
                method = str(d[idx["method"]][i])
            except Exception:
                method = "GET"
            try:
                path = str(d[idx["path"]][i])
            except Exception:
                path = "/"
            try:
                args_s = str(d[idx["args"]][i])
            except Exception:
                args_s = ""
            try:
                ua = str(d[idx["ua"]][i])
            except Exception:
                ua = ""
            try:
                header = str(d[idx["header"]][i])
            except Exception:
                header = ""
            rec = {
                "ts": ts, "rid": "", "src": src, "xff": "",
                "method": method, "uri": path, "ruri": path,
                "args": args_s, "status": 0, "bytes": 0, "rt": 0.0,
                "urt": "", "uaddr": "", "host": "", "ua": ua,
                "ref": "", "user": "-", "role": "-", "body": "",
                "header": header[:400],
            }
            if src not in handles:
                handles[src] = (out_dir / ("%s.jsonl" % src.replace(".", "_"))).open("w", encoding="utf-8")
            handles[src].write(json.dumps(rec, ensure_ascii=False) + chr(10))
            counts[src] += 1
    for h in handles.values():
        h.close()
    print("exported %d requests over %d addresses" % (sum(counts.values()), len(counts)))
    (out_dir / "_summary.json").write_text(json.dumps(dict(counts), ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())