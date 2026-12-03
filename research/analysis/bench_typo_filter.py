"""Prove that the bigram candidate filter does not change any value, and measure the gain.

Two strings whose edit distance is at most two share at least (len - 2) adjacent character
pairs, so a pair that shares no pair with the candidate cannot be within two edits. The
filter is therefore exact. This script checks that claim against the brute-force result on
the shipped captures, and times both.
"""
from __future__ import annotations

import io
import json
import random
import sys
import time
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine import features as F
from research.engine.capture import Request, _parse_ts


def brute_typo(seq):
    hits = 0
    for i, path in enumerate(seq):
        if len(path) < 8:
            continue
        window = seq[max(0, i - 40):i]
        if not window:
            continue
        near = [s for s in window if abs(len(s) - len(path)) <= 2]
        if near and any(F._levenshtein_at_most(seen, path, 2) for seen in near):
            hits += 1
    return hits


def filtered_typo(seq):
    hits = 0
    for i, path in enumerate(seq):
        if len(path) < 8:
            continue
        window = seq[max(0, i - 40):i]
        if not window:
            continue
        want = F._bigrams(path)
        near = [s for s in window
                if abs(len(s) - len(path)) <= 2 and (want & F._bigrams(s))]
        if near and any(F._levenshtein_at_most(seen, path, 2) for seen in near):
            hits += 1
    return hits


def main():
    random.seed(7)
    # 1. synthetic equivalence over many random path sets
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789/._-"
    bad = 0
    for trial in range(400):
        base = "".join(random.choice(alphabet) for _ in range(random.randint(8, 40)))
        seq = []
        for _ in range(random.randint(5, 60)):
            if random.random() < 0.5 and seq:
                s = list(base)
                for _ in range(random.randint(1, 2)):
                    pos = random.randrange(len(s))
                    op = random.choice("sid")
                    if op == "s":
                        s[pos] = random.choice(alphabet)
                    elif op == "i":
                        s.insert(pos, random.choice(alphabet))
                    else:
                        del s[pos]
                seq.append("".join(s))
            else:
                seq.append("".join(random.choice(alphabet) for _ in range(random.randint(8, 40))))
        if brute_typo(seq) != filtered_typo(seq):
            bad += 1
    print("synthetic trials: 400   mismatches: %d" % bad)

    # 2. equivalence and timing on the shipped scanner capture
    path = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"
    import gzip
    reqs = []
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            ts = o.get("ts")
            try:
                ts = _parse_ts(ts) if isinstance(ts, str) else ts
            except Exception:
                ts = None
            try:
                status = int(o.get("status") or 0)
            except Exception:
                status = 0
            reqs.append(Request(ts=ts, rid="", src=str(o.get("src") or ""),
                               method=str(o.get("method") or "GET").upper(),
                               uri=str(o.get("uri") or "/"), args="", status=status,
                               bytes=0, rt=0.0, urt="", uaddr="", host="",
                               ua=str(o.get("ua") or ""), ref="", user="", role="", body=""))
    seq = [(r.uri or "").split("?")[0] for r in reqs]
    seq = [s for s in seq if s]
    print("requests: %d" % len(seq))

    t0 = time.time()
    a = brute_typo(seq)
    t1 = time.time()
    b = filtered_typo(seq)
    t2 = time.time()
    print("brute force : hits=%d  %.2fs" % (a, t1 - t0))
    print("bigram      : hits=%d  %.2fs" % (b, t2 - t1))
    print("identical   : %s" % (a == b))
    if t2 > t1:
        print("speedup     : %.1fx" % ((t1 - t0) / max(1e-9, t2 - t1)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())