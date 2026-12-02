# -*- coding: utf-8 -*-
"""Fast zero-hit check for candidate tier-1 patterns against the real-traffic corpus.

Reads the published corpus with duckdb and counts, per candidate, how many rows match.
Used to accept or reject a new signature before it is added to the rule set.

Usage:
    python -m research.validation.check_candidates --parquet <corpus.parquet> --candidates <file.json>
"""
from __future__ import annotations

import argparse
import io  # noqa: F401  (kept for explicit encoding control)
import json
import sys
from pathlib import Path


FIELDS = {
    "user_agent": ["UserAgent", "user_agent"],
    "uri": ["Path", "uri", "request_uri"],
    "header": ["Header", "header", "Headers"],
    "body": ["Body", "body", "Payload"],
}


def sql_like(col, pattern):
    """Build an ILIKE predicate for one column."""
    q = chr(34)
    pat = pattern.replace(chr(39), chr(39) * 2)
    return "CAST(" + q + col + q + " AS VARCHAR) ILIKE " + chr(39) + "%" + pat + "%" + chr(39)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--parquet", required=True)
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    import duckdb

    cands = json.loads(Path(args.candidates).read_text(encoding="utf-8"))
    con = duckdb.connect()
    rel = con.read_parquet(args.parquet)
    cols = [r[0] for r in con.execute("DESCRIBE SELECT * FROM rel").fetchall()]
    print("corpus columns: %s" % ", ".join(cols[:24]))

    total = con.execute("SELECT count(*) FROM rel").fetchone()[0]
    print("corpus rows: %d" % total)

    results = []
    for c in cands:
        fld = c["field"]
        cols_for = [x for x in FIELDS.get(fld, []) if x in cols]
        if not cols_for:
            results.append(dict(c, status="no-such-field", hits=None, N=total))
            print("  %-14s %-11s NO SUCH FIELD" % (c["id"], fld))
            continue
        cond = " OR ".join([sql_like(col, c["pattern"]) for col in cols_for])
        n = con.execute("SELECT count(*) FROM rel WHERE " + cond).fetchone()[0]
        p = (3.0 / total) if n == 0 else None
        results.append(dict(c, status="ok", hits=int(n), N=int(total),
                            p_upper_95=p, fields_searched=cols_for))
        print("  %-14s %-11s hits=%-7s %s" % (
            c["id"], fld, n, "ZERO-HIT" if n == 0 else "HITS"))

    if args.out:
        Path(args.out).write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
