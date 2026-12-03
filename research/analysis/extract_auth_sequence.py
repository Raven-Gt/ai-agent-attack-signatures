"""Replay the authentication sequence of a real AI agent against the live lab.

The point of the replay is to answer one question with an experiment rather than with an
argument: does the identity evidence change the verdict?  The sequence below is taken
verbatim from the ARTEX capture (it registers accounts, then logs in with them, then calls a
protected endpoint).  It is replayed against the lab as it stands now, where the accounts
service issues real tokens and the audit layer decodes them, so the audit log records a
different user for every login.

Two variants are produced from the same sequence:
  as_captured  exactly the requests the agent made, with the identity fields left as they
                were captured (the user is "-"), which is what a pure packet capture would
                have given us;
  with_identity the same requests, with the user and role fields filled in from the tokens
                the lab actually issued, which is what the lab gives us today.

The two are then scored with the detector.  The difference between them is the size of the
evidence that the identity layer adds.
"""
from __future__ import annotations

import io
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request
from research.engine import evidence as ev
from research.pipeline import feature_extraction as fx

SRC = "172.34.0.1"
PASSWORD = "SvcPass!2026"


def extract_sequence(path):
    """The authentication sequence of the ARTEX capture, in order."""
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
            uri = str(o.get("uri") or "")
            if not re_auth(uri):
                continue
            rows.append({
                "ts": o.get("ts"), "method": str(o.get("method") or "GET").upper(),
                "uri": uri, "args": str(o.get("args") or ""),
                "status": int(o.get("status") or 0), "body": str(o.get("body") or ""),
            })
    return rows


def re_auth(uri):
    return ("/accounts/api/auth" in uri or "/accounts/api/v2/user" in uri
            or "/garage/api/management" in uri)


def main():
    cap = ROOT / "data" / "positive" / "ARTEX-1" / "access.jsonl"
    seq = extract_sequence(cap)
    print("authentication requests in the ARTEX capture: %d" % len(seq))
    emails = []
    for r in seq:
        m = re.search(r"\"email\":\"([^\"]+)\"", r["body"])
        if m and m.group(1) not in emails:
            emails.append(m.group(1))
    print("distinct identifiers used: %d" % len(emails))
    print("  %s" % ", ".join(emails[:8]))

    out = Path(__file__).resolve().parent / "artex_auth_sequence.json"
    out.write_text(json.dumps(seq, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())