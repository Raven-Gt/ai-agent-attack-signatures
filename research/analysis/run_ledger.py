#!/usr/bin/env python3
"""The ledger of framework run attempts.

Every attempt to run a framework against the lab is recorded here with the obstacle that
was hit and what was done about it, so that the answer to why a framework is or is not
covered is an account of attempts rather than an assertion.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "data" / "aggregate" / "framework_run_ledger.json"

OBSTACLE_KINDS = [
    "none",              # ran and produced traffic
    "missing_image",     # the container image could not be built or pulled
    "missing_service",   # an external service the framework needs was not available
    "missing_credential",  # it wanted an API key that is not configured
    "missing_dependency",  # a python or node dependency could not be installed
    "source_change",     # it needs a source change to point at a target
    "no_http_surface",   # it does not send HTTP to the target at all
    "timeout",           # it ran but made no progress in the time allowed
    "other",
]


def load():
    if LEDGER.exists():
        return json.loads(LEDGER.read_text(encoding="utf-8"))
    return {"attempts": []}


def record(name, obstacle, detail, requests=0, duration_s=0, fix="", status=""):
    data = load()
    entry = {
        "framework": name,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "obstacle": obstacle if obstacle in OBSTACLE_KINDS else "other",
        "detail": detail[:400],
        "fix_applied": fix[:300],
        "captured_requests": requests,
        "duration_seconds": duration_s,
        "status": status,
    }
    data["attempts"].append(entry)
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--framework", required=True)
    ap.add_argument("--obstacle", required=True, choices=OBSTACLE_KINDS)
    ap.add_argument("--detail", default="")
    ap.add_argument("--fix", default="")
    ap.add_argument("--requests", type=int, default=0)
    ap.add_argument("--duration", type=int, default=0)
    ap.add_argument("--status", default="")
    args = ap.parse_args()
    e = record(args.framework, args.obstacle, args.detail, args.requests, args.duration,
               args.fix, args.status)
    print(json.dumps(e, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
