# -*- coding: utf-8 -*-
"""Guard every published number in the repository against drift.

The repository has a habit that costs credibility: a document quotes a number, the
engine changes, and the document is not updated.  A reader who opens the arXiv abstract,
the README and the documentation and sees three different rule counts concludes that the work is
not careful.

This check computes the authoritative values from the shipped artefacts and then
searches the published documents for the superseded numbers.  The values it refuses to
accept are the ones this project actually used earlier, so the check is specific rather
than a blanket ban on old numbers: a changelog entry that records what a release shipped
is history and stays.

Usage:
    python -m research.ci.check_document_numbers
    python -m research.ci.check_document_numbers --fix   # print a report only
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]

# Files whose content is a record of what a past release shipped.  They are history.
HISTORY = ("CHANGELOG.md", "RELEASE_NOTES.md")
# Directories that describe an earlier revision of the repository and are kept as they are,
# because their subject is that earlier revision.
HISTORY_PREFIXES = ("data/",)

# The directories that hold published documents.  The mirror under docs/external is what
# the check protects most strictly, because those files are what outsiders read.
SCAN_DIRS = ("docs", ".")
TEXT_SUFFIXES = (".md", ".txt", ".tex")


def authoritative() -> dict:
    """Compute the values the documents must quote."""
    sig = json.loads((ROOT / "signatures" / "rules.json").read_text(encoding="utf-8"))
    agp = json.loads((ROOT / "signatures" / "agpl" / "rules-agpl.json").read_text(encoding="utf-8"))
    mit = sig if isinstance(sig, list) else sig.get("rules", [])
    agp = agp if isinstance(agp, list) else agp.get("rules", [])

    def tiers(rs):
        c = {}
        for r in rs:
            c[r.get("tier")] = c.get(r.get("tier"), 0) + 1
        return c

    mt = tiers(mit)
    at = tiers(agp)
    return {
        "rules_total": len(mit) + len(agp),
        "rules_mit": len(mit),
        "rules_agpl": len(agp),
        "t1_total": mt.get("T1", 0) + at.get("T1", 0),
        "t1_mit": mt.get("T1", 0),
        "t1_agpl": at.get("T1", 0),
        "t2_total": mt.get("T2", 0) + at.get("T2", 0),
        "t3_total": mt.get("T3", 0) + at.get("T3", 0),
    }


def superseded(auth):
    """The numbers this project used earlier and must no longer appear."""
    pats = [
        # rule counts
        (re.compile(r"\b61[04]\s*(?:\u6761\s*)?(?:\u89c4\u5219|signature|rule)", re.I),
         "rule count must be %d" % auth["rules_total"]),
        (re.compile(r"\b(?:610|614)\s+signatures", re.I),
         "signature count must be %d" % auth["rules_total"]),
        # tier 1 counts
        (re.compile(r"\bT1\s*(?:\u5171|=|:|\u6709)?\s*(?:27[26]|64)\b", re.I),
         "tier 1 count must be %d" % auth["t1_total"]),
        (re.compile(r"\b(?:27[26]|64)\s*(?:\u6761\s*)?T1\b", re.I),
         "tier 1 count must be %d" % auth["t1_total"]),
        (re.compile(r"\b(?:27[26])\s*\u6761\s*T1", re.I),
         "tier 1 count must be %d" % auth["t1_total"]),
        # feature counts
        (re.compile(r"\b(?:43|103|107|127)\s*(?:\u4e2a\s*)?(?:\u7279\u5f81|feature)", re.I),
         "the feature count changed; read it from the engine"),
        (re.compile(r"\b(?:43|103|107|127)\s+features\b", re.I),
         "the feature count changed; read it from the engine"),
        # framework label counts
        (re.compile(r"\b4[34]\s*(?:\u4e2a\s*)?(?:framework\s+)?labels?\b", re.I),
         "the framework label count changed"),
    ]
    return pats


def scan(auth):
    pats = superseded(auth)
    problems = []
    seen = set()
    for rel in SCAN_DIRS:
        d = ROOT / rel
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
                continue
            rel_p = p.relative_to(ROOT).as_posix()
            if rel_p in HISTORY or any(rel_p.endswith(h) for h in HISTORY):
                continue
            if rel_p.startswith("research/"):
                continue
            if any(rel_p.startswith(h) for h in HISTORY_PREFIXES):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except Exception:
                continue
            for i, line in enumerate(text.split(chr(10)), 1):
                for pat, why in pats:
                    m = pat.search(line)
                    if m:
                        key = (rel_p, i)
                        if key in seen:
                            continue
                        seen.add(key)
                        problems.append((rel_p, i, m.group(0).strip(), why, line.strip()[:110]))
                        break
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", action="store_true", help="print the report without failing")
    args = ap.parse_args(argv)

    auth = authoritative()
    print("authoritative values:")
    for k in sorted(auth):
        print("  %-14s %s" % (k, auth[k]))

    problems = scan(auth)
    print("")
    print("superseded numbers still present: %d" % len(problems))
    for rel, ln, hit, why, line in problems:
        print("  %s:%d  [%s] %s" % (rel, ln, hit, why))
        print("      %s" % line)
    if problems and not args.report:
        raise SystemExit("published documents quote numbers that no longer match the code")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())