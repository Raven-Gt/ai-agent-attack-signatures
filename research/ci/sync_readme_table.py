# -*- coding: utf-8 -*-
"""Rewrite the tier-1 composition table in README.md from the shipped rule set.

Run after any change to the tier assignment:
    python -m research.ci.sync_readme_table
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

ROWS = [
    ("Request body", "body"),
    ("Request path", "uri"),
    ("**HTTP request header**", "header"),
    ("**User-Agent**", "user_agent"),
    ("Other (TLS, proxy, credential)", "other"),
    ("OAST domain", "oast_dns"),
]


def main():
    mit = json.loads((ROOT / "signatures" / "rules.json").read_text(encoding="utf-8"))["rules"]
    agpl = json.loads((ROOT / "signatures" / "agpl" / "rules-agpl.json").read_text(encoding="utf-8"))["rules"]
    t1 = [r for r in mit + agpl if r["tier"] == "T1"]
    c = Counter(r["field"] for r in t1)
    p = ROOT / "README.md"
    s = p.read_text(encoding="utf-8")
    for label, field in ROWS:
        n = c.get(field, 0)
        pat = r"(\| " + re.escape(label) + r" \| )(\**\d+\**)( \|)"
        s2, k = re.subn(pat, lambda m: m.group(1) + ("**%d**" % n if label.startswith("**") else str(n)) + m.group(3), s)
        if k != 1:
            print("could not rewrite the row for %s (%d matches)" % (label, k))
            return 1
        s = s2
    p.write_text(s, encoding="utf-8")
    print("README tier-1 composition table rewritten from %d tier-1 rules" % len(t1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
