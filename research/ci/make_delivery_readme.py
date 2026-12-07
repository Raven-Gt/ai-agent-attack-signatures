# -*- coding: utf-8 -*-
# Generate the delivery README from the artefacts.
#
# The opening states the result in a few lines.  The appendix carries the full inventory
# of the three layers: the hardcoded signatures with the framework each belongs to, the
# behaviour features, and the behaviour preferences.
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.ci.delivery_readme_data import CN, FEATURES, FEATURE_MEANING, KIND_MEANING, PREFERENCES

BT = chr(96)

DEPLOY = [
    ("ioc_rules_es.kql", "Elasticsearch / OpenSearch \u4e00\u81f4\u6027\u67e5\u8be2\u8bed\u8a00"),
    ("ioc_rules_splunk.spl", "Splunk \u68c0\u7d22\u8bed\u8a00"),
    ("ioc_rules_suricata.rules", "Suricata / Snort \u89c4\u5219"),
    ("ioc_rules_sigma.yml", "Sigma \u4ee5\u7f51\u7edc\u4ee3\u7406\u4e3a\u8f7d\u4f53"),
    ("rules.json", "\u5168\u91cf\u89c4\u5219\u4e0e\u5143\u6570\u636e"),
    ("rules-agpl.json", "\u8bb8\u53ef\u4e0d\u4e00\u81f4\u7684\u89c4\u5219\u5b50\u96c6\uff08AGPL \u53ca\u5176\u5b83\u8bb8\u53ef\u8bc1\uff09"),
    ("ioc_master.tsv", "\u9010\u6761\u89c4\u5219\u7684\u8868\u683c\u5316\u6e05\u5355"),
]

HEADLINE = [
    ("\u5b9e\u6d4b\u533a\u57df\u5185\u4ee3\u7406\u884c\u4e3a\u4f53\u6570", "15"),
    ("AI \u4ee3\u7406\u68c0\u51fa\u7387\uff08\u5b9e\u9a8c\u53e3\u5f84\uff0c\u9608\u503c 0.35\uff09", "93.3%"),
    ("\u771f\u5b9e\u516c\u7f51\u6d41\u91cf\u8bef\u62a5\u7387\uff089,905,794 \u8bf7\u6c42 / 88,911 \u884c\u4e3a\u4f53\uff09", "0.0517%"),
    ("\u91ce\u5916\u626b\u63cf\u5668\u8bef\u62a5\u7387", "3.2%"),
    ("\u771f\u5b9e\u653b\u51fb\u8005\u8bef\u62a5\u7387\uff08\u4ec5 23 \u4e2a\u53ef\u7b97\u5168\u7279\u5f81\u7684\u6837\u672c\uff09", "34.8%"),
    ("\u786c\u7f16\u7801\u89c4\u5219\u603b\u6570", "618"),
    ("\u884c\u4e3a\u7279\u5f81\u603b\u6570", "160"),
    ("\u884c\u4e3a\u504f\u597d\u9879\u6570", "14"),
]


def load_rules() -> list:
    rules = []
    for rel in ("signatures/rules.json", "signatures/agpl/rules-agpl.json"):
        p = ROOT / rel
        if not p.exists():
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        rules += d if isinstance(d, list) else (d.get("rules") or [])
    return rules


def build() -> str:
    rules = load_rules()
    out = []
    w = out.append
    w("# " + CN["title"])
    w("")
    w(CN["summary"])
    w("")
    w("## \u7814\u7a76\u6210\u679c")
    w("")
    w("| \u65b9\u6cd5 | \u5185\u5bb9 | \u4f5c\u7528 |")
    w("|---|---|---|")
    w("| **" + CN["layer1"] + "** | \u6846\u67b6\u5199\u6b7b\u5728\u8bf7\u6c42\u4e2d\u7684\u6807\u8bc6\uff08618 \u6761\uff0c\u8986\u76d6 47 \u4e2a\u6846\u67b6\u6807\u7b7e\uff09 | \u8bc6\u522b\u662f\u54ea\u4e2a\u6846\u67b6 |")
    w("| **" + CN["layer2"] + "** | \u4ece\u6d41\u91cf\u4e2d\u91cf\u5316\u7684\u884c\u4e3a\u7279\u5f81\uff08160 \u4e2a\uff09 | \u5224\u5b9a\u662f\u5426\u4e3a AI \u884c\u4e3a |")
    w("| **" + CN["layer3"] + "** | AI \u4ee3\u7406\u4e0e\u4f20\u7edf\u5de5\u5177\u3001\u4eba\u5de5\u64cd\u4f5c\u7684\u884c\u4e3a\u5dee\u5f02\uff0814 \u9879\uff09 | \u63d0\u5347\u5224\u5b9a\u7684\u7a33\u5b9a\u6027 |")
    w("")
    w("### \u5b9e\u6d4b\u7ed3\u679c")
    w("")
    w("| \u9879\u76ee | \u7ed3\u679c |")
    w("|---|---|")
    for k, v in HEADLINE:
        w("| " + k + " | **" + v + "** |")
    w("")
    w("### \u5e03\u63a7\u6587\u4ef6")
    w("")
    w("| \u6587\u4ef6 | \u7528\u9014 |")
    w("|---|---|")
    for name, use in DEPLOY:
        w("| " + BT + name + BT + " | " + use + " |")
    w("")
    w("---")
    w("")
    w("## " + CN["apxA"])
    w("")
    w(CN["t3note"])
    w("")
    w("| \u5206\u7c7b | \u6761\u6570 |")
    w("|---|---:|")
    kindc = Counter(r.get("kind") for r in rules)
    for k in sorted(kindc, key=lambda x: -kindc[x]):
        w("| " + KIND_MEANING.get(k, k) + " | " + str(kindc[k]) + " |")
    w("| **" + CN["total"] + "** | **" + str(len(rules)) + "** |")
    w("")
    w("### \u9010\u6761\u89c4\u5219")
    w("")
    w("| \u89c4\u5219 ID | \u5c42\u7ea7 | \u7c7b\u522b | \u5339\u914d\u5185\u5bb9 |")
    w("|---|---|---|---|")
    byfw = defaultdict(list)
    for r in rules:
        byfw[r.get("framework") or "-"].append(r)
    for fw in sorted(byfw):
        rs = sorted(byfw[fw], key=lambda x: x["id"])
        t1 = sum(1 for x in rs if x.get("tier") == "T1")
        w("")
        w("**" + fw + "** \u2014 " + str(len(rs)) + " \u6761\uff08T1 " + str(t1) + " \u6761\uff09")
        w("")
        w("| \u89c4\u5219 ID | \u5c42\u7ea7 | \u7c7b\u522b | \u5339\u914d\u5185\u5bb9 |")
        w("|---|---|---|---|")
        for r in rs:
            pat = str(r.get("pattern") or "").replace("|", "\\|")
            if len(pat) > 90:
                pat = pat[:88] + "..."
            w("| " + r["id"] + " | " + r.get("tier", "") + " | " + KIND_MEANING.get(r.get("kind"), r.get("kind", "")) + " | " + BT + pat + BT + " |")
    w("")
    w("---")
    w("")
    w("## " + CN["apxB"])
    w("")
    w("| \u65cf | \u89c2\u5bdf\u89d2\u5ea6 | \u7279\u5f81\u6570 |")
    w("|---|---|---:|")
    fam = defaultdict(list)
    for k in FEATURE_MEANING:
        fam[k.split("_")[0]].append(k)
    for fk in sorted(fam, key=lambda x: (len(x), x)):
        w("| " + FEATURES[fk][1] + " | " + FEATURES[fk][0] + " | " + str(len(fam[fk])) + " |")
    w("| **" + CN["total"] + "** | | **" + str(len(FEATURE_MEANING)) + "** |")
    w("")
    for fk in sorted(fam, key=lambda x: (len(x), x)):
        w("")
        w("**" + FEATURES[fk][1] + "**")
        w("")
        w("| \u7279\u5f81 | " + CN["meaning"] + " |")
        w("|---|---|")
        for k in fam[fk]:
            w("| " + BT + k + BT + " | " + FEATURE_MEANING[k] + " |")
    w("")
    w("---")
    w("")
    w("## " + CN["apxC"])
    w("")
    w("| # | \u504f\u597d\u6307\u6807 | " + CN["value"] + " | " + CN["disc"] + " |")
    w("|---:|---|---|---|")
    for i, (name, value, disc) in enumerate(PREFERENCES, 1):
        w("| " + str(i) + " | " + name + " | " + value + " | " + disc + " |")
    w("")
    return chr(10).join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    text = build()
    p = Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    print("wrote %s (%d lines)" % (p, text.count(chr(10)) + 1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())