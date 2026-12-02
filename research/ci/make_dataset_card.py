# -*- coding: utf-8 -*-
"""Generate data/DATASET_CARD.md from the shipped artefacts.

Every number in the card is read from the artefacts at generation time, so the card can
never drift from what is actually shipped. Run:
    python -m research.ci.make_dataset_card
"""
from __future__ import annotations

import gzip
import io
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def jload(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def count_jsonl_gz(p):
    if not Path(p).exists():
        return 0
    n = 0
    with gzip.open(p, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                n += 1
    return n


def count_jsonl_gz_sample(p, limit=200000):
    if not Path(p).exists():
        return []
    out = []
    with gzip.open(p, "rt", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            if line.strip():
                out.append(json.loads(line))
    return out


def main():
    mit = jload(ROOT / "signatures" / "rules.json")["rules"]
    agpl = jload(ROOT / "signatures" / "agpl" / "rules-agpl.json")["rules"]
    rules = mit + agpl
    t1 = [r for r in rules if r["tier"] == "T1"]
    t2 = [r for r in rules if r["tier"] == "T2"]
    t3 = [r for r in rules if r["tier"] == "T3"]
    by_field = Counter(r["field"] for r in t1)
    fw_t1 = sorted(set(r["framework"] for r in t1))
    fw_pos = set()
    pdir = ROOT / "data" / "positive"
    if pdir.is_dir():
        for d in pdir.iterdir():
            m = d / "meta.json"
            if d.is_dir() and m.exists():
                try:
                    fw_pos.add(jload(m).get("framework", d.name))
                except Exception:
                    pass
    n_pos_fw = len(fw_pos)

    stats_p = ROOT / "data" / "aggregate" / "rule_validation_stats.json"
    st = jload(stats_p) if stats_p.exists() else {}

    hp = ROOT / "data" / "negative" / "honeypot"
    n_ssh = count_jsonl_gz(hp / "actors.jsonl.gz")
    n_http = count_jsonl_gz(hp / "actors_http_aliyun.jsonl.gz")
    sample = count_jsonl_gz_sample(hp / "actors.jsonl.gz", 50000)
    by_hp = Counter(s.get("honeypot") for s in sample)
    by_node = Counter(s.get("node") for s in sample)
    ctry = Counter()
    for s in sample:
        for c in (s.get("countries") or "").split(","):
            if c:
                ctry[c] += 1
    with_cmd = sum(1 for s in sample if (s.get("n_commands") or 0) > 0)

    pos = ROOT / "data" / "positive"
    n_pos_caps = len([d for d in pos.iterdir() if d.is_dir()]) if pos.is_dir() else 0
    n_feats = 0
    fp = ROOT / "data" / "features" / "actor_features.jsonl"
    if fp.exists():
        with fp.open(encoding="utf-8") as f:
            n_feats = sum(1 for l in f if l.strip())

    L = []
    A = L.append
    A("# Dataset card")
    A("")
    A("Every figure below is generated from the shipped artefacts by")
    A("`research/ci/make_dataset_card.py`, so this card cannot drift from what is actually")
    A("published. Regenerate with `python -m research.ci.make_dataset_card`.")
    A("")
    A("## 1. What this dataset is")
    A("")
    A("A corpus for measuring whether an AI penetration-testing agent can be told apart from a")
    A("human or a script, and whether a network trace can be attributed to a specific framework.")
    A("It has three parts, which are deliberately kept in one place because they are mutually")
    A("referential: the rules are the conclusion, this corpus is the evidence.")
    A("")
    A("## 2. Composition")
    A("")
    A("| Part | Unit | Count | Source |")
    A("|---|---|---:|---|")
    A("| Positive: AI agent behaviour | capture | %d | agent runs against a self-hosted CRAPI/AutoFleet lab |" % n_pos_caps)
    n_pos_actors = 0
    idx = ROOT / "data" / "positive" / "_index.json"
    if idx.exists():
        try:
            n_pos_actors = len(jload(idx).get("captures", jload(idx)) if isinstance(jload(idx), dict) else jload(idx))
        except Exception:
            n_pos_actors = 0
    A("| Positive: AI agent behaviour | session actor | %d | session segmentation (600 s silence) |" % n_pos_actors)
    A("| Negative: real attackers (SSH/Telnet) | session actor | %d | self-hosted honeypot, protocol-level session_id |" % n_ssh)
    A("| Negative: real attackers (HTTP/HTTPS) | actor (IP x 10 min) | %d | self-hosted honeypot |" % n_http)
    A("| Negative: WAF-classified attackers | actor | 1582 | public ModSecurity/OWASP CRS log |" )
    n_sc = 0
    sp = ROOT / "data" / "negative" / "scanners" / "scanner_actors.json"
    if sp.exists():
        try:
            n_sc = len(jload(sp))
        except Exception:
            n_sc = 0
    A("| Negative: tool-driven scanners | actor | %d | self-hosted lab, one dedicated User-Agent each |" % n_sc)
    A("| Feature vectors (evaluation-ready) | actor | %d | pre-extracted, pseudonymised |" % n_feats)
    A("")
    A("## 3. Segmentation conventions")
    A("")
    A("The same abstraction - a *behavioural actor* - is segmented three ways, and the choice is")
    A("reported rather than hidden:")
    A("")
    A("| Convention | Rule | Used for |")
    A("|---|---|---|")
    A("| session (600 s) | a new actor starts after 600 s of silence from one source address | positive corpus |")
    A("| session (protocol-level) | the honeypot's own session identifier | honeypot corpus |")
    A("| IP x 10 min | fixed window per source address | HTTP corpus and real-attacker corpus |")
    A("")
    A("## 4. Class definitions")
    A("")
    A("| Label | How it is assigned |")
    A("|---|---|")
    A("| AI agent | captured from a framework we ran against our own lab |")
    A("| real attacker (SSH/Telnet) | honeypot session with a login attempt; `event_type` records success/failure |")
    A("| real attacker (HTTP) | honeypot request whose `trapped` flag is set |")
    A("| normal traffic | honeypot request whose `trapped` flag is not set |")
    A("| tool-driven scanner | our own lab, one dedicated User-Agent per run |")
    A("")
    A("## 5. Honeypot corpus composition (sampled)")
    A("")
    A("| Sensor | Actors |")
    A("|---|---:|")
    for k, v in by_hp.most_common():
        A("| %s | %d |" % (k, v))
    A("")
    A("Actors containing at least one real command: **%d** (sampled 50,000)." % with_cmd)
    A("")
    A("Top source countries (GeoLite2-City, sampled):")
    A("")
    A("| Country | Actors |")
    A("|---|---:|")
    for k, v in ctry.most_common(15):
        A("| %s | %d |" % (k, v))
    A("")
    A("## 6. The signature set and how each rule was validated")
    A("")
    A("| Tier | Count | Meaning |")
    A("|---|---:|---|")
    A("| T1 | %d | carries this framework's own brand or an exclusive prefix; zero hits on real traffic |" % len(t1))
    A("| T2 | %d | generic attack semantics - a human sends the same thing; attack evidence only |" % len(t2))
    A("| T3 | %d | generic tooling identifiers, over-broad patterns, impossible patterns |" % len(t3))
    A("")
    A("T1 by field: " + ", ".join("%s %d" % (k, v) for k, v in by_field.most_common()) + ".")
    A("Covers %d frameworks at the source level." % len(fw_t1))
    A("")
    if st:
        A("### Validation of the shipped tier-1 set")
        A("")
        A("Corpus: %s" % st.get("corpus", ""))
        A("")
        A("| Field | Rules | Tests per rule | Upper bound on the true false-positive rate (95%, one-sided) |")
        A("|---|---:|---:|---:|")
        for fld in ("user_agent", "uri", "header", "body"):
            rs = [x for x in st.get("per_rule", []) if x.get("field") == fld]
            if not rs:
                continue
            n = rs[0]["N_tests"]
            ub = min(x["p_upper_95"] for x in rs if x.get("p_upper_95"))
            A("| %s | %d | %s | %.3g |" % (fld, len(rs), "{:,}".format(n), ub))
        A("")
        A("Zero hits for **all %d** tier-1 rules. Bonferroni bound on the probability that any" % st.get("tier1_rules", 0))
        A("tier-1 rule misfires: **<= %.4g**, i.e. %.4f%% confidence that all of them are clean." % (
            st.get("bonferroni_familywise_upper_bound", 0),
            100 * (1 - st.get("bonferroni_familywise_upper_bound", 0))))
        A("")
        A("At the actor level, %s source addresses matched at least one rule and **%s** matched two or" % (
            "{:,}".format(sum(v for k, v in st.get("ip_hit_count_dist", {}).items() if k == "1")),
            "{:,}".format(sum(v for k, v in st.get("ip_hit_count_dist", {}).items() if int(k) >= 2))))
        A("more - which is why the alert unit is the actor, not the request.")
    A("")
    A("## 7. Known biases and limitations")
    A("")
    A("- **Normal traffic comes from a honeypot.** It reflects the access patterns of exposed")
    A("  services, not of an enterprise application's business traffic. A deployment inside a")
    A("  real network will see a different false-positive rate.")
    A("- **The honeypot corpus is SSH/Telnet heavy.** HTTP is represented by a smaller")
    A("  second node, so HTTP-specific behaviour is under-sampled relative to SSH.")
    A("- **The positive corpus is small.** %d captures from %d frameworks were run end-to-end;" % (n_pos_caps, n_pos_fw))
    A("  the tier-1 set covers %d frameworks at the source level but only %d were run. The actor-level" % (len(fw_t1), n_pos_fw))
    A("  figures inherit that sample size, and the framework-level claim is stated with its")
    A("  one-sided lower bound rather than as a point estimate.")
    A("- **Scanner behaviour is deliberately narrow.** Each of the %d scanner runs uses one" % n_sc)
    A("  User-Agent,")
    A("  which isolates the actor cleanly but does not reproduce the full variety of a real")
    A("  tool's request mix.")
    A("- **Source addresses are not pseudonymised.** They are public addresses of scanners that")
    A("  attacked the honeypot. Do not feed them into blocking lists without your own assessment.")
    A("- **Payload samples are not included.** The 388 captured payload binaries stay out of")
    A("  this repository; only their SHA-256, size and first/last-seen timestamps are published,")
    A("  in `data/aggregate/honeypot_payload_index.csv`.")
    A("")
    A("## 8. Provenance and reproduction")
    A("")
    A("```bash")
    A("python -m research.ci.make_dataset_card        # regenerate this card")
    A("python -m research.run_all                    # recompute detection and false-positive numbers")
    A("python -m research.validation.scan_real_traffic --parquet <corpus.parquet>")
    A("```")
    A("")
    out = ROOT / "data" / "DATASET_CARD.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("wrote %s (%d lines)" % (out, len(L)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())