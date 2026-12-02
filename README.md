# ai-agent-attack-signatures

[![CI](https://github.com/Raven-Gt/ai-agent-attack-signatures/actions/workflows/ci.yml/badge.svg)](https://github.com/Raven-Gt/ai-agent-attack-signatures/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rules](https://img.shields.io/badge/signatures-614%20rules%20(T1%20272)-blue.svg)](signatures/rules.json)
[![Datasets](https://img.shields.io/badge/datasets-15%20agent%20captures%20%2B%201%2C582%20attackers-lightgrey.svg)](data/)
[![Validated](https://img.shields.io/badge/0%20false%20positives%20on%209.9M%20requests-brightgreen.svg)](docs/RESULTS.md)

> Paper: `docs/PAPER.md` (LaTeX source in `paper/`)

**614 traffic signatures, 237 of them deployable for AI-powered penetration-testing agents,
extracted from 65 audited frameworks.**

They match **zero** rules across 9,905,794 real internet requests and 142,705 real WAF
attack transactions - so they are safe to deploy.

But only **10 of the 65** frameworks turn out to be attributable on the target side, and
that boundary is the most useful thing we found.

## Independently confirmed

> Four framework maintainers have reviewed their own entries in [issue #1](https://github.com/Raven-Gt/ai-agent-attack-signatures/issues/1)
> and every one of them corrected us.
>
> - **Cybermes** confirmed all eight of its signatures against its current `main` branch and
>   reported a marker the static audit had missed - added and credited.
> - **NeuroSploit** confirmed all fourteen, caught a field name we had mis-transcribed, told us a
>   User-Agent we had demoted was in fact framework-exclusive, and contributed three markers we
>   had missed.
> - **pentest-ai** confirmed the eight body literals and the probe semantics, and pointed out
>   that two of our tier-1 rules are generic attack semantics rather than framework fingerprints -
>   both demoted to tier 2.
> - **Agent Zero** told us that its only tier-1 signature is the shared default User-Agent of a
>   download library that any HTTP client may send - demoted to tier 2.
>
> *That is the standard we hold every framework to, and it is why the signature set is
> trustworthy rather than merely plausible.*

## The finding that matters

> Most AI agents delegate the actual attack to general-purpose tooling (sqlmap, ffuf,
> nuclei, curl). From the target's point of view that traffic is indistinguishable from a
> human running the same tools.
>
> **Of 65 audited AI-pentest codebases (64 third-party frameworks plus one in-house
> implementation), only 10 leave a signature that can be attributed on the target side.**
>
> A signature catalogue that ignores this is not a detection capability.

This repository therefore ships **both** the signatures that hold up under real traffic
**and** an explicit, measured account of where attribution stops working.

---

## What is here

| Path | Contents |
|---|---|
| `signatures/` | The MIT-licensed subset: 448 rules (T1 176 / T2 122 / T3 150) in Elasticsearch KQL, Splunk SPL, Suricata and Sigma, plus the full metadata JSON |
| `signatures/agpl/` | The copyleft-derived subset: 166 rules from AGPL/GPL upstream frameworks (T1 61), independently deployable, AGPL-3.0-or-later |
| `docs/` | Methodology, experiment protocol, results, framework coverage matrix, limitations, threat model, **deployment guide** |
| `data/` | 15 AI-agent attack captures (211,547 requests, 12 frameworks), 6 scanner hard-negative captures (999 requests), pseudonymised feature vectors for 1,582 real attackers (103 features each), 15 aggregate tables, checksums, dataset card |
| `research/` | Reproducible pipeline and evaluation code |
| `figures/` | 12 paper-grade figures (PNG + PDF/SVG) with a caption file carrying the headline number of each |

## Quick start

```bash
# 1. deploy only T1 rules - T2 is generic attack semantics, T3 is generic tooling
#    every platform file carries a `tier` field for filtering
grep -i 'tier.*T1' signatures/ioc_rules_es.kql | head

# 2. replay your own recent traffic before going to production
#    T1 matched 0 of 9,905,794 public internet requests and 0 of 142,705
#    real WAF attack transactions - confirm the same in your environment

# 3. alert on actors, not on requests
#    decision unit = all requests from one source IP within one time window
#    on the 9.9M-request scan, exactly 1 of 80,987 source IPs matched >= 2 rules
```

## Key results

### Signature validation

| Dataset | Scale | T1 hits |
|---|---|---:|
| Public internet traffic | 9,905,794 requests / 80,987 source IPs | **0** |
| Real WAF attack transactions (ModSecurity OWASP CRS, 30 days) | 142,705 transactions | **0** |

All 16 rules that did match on public traffic are T2/T3 (generic attack payloads and
generic tooling identifiers) and are excluded from deployment.

### Behavioural detection

| Metric | Value |
|---|---|
| AI-agent actors captured (15 segments / 12 frameworks) | segment recall **13/15 = 86.7%** |
| | framework recall **10/12 = 83.3%**, one-sided 95% lower bound **0.779** (0.05^(1/12)) |
| | leave-one-framework-out recall **9/10 = 90.0%** |
| False-positive rate on real attackers (1,582 actors) | **2.72%** (95% CI [2.02%, 3.64%]) |
| False-positive rate on tool-driven scanner actors | **66.67%** (4 of 6 actors; sample is ffuf-dominated - see Limitations) |

### Rule tier composition (T1 = 237 across both licensed subsets)

| Field | Count |
|---|---:|
| Request body | 143 |
| Request path | 35 |
| **HTTP request header** | **37** |
| **User-Agent** | **43** |
| Other (TLS, proxy, credential) | 12 |
| OAST domain | 2 |

T1 covers **39 framework labels** at the source level. Only **10** were validated end-to-end as
attributable on the target side - see `docs/FRAMEWORK_COVERAGE.md` for the full matrix
and the reason for each.

---

## Limitations (please read before deploying)

1. **Attribution is not detection.** These signatures answer *which framework sent this
   request*. They do not answer *was this an AI agent*. That question is answered by the
   behavioural layer in `docs/METHODOLOGY.md`, which reaches 86.7% segment recall at a
   2.72% false-positive rate - and fails on tool-driven traffic.

2. **AI agents that delegate to generic tooling are not distinguishable.** Measured on
   six independent scanner actors: 66.67% false positives (4 of 6 flagged at threshold
   0.35), and raising the threshold does not help. This is the dominant real-world AI
   agent pattern. Note the composition of that sample: it is **ffuf-dominated** (910 of
   999 request records), with sqlmap contributing a single request and gobuster, nuclei,
   dirb and nmap contributing none. The 66.67% figure therefore characterises
   ffuf-style enumeration behaviour, not a balanced multi-tool sample.

3. **Passive HTTP detection alone is insufficient.** The reliable attribution signal for
   an AI agent is its outbound traffic to an LLM gateway. That requires egress logs.
   See `docs/LIMITATIONS.md`.

---

## Figures

| | |
|---|---|
| ![Framework attribution matrix](figures/fig01_framework_attribution_matrix.png) | ![T1 signature composition](figures/fig02_t1_signature_composition.png) |
| **Figure 1** - framework attribution matrix: only 10 of 64 audited repositories leave an attributable fingerprint on the target side | **Figure 2** - composition of the 272 strong signatures by request field |
| ![Per-framework detection score](figures/fig03_per_framework_detection_score.png) | ![Threshold trade-off](figures/fig04_threshold_tradeoff.png) |
| **Figure 3** - AI attribution score per capture, against the decision threshold | **Figure 4** - detection recall and false-positive rate as a function of the threshold |
| ![False positives](figures/fig05_false_positive_breakdown.png) | ![Family ablation](figures/fig06_feature_family_ablation.png) |
| **Figure 5** - false positives on real attackers versus tool-driven scanners | **Figure 6** - recall ceiling when each feature family is removed |
| ![Leave-one-framework-out](figures/fig07_leave_one_framework_out.png) | ![Rule validation on real traffic](figures/fig08_rule_validation_real_traffic.png) |
| **Figure 7** - leave-one-framework-out recall per held-out framework | **Figure 8** - rule validation on 9.9M real requests |
| ![Evidence rule weights](figures/fig09_evidence_rule_weights.png) | ![Agent versus scanner behaviour](figures/fig10_ai_agent_vs_scanner_behaviour.png) |
| **Figure 9** - evidence-rule weights grouped by feature family | **Figure 10** - why agent traffic and scanner traffic overlap |
| ![Per-actor timeline](figures/fig11_ai_actor_timeline.png) | ![Feature family profile](figures/fig12_feature_family_profile.png) |
| **Figure 11** - request volume over time per agent capture | **Figure 12** - which evidence rules separate agents, scanners and real attackers |

Full captions: `figures/CAPTIONS.md`. Vector versions (PDF/SVG) are in `figures/vector/`.

---



## Reproducing the results

Everything below is recomputed by scripts that live in this repository and read only files
inside it. The rule-validation scanner reads the published rule set directly, so the
artefact that was validated and the artefact that was shipped are the same object by
construction.

```bash
# 1. recompute detection and false-positive numbers from the shipped captures
python -m research.run_all

# 2. replay the published signatures against real traffic and bound the false-positive rate
python -m research.validation.scan_real_traffic --parquet <http-2024-10m.parquet>

# 3. check every published number against the shipped artefacts
python -m research.ci.check_headline_numbers
```

```bash
cd research
pip install -r requirements.txt
python pipeline/score_actor.py --input ../data/positive --out ../out/actor
python evaluation/evaluate_detection.py --actors ../out/actor --out ../out/metrics.json
python evaluation/false_positive_eval.py --features ../data/features --out ../out/fp.json
```

Every number in this README is asserted by CI against the shipped data.

**Scope of reproducibility.** Re-scoring the published captures reproduces the recorded
score exactly for 10 of the 15 positive captures. For the other five, the published file is
the complete pseudonymised capture whereas the recorded score was computed on the
agent-labelled subset of the original capture, so a full re-score yields a different (and
not directly comparable) value. The published numbers therefore come from
`data/aggregate/framework_detection.json`, and the pipeline demonstrates that the
*computation* is reproducible. See `research/README.md`.

---

## Deployment

Full instructions per platform - loading the rules, replaying your own traffic before
production, choosing a threshold, and correlating with egress traffic - are in
**[`docs/DEPLOY.md`](docs/DEPLOY.md)**.

```bash
# 1. replay your own traffic before production - expect zero hits on T1
# 2. deploy only the T1 rules
# 3. alert on actors (one source address within a time window), never on single requests
# 4. alert when an actor matches two or more distinct rules
```

## Contributing

**Framework authors: please submit your own signatures.**

A signature set rots fast - one UA change and a rule dies. We audit by downloading
repositories and reading source, which takes days per refresh. If you maintain one of the
frameworks covered here, you know your own markers better than we do.

- open an issue using the `new-framework-signature` template, or
- open a pull request adding your signature to `signatures/rules.json`, or
- tell us a signature no longer matches so we can retire it.

You can also ask us to **remove** a signature for your framework; we will honour that.
See `CONTRIBUTING.md`.

## Project documents

| Document | What it is for |
|---|---|
| [`docs/PAPER.md`](docs/PAPER.md) | The full paper |
| [`docs/DEPLOY.md`](docs/DEPLOY.md) | How to load and validate the rules in production |
| [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) | The detector: decision unit, features, evidence rules, algebra |
| [`docs/EXPERIMENTS.md`](docs/EXPERIMENTS.md) | The experimental protocol |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Every measured number |
| [`docs/FRAMEWORK_COVERAGE.md`](docs/FRAMEWORK_COVERAGE.md) | Per-framework attribution matrix |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | Where attribution provably fails |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Offensive risk of publishing this, and the maintenance model |
| [`ROADMAP.md`](ROADMAP.md) | What is being worked on next |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |
| [`data/DATASET_CARD.md`](data/DATASET_CARD.md) | Dataset provenance, licensing and limitations |

## Citation

See `CITATION.cff`. If you use the signatures or the methodology in published work,
please cite the repository and the paper referenced there.

## License

The repository is MIT licensed (`LICENSE`). Signatures derived from copyleft-licensed
upstream frameworks are isolated under `signatures/agpl/` and carry their own
AGPL-3.0 / GPL / LGPL terms - see `NOTICE`.

Third-party framework names and identifiers are the property of their respective authors
and are used for research attribution.
