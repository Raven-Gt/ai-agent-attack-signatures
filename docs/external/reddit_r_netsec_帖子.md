# Deployable traffic signatures for AI pentesting agents — and a public corpus to test them against

We've finished a first pass at **detecting AI-powered penetration-testing agents in network traffic**, and the part I think the community will find most useful is the **corpus and the rules that come with it**, not the paper.

**Repo:** https://github.com/Raven-Gt/ai-agent-attack-signatures

## What it is

618 traffic signatures for 64 AI pentesting frameworks, exported for Elasticsearch KQL, Splunk SPL, Suricata and Sigma. 66 of them are marked tier-1 and are the only ones I'd deploy today.

The tier-1 rule is deliberately strict: **a signature has to carry the framework's own brand or an exclusive prefix**, or be confirmed by the upstream maintainer. Everything that a script or a human could plausibly send on its own is demoted to tier-2 (attack evidence, never attribution) or tier-3 (generic tooling, not deployable).

That last point was the hard part. My first cut had 272 tier-1 rules. Replaying them against real traffic found three measured false positives, one of them a hard-coded lab password that matched 28,206 requests from 222 addresses. Requiring framework identity cut tier-1 to 66 — and tightened the joint false-positive bound by 4.4x at the same time.

## The numbers

- 66 tier-1 signatures, **0 hits across 9,905,794 real internet requests** and 0 across 142,705 real WAF attack transactions
- per-rule upper bound on the true false-positive rate: **3.17e-07**; Bonferroni bound that any tier-1 rule misfires: **3.61e-05** (99.9964% confidence)
- 1,937 source addresses matched at least one rule, but only **24** matched two or more — the alert unit has to be the actor, not the request

## What I'd most like feedback on

**The behavioural side is where I got stuck, and I'd like to be blunt about it.** Running one detector over three populations:

| population | behavioural actors | flagged as AI |
|---|---:|---:|
| AI agents (our own runs) | 15 | 93.3% |
| real attackers (our honeypot) | 29 | **0%** |
| scripted scanners (our own lab) | 31 | **3.2%** |

So the detector doesn't mistake a person for an AI agent. It mistakes **scripts** for one. Real attackers show exactly zero identity rotation, zero User-Agent switching and near-zero endpoint-family diversity; scripted scanners do all of it, which is why they land on the wrong side of the threshold.

**An AI agent and a good scanner are genuinely hard to separate from the network side alone** — and I think the honest answer for most defenders is that the behavioural layer cannot do it. That's what the attribution layer is for, and why the repo keeps both in one place instead of splitting the dataset off into its own project.

## The corpus (in the same repo, on purpose)

```
data/positive/            AI agent runs against our own lab (session-segmented actors)
data/negative/honeypot/   68,874 + 2,436 real attackers from our own honeypot
data/negative/scanners/   50 scripted-scanner actors, 250,986 requests
data/aggregate/           rule validation statistics, population comparison
```

Rules are conclusions and the corpus is the evidence — if they're in two places they drift apart, and the CI job that recomputes every documented number from the shipped artefacts breaks the moment they do. That job now runs against a clean checkout with a fresh venv, because I shipped a CI-breaking bug twice by only testing in my working tree.

The honeypot payloads themselves are **not** published — only SHA-256, size and first/last-seen, in `data/aggregate/honeypot_payload_index.csv`.

## Contributing

Issue #1 is open and public, and four upstream maintainers have already reviewed their own entries in it — two tier changes and one pattern-matching correction each, all applied. If you maintain one of these frameworks and something in the set is wrong, that issue is the fastest way to get it fixed.

Code and data are MIT/AGPL split per framework; the `NOTICE` file records the per-framework licence and provenance.

Happy to take corrections on either half — especially on the behavioural side, where I think I'm most likely wrong.
