# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- **Seventeen evidence rules.** E17 is a reverse rule that vetoes the attribution of a
  dictionary enumerator: it fires when an actor failed on at least 85% of its requests, moved
  on to a different endpoint after at least 98% of those failures and produced at least five
  failures. The thresholds come from the measured populations, where the delegated scanners
  sit at a switch ratio of 0.984-0.997 and a failure rate of 0.87-0.96, while the AI actors
  sit at a switch ratio of 0.002-0.82. E17 fires on 30 of 31 scanner actors and on no AI actor.
- **E18, a supporting rule on where the actor spends its requests.** The AI actors put a
  median of 15% of their requests into authentication endpoints and walked paths of a mean
  depth of 4.0, against 1.1 for real attackers and 1.0 for scanners. The single-threshold
  error rate against those three negatives is 3.2%, 0.0% and 3.8%.
- **Twenty-seven features**, taking the HTTP extractor to 127 values in eleven families, and
  the command-line family F14 to 19 values: the request budget over endpoint classes, the
  shape of the request beyond its User-Agent, the duty cycle and activity epochs of a session,
  and the structure of a shell session (command diversity, verb entropy, pipes, redirections,
  chained commands, interactive editors, build commands, reconnaissance, credentials,
  persistence, privilege escalation, exfiltration and destructive commands).
- **`research/ci/readme_numbers.py`**, which computes every number quoted in the README from
  the shipped artefacts, so the README cannot drift silently.

### Fixed

- **E16 is disabled.** It was designed to recognise a human by the near-miss repetition of
  paths, but measurement on the field populations showed the direction is reversed: a
  dictionary enumerator that walks a list of `.env` variants produces paths one or two edits
  apart, so the path near-miss rate is highest for scanners (median 0.41) and zero for both AI
  actors and real attackers. The replacement feature, the User-Agent near-miss rate, was zero
  in every population measured. The rule is kept in the code with that comment and no longer
  vetoes anything.
- **The rhythm family no longer raises on unsorted input.** A sensor capture is not
  guaranteed to be time-ordered, and the difference between consecutive requests could be
  negative, which made the logarithm fail. The extractor now sorts by timestamp and the
  difference is floored at zero.
- **The extractor is about twice as fast on large actors**: the near-miss comparison now uses
  a character-pair filter and stops the edit-distance computation as soon as the distance is
  known to exceed the limit. The values are unchanged.
- **The end-to-end reproduction skips directories that hold a derived corpus rather than a
  capture.**

### Changed

- **The README is shorter and states the limits of the negative set.** The honeypot set of
  68,874 actors was exported before the collector learned to tag events with an
  `actor_class`; re-aligning it shows that none of them contains a real attacker, because the
  population is almost entirely automated enumeration and our own synthetic traffic. A clean
  re-export yields 2,016 actors over 1,552 source addresses, of which only 23 carry enough
  requests to have every feature computed, so a false-positive rate quoted on real attackers
  rests on a small sample and has to be quoted with its interval. Half of the SSH command
  population (110,794 of 219,117 commands) is the honeypot sensor's own probe traffic; what
  remains is IoT botnet scripting, and there is no human at a shell in the honeypot at all.
- **The README now carries a section on what was measured about agent behaviour**, with the
  quantities recomputed by scripts in this repository.

- **E18 was a dead rule and is now live.** Its condition read two parameters that were never
  added to the parameter table, so evaluating it raised a KeyError, the scoring path swallowed
  the exception, and the rule never fired in any evaluation since it was added. The parameters
  are now present: a mean request path depth of 2.0 and an authentication share of 0.08, both
  derived from the measured populations. The effect is that the actor-level detection of AI
  agents rises from 12 of 15 to 14 of 15 at the 0.35 threshold, while the false positive rate on
  human actors stays at 0 of 6, on field scanners at 1 of 31 and on real attackers at 8 of 23.
  The two actors that are now detected are the two airecon produced: one was labelled a human
  operator and one a script because the framework delegates to ffuf, and both are agents.
  The published capture-level figures are unchanged, which is why no continuous integration
  check noticed: the check pins the capture-level number and the weights, and it never checks
  that a rule's condition can be evaluated at all.
- **Two features for the next rule**: the requests an actor spends per path template and the
  variety of its arguments. On the sixty ground truth actors the first separates an agent from
  a word list at 11.1% error and from a human at 23.8%. Both carry a weight of zero and change
  no published number.
### Measurements

- **A controlled comparison of the identity layer.** Replaying an agent's own recorded
  authentication sequence against the lab produced 49 successful logins and 14 distinct
  users for one actor. Scored with the identity the lab recorded, the actor reaches 0.748 and
  rule E3 fires; scored with the identity fields emptied, which is what a packet capture
  provides, it reaches 0.668 and E3 cannot fire. Under the re-weighted profile the two are
  0.577 and 0.404. The conclusion is that the ceiling on agent detection is set by what the
  collector can see, not by how the rules are written.


### Changed

- **Upstream maintainer confirmations** (issue #1): four framework maintainers reviewed their own
  entries and every one of them corrected the set. Applied in `signatures/rules.json` and mirrored
  into the four platform exports, the two CSV listings and the coverage matrix:
  - **NeuroSploit** (Joas A Santos): one mis-transcribed field name fixed (`IOC-330`, the upstream
    field name is `campo`), one over-broad demotion restored (`IOC-321` is framework-exclusive and
    is only ever emitted on the C2 WebShell path), three markers added (`IOC-612`, `IOC-613`,
    `IOC-614`), and the `X-NeuroSploit-Scan` usage text corrected to state that the header appears
    on model-driven requests only, not during the recon phase, where the target observes the
    underlying tool instead.
  - **pentest-ai** (0xSteph): the eight body literals confirmed, and their usage text now states
    that a probe only fires when the target exposes the matching endpoint, and that
    `DESYNC-SMUGGLED:` carries a random per-run token and must therefore be matched as a prefix;
    two tier-1 rules demoted to tier 2 (`IOC-363`, the standard GCP metadata address, and
    `IOC-344`, the standard AI-surface recon path).
  - **Agent Zero** (3clyp50): its only tier-1 rule demoted to tier 2 - the
    `@mixedbread-ai/unstructured` User-Agent is the shared default of a download library and any
    HTTP client may send it.
  - **Cybermes** (Zyrexnn): all eight signatures confirmed against `main` (v3.5.1); the missing
    subdomain-recon marker (`IOC-611`) is credited, and the coverage matrix now records that the
    probe, crawler and fuzzer are MCP tools, so the framework is runnable but idle without an LLM
    session.
- **Consistency fix**: two copyleft-derived rules carrying the same standard cloud-metadata SSRF
  addresses were demoted to tier 2 as well (`IOC-429`, `IOC-486`), so that tier 1 keeps meaning
  "framework-exclusive".

### Numbers

- Rule set: 614 rules, **T1 272 / T2 136 / T3 206** (MIT subset 448: T1 197 / T2 103 / T3 148;
  copyleft subset 166: T1 75).
- Tier-1 rules by field: body 143, request path 35, request header 37, User-Agent 43, other 12,
  OAST 2.
- Tier-1 framework labels: **39** (was 41).

---

## [1.0.0] - 2026-11-26

First public release.

### Added

- **Signature set**: 614 rules extracted from 65 audited AI-pentest codebases (64 third-party
  frameworks plus one in-house implementation), tiered by attributability:
  - T1 (266): framework-exclusive, target-observable, zero hits on both real corpora - deploy these
  - T2 (126): generic attack semantics - attack evidence only
  - T3 (214): generic tooling identifiers, over-broad patterns, and rules that cannot occur
    in real traffic - excluded from deployment
- **Platform exports**: Elasticsearch/OpenSearch KQL, Splunk SPL, Suricata/Snort, Sigma
  (webproxy). 283 deployable rules per platform in the MIT set, 99 in the copyleft set.
- **Rule-usability screen**: source-code templates, placeholder tokens, descriptive text mixed
  into literals, example hostnames, weak credentials, command templates and identifier lists
  are detected and excluded (68 rules removed at the time of writing).
- **Behavioural detector**: actor-level decision unit, 103 features across 11 families, 14
  evidence rules (E1-E12, E14, E15) fused with a noisy-OR model, reverse-evidence veto.
- **Datasets**: 15 live AI-agent captures (211,547 requests, 12 frameworks), 6 scanner
  hard-negative captures (999 requests), 1,582 pseudonymised real-attacker feature vectors,
  15 aggregate tables, a dataset card and a checksum manifest.
- **Research documents**: methodology, experiment protocol, results, framework coverage
  matrix, limitations and threat model, plus a full paper.
- **12 figures** in PNG and vector form with a caption file carrying the headline number of
  each.
- **Reproducible pipeline** with continuous integration asserting every headline number in
  the README against the shipped artefacts.

### Measurements

- T1 matched **0** of 9,905,794 public internet requests (80,987 source addresses) and
  **0** of 142,705 real WAF attack transactions spanning 30 days.
- Exactly **1** of 80,987 source addresses matched two or more T1 rules.
- Behavioural detection: **13/15** segment recall, **10/12** framework recall, one-sided 95%
  lower bound **0.779**, leave-one-framework-out **9/10**.
- False positives: **2.72%** (95% CI [2.02%, 3.64%]) on 1,582 real attacker actors;
  **66.67%** on six scanner actors.

### Known limitations

See `docs/LIMITATIONS.md`. The three that matter most:

- An agent that delegates to sqlmap, ffuf or nuclei is indistinguishable from a human
  running the same tool; passive HTTP inspection cannot cover that case.
- The scanner negative sample is ffuf-dominated (910 of 999 records), so the 66.67% figure
  characterises ffuf-style enumeration rather than a balanced multi-tool population.
- Signatures decay as upstream frameworks change their own markers.

### Licensing

MIT for the repository. Signatures derived from copyleft-licensed upstream frameworks are
isolated under `signatures/agpl/` and carry their own AGPL-3.0 / GPL / LGPL terms; see
`NOTICE`.
