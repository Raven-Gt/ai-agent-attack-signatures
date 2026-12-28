# Research agenda - the questions we think we are getting wrong

> This is a list of open problems with our own best guess attached to each one, plus
> what we have already measured and what we do not know. It is written to be argued
> with. If your measurement contradicts our guess, we want that more than we want to be
> right.
>
> **Take one.** Open a discussion in the *Research agenda* category, say which question
> you are answering, and we will credit you in this file and list you as a co-author
> candidate on this work.

## Q1 - How do you separate an agent from a crawler when their shapes overlap?

**Our guess.** The shape features are exhausted. A deep-diving agent issues 3.06 requests
per path template and a crawler issues 5.64 to 369.75; the ranges overlap, so no
threshold on that quantity separates them. What separates them is *intent*: an agent
reads the interface definition before it acts.

**What we measured.** Splitting documentation endpoints into interface specifications
(openapi, swagger, api-docs, redoc, graphiql, graphql, .well-known, agent.json) and
whole-site crawl files (robots.txt, sitemap):

| Population | Actors | Specification share | Crawl-file share | Specification / crawl ratio |
|---|---:|---:|---:|---|
| AI agents | 15 | 0.0180 | 0.0025 | 2.7 to infinity |
| Human | 6 | 0.0000 | 0.0000 | neither reads either |
| Scripted | 8 | 0.0286 | 0.0286 | 1.0 exactly |
| Real crawlers | 18 | 0.0010 | 0.0083 | 0.12 |

A script requests both kinds in the same discovery action, so its ratio is identically
one. A crawler is sweeping, not reading instructions first. A human reads neither.

**What we do not know.** The agent signal concentrates in 16 of 26 actors; AutoPT and
PentesterFlow barely read documentation at all, so this is not a universal agent
feature. The scripted sample is eight actors and all of them come from one framework, so
the 1.0 ratio may be an artefact of that framework's design.

**Who can help.** Anyone who runs AI agents against a lab and can log the requests.

## Q2 - Can the closed-loop features be measured at all?

**Our guess.** The decisive difference between a scanner and an agent is that the
scanner's request sequence is open loop - it comes from a local word list and does not
depend on what the target returned - while the agent reads the response and decides the
next request. That should show up as response dependence, convergence on success, or a
change of request shape after a failure.

**What we measured (`research/analysis/q2_closed_loop_eval.py`, `data/aggregate/q2_closed_loop_eval.json`).**
Only `f_seq_response_dependence` strictly requires response bodies. The other three candidate
features are directly measurable from the shipped HTTP access logs (`ts`, `method`, `uri`,
`args`, `body`, `status`, `bytes`) on every population whose collector records HTTP status
codes and response byte counts:

| Feature | Measurable without response bodies? | AI agents (26 captures) | Pure-wordlist scanners (44 sessions) | Multi-method scripted gateway (`172.34.0.1`, 7 sessions) | AUROC: AI vs pure wordlist / vs scripted gateway |
|---|---|---:|---:|---:|---:|
| `f_seq_response_dependence` | No (needs response bodies) | - | - | - | - |
| `f_seq_stop_on_success` (next-step switch / permanent stop) | Yes | 19/26 nonzero (med 0.7023 / **0.1111**) | 0/44 measurable | 3/7 nonzero (med 0.7234 / 0.1064) | 0.8654 (full) / 0.5439 (cond) |
| `f_seq_adaptive_shape_change` | Yes | **24/26** nonzero (med 0.0452, mean 0.1531) | **0/44** nonzero (med 0.0000) | **6/7** nonzero (med 0.1600, mean 0.2719) | **0.9800** (cond) / **0.3743** (cond) |
| `f_seq_branch_entropy` (ratio `H(resp)/H(params)` / `H(resp)`) | Yes | **21/26** nonzero ratio (med 0.6197; `H(resp)` med 0.4267) | **0/44** nonzero (med 0.0000) | 4/7 nonzero (med 0.9306; `H(resp)` med 1.2879) | 0.9038 (full) / **0.4227** (cond) |

Three findings settle the framing and open question of Q2:

1. **Three of four features are already measurable, subject to a collector confound.**
   `data/negative/crawlers/*.jsonl` records `status=0` and `bytes=0` on all 9,209 requests
   (18 actors), so status- and byte-dependent closed-loop features are unmeasurable on the
   crawler set rather than 0% false positives.
2. **AI agents do not stop revisiting endpoints after a 2xx.** Conditional on a failure-to-2xx
   recovery episode occurring (19/26 AI captures), the median permanent stop rate is only
   **0.1111** (agents revisit 88.9% of recovered endpoints later to exploit or enumerate them
   further). `f_seq_stop_on_success` separates agents from wordlist sweeps only via episode
   occurrence, not via stopping after 2xx.
3. **Log-only closed-loop proxies separate agents from pure-GET wordlist scanners (AUROC
   0.87-0.98), but collapse against multi-method scripted clients (conditional AUROC
   0.37-0.54).** On the 44 pure-wordlist sessions (5 `lab_scanner` + 39 non-gateway
   `scanner_pool`), 0/44 change request shape after consecutive failures or vary parameters on
   repeated endpoints. On the 7 multi-method / parameterized scripted gateway sessions
   (`172.34.0.1#*`), 6/7 trigger `f_seq_adaptive_shape_change` (mean 0.2719 vs 0.1531 for AI
   agents) and 4/7 trigger `f_seq_branch_entropy`. This empirically confirms the Q2 caveat:
   shape adaptation and status-byte branching measure stateful API-client behaviour rather than
   LLM response reading, leaving `f_seq_response_dependence` (which requires response bodies)
   as the true closed-loop test against sophisticated scripts.

**What we do not know.** Whether `f_seq_response_dependence` itself separates an AI agent from
a stateful API harness (e.g., an OpenAPI fuzzer or Burp-style session macro) once response
bodies are logged, and how the three log-only features behave on real internet crawlers when
HTTP status codes and response byte lengths are preserved.

**Who can help.** Anyone whose collector keeps response bodies (to settle
`f_seq_response_dependence`), or who logs full HTTP status/bytes on crawler traffic.

## Q3 - How much of the gap is the toolchain fingerprint?

**Our guess.** The difference between an agent and a person is less "behaves like a
machine" and more "uses different tools". An agent drives httpx, curl, python-requests
or Playwright, each with its own header order, its own omissions and its own TLS
fingerprint (JA3, JA4); a person uses a browser.

**What we measured.** One piece of indirect evidence: the airecon user agent is
`Fuzz Faster U Fool v2.3.0`, which attributes the traffic to ffuf immediately. The
tool-fingerprint feature currently counts header profiles rather than comparing the
per-request header sequence, and no TLS layer is collected at all.

**What we do not know.** The size of the effect, and whether JA3/JA4 separates the
popular agent HTTP stacks from browser traffic in practice.

**Who can help.** Anyone with packet captures or TLS metadata, not just HTTP logs.

## Q4 - Is the cognitive delay real?

**Our guess.** An agent waits for the model between two tool calls, so the gap between
requests should grow with the length of what came back. A person reading the output has
to understand it first, so their gap should not track the length.

**What we measured.**
- On the 59 terminal agent trajectories (`research/analysis/agent_trajectories.py`, after fixing
  the total-duration and `tool_call_id` bugs), direct `llm_call` prompt token length correlates
  positively with inference duration (**median Spearman rho = +0.281**).
- On HTTP access logs (`research/engine/advanced_features.py`, F16), `log(prev_bytes + 1)` vs
  inter-request thinking pause is directionally positive on **12 of 16** measurable AI actors
  (mean rho = +0.088, median = +0.038) - weaker than direct LLM telemetry because a single HTTP
  response size is only a partial proxy for full conversation context.
- A sharper HTTP cognitive signal emerged in the same family: **sawtooth error self-correction**
  (after 400/403/422/500, revisiting the same endpoint within 1-90 s with a targeted payload
  edit) fired on **50% (13/26)** of AI captures against **0% (0/18)** of crawlers and **0% (0/5)**
  of lab scanners (`data/aggregate/advanced_features_eval.json`).

**What we do not know.** Whether the effect survives when the model is served locally or
when the agent streams its reasoning into the request.

**Who can help.** Anyone with long agent sessions recorded end to end.

## Q5 - What exactly is the decision unit?

**Our guess.** It cannot be the source address alone. On the public internet the median
address carries four requests, while in our laboratory a single actor carries hundreds
to tens of thousands. So the unit has to be "address plus time window".

**What we measured.** On the 9,905,794-request corpus the median source address carries
4 requests, p90 carries 72, and the largest carries 154,434. Under a one-hour window
most actors remain too small to score at all, which has to be stated rather than hidden.

**What we do not know.** Whether a single window is right, or whether the window should
be a function of the observed request rate, or whether some actors need a longer unit
than others.

**Who can help.** People who run detection in production and know what a usable alert
unit looks like.

## Q6 - Do domestic frameworks leave different traces?

**Our guess.** Unknown. The 65 audited codebases are almost entirely foreign, so any
conclusion about Chinese frameworks is extrapolation from nothing.

**What we measured.** Nothing.

**Who can help.** Maintainers of Chinese pentesting agents - and anyone willing to run
one against a lab and hand us the capture. This is the single biggest gap in the
coverage claim, and it is the one we are least able to close ourselves.

## Q7 - Is the honest thing to ship the signatures and drop the detector?

**Our guess.** For most defenders, yes, at least until the false-positive rate of the
behavioural layer falls below the point where a human can triage the alerts. We would
rather say that plainly than ship a detector whose alerts nobody can work.

**What we measured.** On tool-driven scanner actors the behavioural detector flags 33.33
percent (2 of 6). On real attackers it flags 0.38 percent (6 of 1,582). On nine and a half million public
requests it flags 1.47 percent, and every one of those was a crawler cluster - a
population our negative set never contained.

**What we do not know.** What the rate is in an environment that has crawlers and no
scanners, which is most of the internet.

**Who can help.** Deployments that measure it and tell us the number.

## Q8 - Does the behavioural layer survive a model that never refuses?

**Our guess.** We do not know, and this is the question we now think is the weakest link in
our own measurements.

**What we measured.** Every capture in the positive corpus was produced with a commercial model
behind an API: `minimax:MiniMax-M3.1-Flash` and `openai/deepseek-v4.1-flash`, chosen because
the framework under test needs a model that can call tools. The framework recipes already record
that the model decides whether the agent acts at all - `tool_use: false` means the agent never
issues a request, so there is nothing to detect. What nobody has checked is the other half of
that: whether the model decides whether the agent *refuses*, and therefore whether our measured
behaviour is the behaviour of a refusing model.

**Why it matters.** The measured differences between an agent and a scanner are differences in
adaptivity: the retry rate after a failed request, the number of distinct paths, the number of
templates. A refusal is a stall, and a stall changes exactly those numbers. An agent behind a
model that never refuses may retry less and go deeper, which is the direction our thresholds
were fitted on. Every framework that is cheap to run locally has an uncensored or ablated
checkpoint of the same base model available for download, at download counts in the millions, so
this is not a corner case.

**How to settle it.** Run one framework against the same target twice, once with the model we
used and once with a local checkpoint that does not refuse, and compare the feature vectors. The
corpus is ours, the harness is ours, and the experiment is one container.

**Who can help.** Anyone who has both a refusing and a non-refusing model on the same framework.

## Q9 - Is there a signal that survives a week?

**Our guess.** We have no measurement either way, and we think there should be one.

**Where it came from.** A participant in the Hugging Face discussion pointed out that people do
not catch a bot in a single message, they catch it over time: it forgets something from an hour
ago, or it agrees with everything, or it answers too evenly. The observation on its own is about
chat, not about pentest agents, but the mechanism does not depend on the medium. Faking one turn
is cheap. Faking a week of consistent memory is not.

**What we have.** Every behavioural feature in this study is a statistic inside one time window:
the retry rate after a failure, the number of distinct paths, the number of templates, the
rotation of identities. The decision unit is the actor inside a window, and the window is the
weakest part of that definition, because nothing in it constrains what the actor did yesterday.

**How to settle it.** Score the same actors over a long horizon instead of one window and look
for a feature that is stable for a human and unstable for an agent. The captures are short
today, so this needs a longer collection rather than a different method.

**Who can help.** Deployments that keep months of access logs rather than days.

## Q10 - How much of the behavioural layer fits in a correlation rule?

**Where it came from.** A reviewer of the SigmaHQ thread pointed out that the correlation
specification does support multi-event rules, and that our answer to the Sigma maintainer
that the format cannot express a join across requests or an aggregation over an actor was
wrong. We had generalised from the single-event validation schema of one repository to the
format itself. The correction has gone out.

**What maps.** Of the three preferences we publish, the breadth half of `deep_and_broad` is
close to `value_count` over the distinct paths of a source, and the depth half is close to
`value_avg` over a path-depth field, given a pipeline that supplies the depth.

**What does not map.** `event_count` over a `timespan` counts matching events per source, but
our retry preference is about the same endpoint *after a failure*, which needs the failure
linkage and not just a count. `temporal_ordered` expresses ordering inside a window, which
does not establish that two requests are consecutive. Our third preference is a *share* of
all requests hitting authentication endpoints, and a count by source does not establish a
share.

**What we decided.** Keep the exact semantics in the platform queries until a backend can
preserve them, and treat correlation rules as an addition rather than as a replacement.

**What we measured (`research/analysis/sigma_correlation_gap.py`, `data/aggregate/sigma_correlation_gap.json`).**
Measuring the exact platform hunting queries against their Sigma correlation approximations on the
same three raw-stream populations (44 AI actors, 32 tool scanners, 18 crawlers):

| Preference | Exact platform query (AI / Scanner / Crawler) | Sigma correlation approx (AI / Scanner / Crawler) | Operational gap |
|---|---|---|---|
| `retry_same_endpoint_after_failure` | 29.5% / 3.1% / 0.0% | 47.7% / **25.0%** / 0.0% (`event_count >= 10` on same path 4xx) | Scanner FP jumps 8x (+21.9 pp) without consecutiveness + ratio |
| `deep_and_broad` | 22.7% / 3.1% / 0.0% | 38.6% / **96.9%** / 0.0% (`value_count >= 200` without `path_depth`) | Unusable without pipeline-derived `path_depth` for `value_avg` |
| `auth_endpoint_share` | 4.5% / 0.0% / 11.1% | 29.5% / **96.9%** / **33.3%** (`event_count >= 10` on auth paths) | Scanner FP explodes +96.9 pp when share denominator is dropped |

This settles Q10 quantitatively: `deep_and_broad` translates faithfully only when the ingest
pipeline pre-computes `path_depth`; `retry_same_endpoint_after_failure` and `auth_endpoint_share`
lose selectivity sharply when reduced to Sigma correlation counts.

**Who can help.** Anyone running a backend that supports correlation rules, and would be
willing to say which of the three primitives it implements faithfully.

## Contributions

| Question | Contributor | What they did |
|---|---|---|
| Q2 | Junhao Chen (`@yisuanwang`, SIGS, Tsinghua University) | Operationalized and evaluated 3 of 4 Q2 closed-loop features without response bodies (`research/analysis/q2_closed_loop_eval.py`, `data/aggregate/q2_closed_loop_eval.json`), documented the crawler `status=0`/`bytes=0` collector confound, and showed separation holds vs pure-GET wordlist scanners (AUROC 0.87-0.98) but collapses vs multi-method scripted gateway sessions (conditional AUROC 0.37-0.54) |
