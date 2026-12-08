# Hunting queries for the behavioural layer

> The signature layer answers *which framework sent this request*.  It is precise, it has
> no false positives, and it fires for 10 of the 65 frameworks we audited.  For the other
> 55 the attack is delegated to curl, ffuf or sqlmap, and from the target's side that
> traffic is identical to a person running the same tool.
>
> The behavioural layer is what actually detects.  Its signal is a statistic over an
> actor's requests inside a time window, which is exactly what a security data platform
> already computes.  These files are that measurement, written in the query language of
> the platform you already run.

## What we measured, and what we found

Every query here was run against the published corpora before it was published here.
The harness is `research/analysis/hunting_query_eval.py` and its output is
`data/aggregate/hunting_query_validation.json`.

| Population | Actors | Retry after failure | Deep and broad | Authentication share |
|---|---:|---:|---:|---:|
| **AI agent captures** | 44 | **13 (30%)** | **10 (23%)** | 2 (5%) |
| **Tool scanner** | 32 | 1 (3%) | 1 (3%) | 0 (0%) |
| **Crawler** | 18 | **0 (0%)** | **0 (0%)** | 2 (11%) |
| **Real attacker** | 1336 | not evaluated | not evaluated | 0 (0%) |

The crawler row is the one that matters.  Crawlers are the largest false positive
source in the wild: when the behavioural detector was run over nine and a half million
public requests, every actor it flagged was a crawler cluster, and our negative set had
never contained one.  We published the crawler captures in
`data/negative/crawlers/` so that this row can be recomputed.

The real attacker row could not be evaluated for the first two preferences because the
raw honeypot HTTP stream is not published; the authentication preference was evaluated
from the per actor feature vectors that ship with the dataset.  Only 18 of the 1336
honeypot actors send fifty requests to one address inside a window, so the query has
almost nothing to select from.

### The first version of the shape query was wrong

The original shape query selected actors that were **narrow and deep**, on the reading
that an agent touches few targets.  Measured against the corpora, that reading was
backwards: **narrow and deep is the crawler signature.**

| Population | Median mean depth | Median distinct paths | Median distinct paths, p90 |
|---|---:|---:|---:|
| AI agent | 3.32 | 80 | 10,860 |
| Tool scanner | 2.00 | 1,819 | 1,823 |
| Crawler | 3.23 | **5** | 60 |

The three populations occupy three different regions:

- an **agent** is deep and broad, because it follows an interface and keeps discovering
  paths on it,
- a **word list scanner** is broad and shallow, because it sprays a list at the top
  level,
- a **crawler** is deep and narrow, because it probes a handful of deep version paths
  and touches almost nothing else.

The query was corrected to *deep and broad*, and it went from selecting 13 of 18
crawlers to selecting none.

### The authentication preference is a triage signal, not a detector

On its own it selects more crawlers than agents, because whether an agent touches an
authentication endpoint depends on the task it was given rather than on the agent.  It is
published because it is cheap and it is one of the few preferences that separates an
agent from a person, but it is not the query to page on.

## Why these are not Sigma rules

Sigma matches one event at a time.  Every preference here needs more than one event from
the same actor:

| Preference | Needs |
|---|---|
| The same endpoint retried after a failure | request N joined to request N+1 |
| The share of requests on authentication endpoints | aggregation per actor |
| The number of distinct paths an actor touches | aggregation per actor |
| The rate of switching endpoints after a failure | counting state transitions |

Only the first preference needs an ordered stream, which is why it is written for
Splunk and pointed at the repository pipeline for the other platforms: the Splunk and
Elasticsearch query languages have no window function that compares a request with the
request before it.

## What each preference needs in the logs

| Preference | Log source | Notes |
|---|---|---|
| Retry the same endpoint after a failure | HTTP access log | The strongest single discriminator we measured: 19.5 percent of agent requests against 0.34 percent of a dictionary scanner |
| Deep and broad | HTTP access log | Corrected from the first version, see above |
| Authentication share | HTTP access log | A triage signal on its own |
| The shared inference endpoint | DNS, proxy or flow log | Needs egress.  See below |

**The inference endpoint needs egress.**  The agent has to call a model, and that call
leaves the host.  In our own collection the five AI scenarios all connected to the same
external host on port 15044 over a long lived TLS connection, every 60 to 78 seconds,
carrying 7 to 71 kilobytes: that is the inference endpoint.  A user agent says *who I
am*; the inference call says *what I want*, and the second is much harder to avoid.

We publish the coarse form of this preference because the captures we ship are the
target side of an attack and contain no inference call at all.  We cannot report a
selection rate for it, and we would rather say that than publish a number we cannot
recompute.

## Files

| File | Platform | Preference |
|---|---|---|
| `splunk/retry_same_endpoint_after_failure.spl` | Splunk | Retry the same endpoint after a failure |
| `splunk/deep_and_broad.spl` | Splunk | Deep and broad |
| `splunk/auth_endpoint_share.spl` | Splunk | Authentication share |
| `elastic/deep_and_broad.esql` | Elasticsearch | Deep and broad |
| `elastic/auth_endpoint_share.esql` | Elasticsearch | Authentication share |
| `sentinel/deep_and_broad.kql` | Microsoft Sentinel | Deep and broad |
| `sentinel/auth_endpoint_share.kql` | Microsoft Sentinel | Authentication share |
| `egress/shared_inference_endpoint.esql` | Elasticsearch | The shared inference endpoint |
| `egress/shared_inference_endpoint.kql` | Microsoft Sentinel | The shared inference endpoint |

## Tuning

The thresholds in the files are the values we measured against our own captures, on 44
agent actors.  **That is a small sample and the thresholds are a hypothesis about the
world, not a fact about it.**  We publish them because a starting point is worth more
than nothing, not because we believe them.

Before you page on any of these, run them over a period you already know is benign and
look at what they select.  A rule that selects a thousand benign actors is telling you
about your environment, not about the attackers, and that is the most useful thing it
can tell you at this stage.
