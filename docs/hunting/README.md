# Hunting queries for the behavioural layer

> The signature layer answers *which framework sent this request*.  It is precise, it has
> no false positives, and it fires for 10 of the 65 frameworks we audited.  For the other
> 55 the attack is delegated to curl, ffuf or sqlmap, and from the target's side that
> traffic is identical to a person running the same tool.
>
> The behavioural layer is what actually detects.  Its signal is a statistic over an
> actor's requests inside a time window, which is exactly what a SIEM already computes.
> These files are that measurement, written in the query language of the platform you
> already run.
>
> **They are drafts.**  Every query here has to be validated against your own traffic
> before you trust it, and the thresholds are the numbers we measured in our laboratory,
> not numbers that are true in your environment.  Start by running them and reading the
> output, not by paging on it.

## Why these are not Sigma rules

Sigma matches one event at a time.  Every preference below needs more than one event
from the same actor, so none of them can be written as a Sigma rule:

| Preference | Needs |
|---|---|
| The same endpoint retried after a failure | request N joined to request N+1 |
| The share of requests on authentication endpoints | aggregation per actor |
| The number of distinct targets an actor touches | aggregation per actor |
| The rate of switching endpoints after a failure | counting state transitions |

## What each preference needs in the logs

| Preference | Log source | Notes |
|---|---|---|
| Retry the same endpoint after a failure | HTTP access log | The strongest single discriminator we measured: 19.5 percent of agent requests against 0.34 percent of a dictionary scanner |
| Mean request path depth | HTTP access log | 4.03 for an agent against 1.00 for a scanner and 1.13 for a person |
| Share of requests on authentication endpoints | HTTP access log | 14.9 percent for an agent against 0.0 percent for a person |
| Distinct targets touched per actor | Proxy or flow log | 3 for an agent against 4,548 for a scanner |
| The inference endpoint the agent talks to | DNS, proxy or flow log | Needs egress.  See below |
| MCP initialize handshake | Protocol log, not HTTP | The capability handshake is the first step of every MCP client |
| Command interval and pipe use | Shell or EDR log | Median 69 seconds for a person against 0.004 seconds for an agent |

**The last three need logs that an inbound HTTP sensor does not have.**  The agent has to
call a model, and that call leaves the host.  In our own collection the five AI
scenarios all connected to the same external host on port 15044 over a long lived TLS
connection, every 60 to 78 seconds, carrying 7 to 71 kilobytes: that is the inference
endpoint, and it is a stronger signal than any user agent, because a user agent says
*who I am* while the inference call says *what I want*.

If you only have inbound web logs, the first three rows are what you can act on.

## Files

| File | Platform | Preference |
|---|---|---|
| `splunk/retry_same_endpoint_after_failure.spl` | Splunk | The same endpoint retried after a failure |
| `splunk/actor_aggregate_profile.spl` | Splunk | Path depth, authentication share and distinct paths per actor |
| `elastic/actor_aggregate_profile.esql` | Elasticsearch | Path depth, authentication share and distinct paths per actor |
| `sentinel/actor_aggregate_profile.kql` | Microsoft Sentinel | Path depth, authentication share and distinct paths per actor |

**Why the consecutive form is only written for Splunk.**  Comparing a request with the
request before it from the same actor needs a stream of events in order, which Splunk
expresses with `streamstats`.  The Elasticsearch and Sentinel query languages have no
window function for that, so those files carry the aggregate form of the preference and
point at the repository pipeline for the consecutive one.  The pipeline is the honest
answer for a stack that is not Splunk, and it is the same code the paper evaluates.

## Tuning

The thresholds in the files are the values we measured against our own captures.  They
are a starting point, not a default to ship.

Before you page on any of these, run them over a week of traffic you already know is
benign and look at what they select.  A rule that selects a thousand benign actors is
telling you about your environment, not about the attackers, and that is the most
useful thing it can tell you at this stage.
