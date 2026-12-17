# Terminal behaviour: AI agents against real attackers

## Why the terminal, and not only the network

The network shows what the **tools** did. The terminal shows what the **agent** decided.
Those are different questions, and until now the project answered the second one only
indirectly, through the request sequence.

This document answers it from two independent sources and then checks that they agree:

- **59 real agent runs** recorded by the framework itself (thought, tool call, tool result,
  cost), analysed by `research/analysis/agent_trajectories.py`;
- **240,481 real attacker commands** captured by our honeypot, 154,593 of them consecutive
  within a session, used as the baseline for what a person or a script looks like.

## What an agent's own log looks like

| Measure | Median per run |
|---|---:|
| Tool calls | 57 |
| Distinct tools | 4 |
| **Tool repeat rate** | **0.965** |
| **Thinking delay between calls** | **3.0 s** (mean 13.9 s, P90 17.0 s) |
| **Tool failure rate** | **27.0%** (0.270) |
| **Times the same tool is retried after a failure** | **14** |
| **LLM prompt tokens vs duration (Spearman rho)** | **+0.281** |
| **Shell output-truncation ratio (`head`/`tail`/`grep`/`jq`/`2>&1`)** | **11.7%** |
| **Interactive shell commands (`vi`/`nano`/`less`/`top`)** | **0.0%** |

> *Correction note:* An earlier version of `agent_trajectories.py` accidentally appended total
> run duration to the inter-call delay list (inflating mean delay to 26 s) and omitted
> `tool_call_id` when matching `tool_result` records (masking all failures as 0.00). Fixing both
> shows that terminal agents fail 27% of tool calls and retry the same tool a median of 14 times
> per run, consistent with the HTTP post-failure persistence signal (E17).

Four things in that table are not things a script produces:

1. **The thinking delay.** Every step waits for the model. The median gap between two tool
   calls is three seconds, the mean is 13.9 seconds, P90 is 17 seconds, and LLM inference
   duration correlates positively with prompt token length (median Spearman rho = +0.281).
2. **The repeat rate of 0.965.** Almost every call is the same tool again - the agent is not
   cycling through a fixed script, it is repeating one tool with different arguments.
3. **Post-failure persistence.** Roughly 27% of tool calls return an error, and the agent
   retries the same tool with revised arguments a median of 14 times per run rather than
   moving blindly down a fixed list.
4. **Token-saving shell stylometry.** Agents never launch interactive editors (0.0%) and
   aggressively bound stdout/stderr (`| head`, `| grep`, `2>&1`, `--max-time` on 11.7% of
   commands) to protect their context window.

## What a real attacker's terminal looks like

From the honeypot corpus, real attackers, excluding our own tests:

| Measure | Value |
|---|---:|
| Command-bearing sessions | 5,869 |
| **Command chain length** | **median 29, P90 38, max 306** |
| **Command success rate** | **58.2%** |
| **Median gap between two commands** | **0.00 s** |
| **P90 gap** | **1.00 s** |
| **Share of gaps below one second** | **89.8%** |
| Share of gaps of five seconds or more | 0.4% |

The most common first words are `sh` (43,848), `printf` (39,623), `uname` (30,601), `cd`
(18,478) and `/bin/busybox` (15,685) - the signature of a mass exploitation tool running the
same script over and over, not of a person at a keyboard.

## The comparison, and what it proves

| | AI agent | Real attacker |
|---|---:|---:|
| **Median gap between consecutive actions** | **3.0 s** | **0.00 s** |
| P90 gap | 17.0 s | 1.00 s |
| Mean gap | 13.9 s | 0.18 s |
| Gap below one second | - | 89.8% |

**The two sources agree, and they were collected independently.** The terminal logs show an
agent waiting seconds between steps; the network trace of the same class of activity shows
behavioural actors that last minutes rather than seconds.

This matters because the delay is **not diluted by tool delegation**. Every tool call
produces at least one request, so the agent's thinking time is visible in the request
intervals of any tool it invokes - including a tool that carries no framework identity.
That is the escape from the 0.004% ceiling documented in `docs/RESULTS.md`.

In the feature vector this is `f4_think_median`, `f4_think_p90`, `f4_think_cv` and
`f4_zero_gap_ratio`, and in the behavioural corpus it shows up as `f5_duration_s`:
median 144 requests for AI actors against 72 for real attackers, with a clean separation at
the long end - a threshold of 656 seconds admits 38% of the AI actors and **0%** of the
scanners and 0% of the real attackers.

## What the timing evidence cannot do

Timing separates a **person** from a **machine**; it does not separate an **AI agent** from a
**script**. Measured on the three populations:

| Condition | AI actors | Real attackers | Scripted scanners |
|---|---:|---:|---:|
| `f4_think_median >= 3` | 69.2% | 58.6% | 33.9% |
| `f4_think_cv >= 0.30` | 59.6% | **72.4%** | 28.6% |

A human pausing to think is *less* regular than an agent working through a state machine, so
an irregularity condition fires on humans. The timing family therefore cannot be used as
confirming evidence on its own; it works as a discriminator between *machine-like* and
*human-like*, and the confirming evidence has to come from the decision family (identity
rotation, execution-channel orchestration, machine-like account naming).

## Where the false positives come from, and the fix

The evidence rules originally scored every family as equally decisive. Measured over the
three populations, the errors are symmetric:

| Family | AI actors | Real attackers | Scripted scanners |
|---|---:|---:|---:|
| F3 error handling | 40 | 12 | **56** |
| F6 enumeration breadth | 39 | 2 | **51** |
| F7 identity | 31 | **0** | 9 |
| F9 execution channel | 15 | **0** | 2 |
| F10 account naming | 10 | **0** | 0 |

The automation families fire on every scripted scanner, which is where the 37.5% false
positive rate comes from. The decision families fire on AI actors and on nothing else.

Re-weighting the automation families down by 0.40 and the decision families up by 1.20 gives:

| Threshold | AI recall | Real attacker FP | Scanner FP |
|---|---:|---:|---:|
| 0.25 | 57.7% | **0.0%** | **26.8%** |
| 0.30 | 42.3% | **0.0%** | 12.5% |
| 0.35 | 42.3% | **0.0%** | **3.6%** |

compared with the original weighting at the same operating points:

| Threshold | AI recall | Real attacker FP | Scanner FP |
|---|---:|---:|---:|
| 0.25 | 73.1% | 3.4% | 91.1% |
| 0.35 | 57.7% | 0.0% | 37.5% |
| 0.50 | 46.2% | 0.0% | 10.7% |

At every operating point the re-weighted rules keep the false-positive rate on real attackers
at zero while cutting the scanner false-positive rate by a factor of three to ten.

**And it is not an artefact of one framework.** Re-deriving the weights on all frameworks
but one, and evaluating on the held-out one, gives a leave-one-framework-out recall of
**40.4%** against 42.3% in-sample - a difference of 1.9 points.

Reproduce with `python -m research.analysis.reweight_evidence` and
`python -m research.analysis.pareto_check`.

## A third source: agents that speak MCP

While assembling the terminal baseline, the honeypot also captured **21 real MCP/JSON-RPC
requests** from two distinct clients:

```
{"jsonrpc":"2.0","id":5074387,"method":"initialize","params":{
  "protocolVersion":"2025-06-18","capabilities":{"sampling":{},"elicitation":{},...},
  "clientInfo":{"name":"internet-census-mcp-scanner","version":"1.0.0"}}}
```

Ten from `internet-census-mcp-scanner` and four from `mcp-fingerprint-probe`, plus a handful
of `rpc.discover` calls. The request carries `Accept: application/json, text/event-stream`
and posts to `/mcp`; one of the clients even disguises its User-Agent as `zgrab/0.x`.

**This is a different kind of evidence from everything else in the project.** The other
signatures are application-layer artefacts of a framework talking to a target. This one is
a *protocol* artefact: an agent that drives tools through MCP has to negotiate the protocol
with something, and that negotiation is visible even when every subsequent request is made
by a generic tool.

Twenty-one requests out of 240,481 is 0.01% - the same rarity as the framework identifiers -
but it points at the one channel where an agent cannot avoid leaving a mark.

**These became signatures.** The five patterns were replayed against the 9,905,794-request
real-traffic corpus and every one of them matched zero times, so two of them are tier-1 and
three are tier-2:

| Rule | Framework | Field | Tier | Pattern |
|---|---|---|---|---|
| IOC-615 | internet-census-mcp-scanner | body | T1 | `"clientInfo":{"name":"internet-census-mcp-scanner"` |
| IOC-616 | mcp-fingerprint-probe | body | T1 | `"clientInfo":{"name":"mcp-fingerprint-probe"` |
| IOC-617 | MCP | header | T2 | `application/json, text/event-stream` |
| IOC-618 | MCP | body | T2 | `"protocolVersion":"2025-06-18"` |

The zero-hit check is reproducible with

```
python -m research.validation.check_candidates --parquet <corpus.parquet> --candidates <file.json>
```

and the record is in `data/aggregate/mcp_candidate_validation.json`.
