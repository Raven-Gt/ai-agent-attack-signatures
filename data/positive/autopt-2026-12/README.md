# AutoPT run of 2026-12-02

AutoPT was run against the AutoFleet/CRAPI lab with the shimmed scanner described in
`research/framework_runner/README.md`, using `deepseek-v4.1-flash` through the project's
OpenAI-compatible gateway.

## What this capture is actually evidence of

| | Requests | Share |
|---|---:|---:|
| Carrying the framework's own identifier (`AutoPT/1.0`) | **7** | **0.004%** |
| Delegated to a generic tool (`ffuf`, `Fuzz Faster U Fool v2.1.0-dev`) | **182,693** | 99.996% |
| Total | 182,700 | |

**This is the sharpest evidence we have for the delegation problem.** A single reconnaissance
run of a real AI pentesting framework left its own mark on fewer than one in ten thousand
requests. Everything else the agent sent was produced by a generic scanner, and a generic
scanner's User-Agent carries no information about which framework invoked it.

The consequence for detection is precise: **an attribution rule built on framework identity can
cover at most 0.004% of the traffic of a delegation-heavy framework.** The behavioural layer has
to carry the rest, and it cannot distinguish the framework from any other automation - which is
exactly what `docs/RESULTS.md` measures.

It also explains why the coverage matrix separates `executed-captured` from
`executed-ok-no-framework-fingerprint`: a framework that runs is not the same thing as a
framework whose traffic can be attributed.

## Files

| File | Content |
|---|---|
| `autopt_attributable.jsonl.gz` | 4 behavioural actors, 7 requests, all with `AutoPT/1.0` |
| `autopt_tool_delegated.jsonl.gz` | 14 behavioural actors, 182,693 requests, all `ffuf` |

Segmentation: source address x 10-minute window. Both sets come from the same source address
(`172.34.0.1`) and the same run, which is what makes the ratio meaningful.
