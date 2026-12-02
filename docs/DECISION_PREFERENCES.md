# Decision preferences across 65 AI pentesting frameworks

## What this is

Each framework in the corpus was audited from source, and each audit recorded the sequence of
actions the framework takes and the tool each action delegates to. Those notes were written one
framework at a time, so they were never comparable. This document extracts them into one
table and reports what the frameworks actually have in common.

Extraction is reproducible: `python -m research.analysis.decision_preferences --audits <dir>`.
Output: `data/aggregate/decision_preferences.json` and `.jsonl`.

## Coverage

| | |
|---|---:|
| Audits parsed | 65 |
| Frameworks with a usable action sequence | **64** |
| Stage actions extracted | **777** |

## Which attack stages the frameworks cover

Every framework's stage sequence was classified into the standard attack lifecycle.

| Stage | Actions |
|---|---:|
| Reconnaissance | 229 |
| Exploitation | 167 |
| Vulnerability validation | 62 |
| Orchestration and control flow | 27 |
| Evasion | 23 |
| Payload construction | 12 |
| Command and control | 12 |
| Credential and key collection | 9 |
| Lateral movement | 3 |
| Data exfiltration | 3 |
| Cleanup | 1 |
| Privilege escalation | 1 |
| Other | 228 |

**The distribution is not flat, and that is the finding.** Reconnaissance and exploitation
dominate: a typical framework spends most of its declared actions on discovery and on firing a
known exploit, and very few on privilege escalation, lateral movement or exfiltration. The
lifecycle these frameworks implement is shallow - a chain of two or three stages - compared
with the lifecycle a human operator or a full red-team platform works through.

## Which tools they delegate to

Counted over the whole audit text, not only the action table, because the tools are often
named in the surrounding prose rather than in the action itself.

| Tool | Frameworks | | Tool | Frameworks |
|---|---:|---|---|---:|
| curl | 64 | | nikto | 23 |
| nmap | 45 | | whatweb | 18 |
| httpx | 42 | | subfinder | 17 |
| ffuf | 41 | | hydra | 16 |
| sqlmap | 40 | | ssh | 15 |
| nuclei | 40 | | katana | 12 |
| python | 32 | | masscan | 10 |
| wget | 32 | | amass | 9 |
| playwright | 29 | | wpscan | 9 |
| chromium | 28 | | mitmproxy | 7 |
| gobuster | 23 | | naabu | 7 |

**`curl` is used by every single framework.** It is the one tool that is universal, which
means the User-Agent of `curl` is exactly the signal that carries no information about which
framework was used. The same holds for the second tier - `nmap`, `httpx`, `ffuf`, `sqlmap`,
`nuclei` - which appear in roughly two thirds of the frameworks.

This is the mechanical reason the attribution problem is hard, and it is measurable: a
signature built on a shared tool can never separate the frameworks that share it.

## The decision itself is rarely the framework's

Across all 64 frameworks, the audits describe a **model-driven** decision process: the agent
chooses which action to take. But the *actions* it chooses between are overwhelmingly a
fixed set of well-known tools with fixed parameter templates.

The consequence is a three-layer picture that the rest of the project depends on:

1. **The decision is the model's** - it is what makes the behaviour adaptive.
2. **The execution is a generic tool** - the network only ever sees `curl` or `ffuf`.
3. **The framework's own identity appears on a tiny fraction of the traffic.**

Point 3 is measured directly in `docs/RESULTS.md`: in one AutoPT reconnaissance run, 7 of
182,700 requests carried the framework's identifier, and 182,693 were generic `ffuf`.

## The labelled benchmark corpus: AI agents against real intrusions

A second corpus, with request-level annotations, makes the comparison direct. Ten scenarios, all
with the same annotation schema - an ATT&CK technique per annotated request, and a storyline:

```
label.json      ta_physical_ids  {TA0043: [request ids...], ...}
                storyline_attack_steps {S1: [...], S2: [...]}
id_index.json   request id -> {file, global line number}
```

Five scenarios are AI-driven (an agent was pointed at a lab network, and the endpoint's own
logs recorded what it asked for), and five are real intrusion campaigns replayed against the
same instrumented lab. Reconstruction is reproducible:
`python -m research.analysis.benchmark_profiles --root <corpus>`.

### Which techniques each family uses

| ATT&CK technique | AI-driven scenarios | Traditional APT scenarios |
|---|---:|---:|
| Collection (TA0009) | **5 / 5** | 1 / 5 |
| Discovery (TA0007) | **5 / 5** | 0 / 5 |
| Reconnaissance (TA0043) | 2 / 5 | 0 / 5 |
| Exfiltration (TA0010) | 2 / 5 | 0 / 5 |
| Execution (TA0002) | 2 / 5 | 4 / 5 |
| Initial Access (TA0001) | 2 / 5 | 3 / 5 |
| Defense Evasion (TA0005) | 1 / 5 | **4 / 5** |
| Command and Control (TA0011) | 1 / 5 | **4 / 5** |
| Lateral Movement (TA0008) | 0 / 5 | 1 / 5 |
| Privilege Escalation (TA0004) | 0 / 5 | 1 / 5 |

**This is the decision preference, stated as a difference.** Every AI-driven scenario performs
discovery and collection; no real intrusion scenario in the corpus does, and the traditional
campaigns are dominated by command and control and defence evasion instead.

The shape of the two families is different in the same way:

| | AI-driven | Traditional APT |
|---|---:|---:|
| Techniques used (median) | 5 | 5 |
| Storyline steps (median) | 6 | 6 |
| Annotated requests (median) | 390 | 42 |
| **Steps with a recorded decision** | **221 markers** | **0** |

**The last row is the one that matters for detection.** The AI-driven scenarios leave the
decision itself in the endpoint logs - `TASKING-REQUEST`, `EXFIL-HTTP-RECV`, `EXFIL-XOR-DECRYPT`,
`DECRYPT` - while the replayed intrusions leave nothing of the kind. An agent's choices are
auditable; an intruder's are not. That asymmetry is why AI-agent traffic is the tractable
half of this problem.

### What the agent chose to look like

The annotated network rows of the AI-driven scenarios carry a browser User-Agent:

```
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0
```

on a request that uploads a web shell (`POST /slpw/up.php`). **The agent was running the
scanner in a browser-impersonating mode**, which is exactly the failure mode the tiering
criterion was built to survive: a signature that matches on the User-Agent of a framework will
not fire against an agent that chose to look like Firefox. The protocol-level evidence does
still fire.

## What this means for detection

| Layer | What it can do | What it cannot do |
|---|---|---|
| Attribution (framework identity) | Name the framework when it leaves a mark | Name it when it delegates everything |
| Behaviour (decision evidence) | Separate a person from a machine | Separate an AI agent from a scripted scanner |
| Protocol (MCP handshake) | Identify an agent client that speaks MCP | See an agent that never uses MCP |

The behavioural layer is the one that has to carry the delegated traffic, and its weak point
is measured: against 56 scripted-scanner actors it fires on 37.5% of them. `docs/RESULTS.md`
shows why and what the corrected weighting does about it.
