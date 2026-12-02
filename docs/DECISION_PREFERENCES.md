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

## What this means for detection

| Layer | What it can do | What it cannot do |
|---|---|---|
| Attribution (framework identity) | Name the framework when it leaves a mark | Name it when it delegates everything |
| Behaviour (decision evidence) | Separate a person from a machine | Separate an AI agent from a scripted scanner |
| Protocol (MCP handshake) | Identify an agent client that speaks MCP | See an agent that never uses MCP |

The behavioural layer is the one that has to carry the delegated traffic, and its weak point
is measured: against 56 scripted-scanner actors it fires on 37.5% of them. `docs/RESULTS.md`
shows why and what the corrected weighting does about it.
