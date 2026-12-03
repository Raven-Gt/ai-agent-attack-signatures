# Title options (pick one, do NOT add 'Show HN')

1. I audited 65 AI pentest frameworks. Only 10 leave a trace on the target side.
2. 65 AI pentest frameworks audited - 55 of them are indistinguishable from a human running curl
3. We built 618 signatures for AI pentest agents and found that most frameworks don't emit any

---

# r/netsec draft

**TL;DR** - We audited the source of 65 AI penetration-testing agent frameworks and extracted
610 traffic signatures that could be deployed to identify them. After validating the strong
subset against 9.9M real internet requests and 142,705 real WAF attack transactions, only
**10 of the 65 frameworks turn out to be attributable on the target side**.

The short version: most of these agents do not speak HTTP themselves. They orchestrate
sqlmap / ffuf / nuclei / curl through a shell, so from the target's point of view the traffic
is indistinguishable from a human running the same tool. A signature catalogue built the
obvious way would mostly encode strings that never reach a victim.

What we shipped:

- 618 signatures, tiered by attributability (66 strong, 342 generic attack semantics, 210
  generic tooling). Every rule records the upstream file and line it came from.
- The strong subset matched **zero** rules across 9.9M public requests (80,987 source
  addresses) and 142,705 real WAF attack transactions. On the same corpus exactly one source
  address matched two or more rules.
- An actor-level behavioural detector (decision unit = one source address within a time
  window, not the single request): 86.7% segment recall over 15 live agent captures covering
  12 frameworks, 2.72% false-positive rate on 1,582 real attacker actors.

The part we think is worth arguing about:

We also measured where this **cannot** work. An agent that delegates to sqlmap/ffuf/nuclei is
not distinguishable from a human running the same tool - on six scanner actors the
false-positive rate was 66.67%, and raising the threshold did not help at all. The features
that separate an agent from a script are features of *adaptivity* (switching endpoint family
after an error, revisiting after a success, rotating identities), and a good enumeration
script does the same things when you feed it a wordlist.

Three independent pieces of evidence for that boundary, including one framework that
degraded into dictionary enumeration under a low-intensity configuration and was correctly
classified as non-agent by our reverse-evidence rule.

Practical consequence: passive HTTP inspection alone is not enough. The reliable attribution
signal for an AI agent is its outbound traffic to an LLM gateway - which needs egress logs.

Everything is released: signatures, the captured datasets, the detection algorithm, and the
paper. https://github.com/Raven-Gt/ai-agent-attack-signatures

We'd especially like to hear from maintainers of the frameworks in the audit - we listed
exactly which signatures we extracted from each one, with source lines, and there's a
one-step path to withdraw a signature if you'd rather we didn't publish it.
