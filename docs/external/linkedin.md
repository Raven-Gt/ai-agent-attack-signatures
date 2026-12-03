# LinkedIn draft

**We audited 65 AI penetration-testing agent frameworks. 10 of them can be identified on the
target side. The other 55 cannot - and that finding matters more than the 618 signatures we
shipped.**

Three weeks of work, published in full:

- 610 traffic signatures extracted from framework source, each with its upstream file and line
- Validated against 9,905,794 real internet requests (80,987 source addresses) and 142,705
  real WAF attack transactions - the strong subset matched zero rules in both
- An actor-level behavioural detector: 86.7% segment recall over 15 live agent captures from
  12 frameworks, 2.72% false-positive rate on 1,582 real attacker actors
- A paper, the datasets and the full evaluation code, with CI asserting every number

The result that changed our design: an AI agent that delegates to sqlmap, ffuf or nuclei is
indistinguishable from a human running the same tool. On six scanner actors the
false-positive rate was 66.67%, and no threshold setting fixed it.

The features that separate an agent from a script are features of adaptivity - and a good
enumeration script shows the same ones. When the agent is not adaptive, the traffic carries no
information that identifies it, so the only reliable signal is its outbound traffic to an LLM
gateway. That requires egress logs, not a passive sensor.

We are asking maintainers of the 65 frameworks to confirm, correct, or withdraw the
signatures we extracted from their code.

https://github.com/Raven-Gt/ai-agent-attack-signatures
