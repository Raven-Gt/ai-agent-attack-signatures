# X / Twitter draft

**Post 1 (main)**

We audited 65 AI pentest frameworks and extracted 610 traffic signatures.

Only 10 of the 65 are actually attributable on the target side. The other 55 shell out to
sqlmap/ffuf/nuclei, so the target sees the tool, not the agent.

The 272 strong signatures matched 0 rules across 9.9M real requests and 142,705 real WAF
attack transactions.

Signatures, datasets, detector and paper:
https://github.com/Raven-Gt/ai-agent-attack-signatures

#infosec #AI #LLM #threatdetection #pentest

---

**Post 2 (the surprising finding)**

The interesting number isn't 618 rules. It's that we could only validate 10 of 65 frameworks
end-to-end.

If your AI pentest agent calls sqlmap, you are not distinguishable from a human running
sqlmap. Measured: 66.67% false positives on scanner traffic, and raising the threshold does
not help.

Defence has to come from egress correlation, not from the target side.

---

**Post 3 (the ask)**

If you maintain one of the 65 frameworks we audited - we listed exactly which signatures we
extracted from yours, with source file and line:

https://github.com/Raven-Gt/ai-agent-attack-signatures/issues/1

There's a one-step path to withdraw a signature if you'd rather we didn't publish it.
