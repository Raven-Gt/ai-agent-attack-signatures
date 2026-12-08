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

**What we measured.** Nothing yet, and that is the point: the collectors record request
bodies but not response bodies, so every one of these features is currently
unmeasurable. The candidate features are:

| Feature | Meaning |
|---|---|
| `f_seq_response_dependence` | does parameter value i appear in response body i-1 |
| `f_seq_stop_on_success` | does the actor stop drilling after a 2xx |
| `f_seq_adaptive_shape_change` | after consecutive failures, does the request shape change and not only the path |
| `f_seq_branch_entropy` | parameter diversity against response diversity on one endpoint |

**What we do not know.** Whether any of them separates an agent from a good dictionary
script. The features that separate an agent from a script today are all features of
adaptivity, and a good wordlist script has those too.

**Who can help.** Anyone whose collector keeps response bodies.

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

**What we measured.** A script that tests this exists but has not yet been run over the
full capture set. The captures already carry response time and response size, so this
needs no new collection.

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

**What we measured.** On tool-driven scanner actors the behavioural detector flags 66.67
percent. On real attackers it flags 2.72 percent. On nine and a half million public
requests it flags 1.47 percent, and every one of those was a crawler cluster - a
population our negative set never contained.

**What we do not know.** What the rate is in an environment that has crawlers and no
scanners, which is most of the internet.

**Who can help.** Deployments that measure it and tell us the number.

## Contributions

| Question | Contributor | What they did |
|---|---|---|
| - | - | - |
