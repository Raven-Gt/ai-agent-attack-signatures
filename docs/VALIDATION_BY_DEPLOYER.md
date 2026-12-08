# Deployment validations

> Every deployment of this rule set should measure its own false-positive rate before
> shipping. This page is the public record of who has done that, and what they found.
>
> **Add a row.** Run the scanner over your own traffic, then open a pull request against
> this file, or open a discussion in the *Deployment validations* category and tag a
> maintainer. We will move it into this table and credit you.

## Why the measurement needs no labels

Tier-1 rules are framework-exclusive by construction: on traffic that contains no AI
pentesting agent, every tier-1 hit is a false positive. The behavioural detector is the
same case - on a production access log, every actor it flags is a false positive. So
both layers can be measured on benign traffic alone, which is exactly the traffic a
deployment already has.

## How to produce a row

~~~bash
python -m research.validation.scan_local_traffic --input /var/log/nginx/access.log
~~~

The report is about one kilobyte and contains counts, rule identifiers and score
statistics. It contains no source address, no path, no header and no body, so it can be
posted as it is.

## The table

| Validator | Environment | Traffic | Rules evaluated | Signature layer | Behavioural layer | Date |
|---|---|---|---:|---|---|---|
| this repository (lab) | own scanner capture, nginx format | 786 requests | 36 / 66 | 0 hits | 1 of 3 actors flagged | 2026-12-03 |

> The row above is our own lab capture, shipped in `data/samples/`. It is included
> because the result is the one we would like others to reproduce: the signature layer
> stays silent on tool traffic, and the behavioural layer does not. That second column is
> the whole reason the behavioural detector is not in the recommended deployment set.

## What we ask for

Please include:

- the environment (production, staging, honeypot, lab) and the log format,
- the number of requests and the number of source addresses,
- how many of the tier-1 rules could be evaluated from the fields the log carries,
- the signature-layer and behavioural-layer results, with the tool output,
- anything that surprised you, especially a rule that fired.

## What we do with it

- The result is credited by name, in this file, in the release notes and in the documentation.
- A deployment that finds a rule misfiring gets that rule fixed and the finding recorded
  in the rule's revision history.
- A deployment that finds the behavioural layer unusable in their environment is telling
  us something the laboratory cannot: our negative set has never contained a crawler
  cluster, and the crawlers are the largest source of false positives in the wild.
