# Contributing

Thanks for helping keep this usable.

**Nobody needs to write code to contribute.** The four most valuable corrections this
repository has received were one sentence each: a maintainer saying a rule does not match
their framework, or that a rule is really a generic attack string. If you tell us a rule
is wrong we will check it, and we will either fix it or explain why you are right - and we
thank you either way.

The ladder, smallest first:

| | Contribution | What you need | Where |
|---|---|---|---|
| 1 | Measure the rules against your own traffic | one command | issue #2 |
| 2 | Report a signature that no longer matches | the `stale-signature` template | issue #1 |
| 3 | Question a tier assignment | the `research-idea` template | issue #3 |
| 4 | Add your own framework's signature | a pull request | issue #4 |
| 5 | Benchmark your detector on our published corpus | the corpus and the scripts | issue #3 |

## 0. Measure the rules against your own traffic

Our headline claim - zero false positives on 9,905,794 real requests - was measured on
*our* traffic. You have traffic we do not have, and the claim is only worth something if it
survives in somebody else's environment.

```bash
python -m research.validation.scan_local_traffic --input /var/log/nginx/access.log
```

It accepts an nginx or Apache access log, JSON lines (the Elastic Common Schema shape
works), a CSV with a column mapping, a Zeek http log or a Suricata EVE JSON log, and the
`access.jsonl` format the captures in this repository use. The format is detected
automatically.

There is nothing to label and nothing to annotate. Tier-1 rules are framework-exclusive by
construction, so on traffic that contains no AI pentesting agent every hit is a false
positive, and a production access log contains no AI pentesting agent.

The report is about a kilobyte and contains counts, rule identifiers and score statistics.
It contains no source address, no path, no header and no body, so it can be posted as it is.
It also states how many of the 66 tier-1 rules your log format could actually evaluate,
because a bound over rules that were never tested is a bound nobody can defend.

Post the output in issue #2, or open a pull request against
[`docs/VALIDATION_BY_DEPLOYER.md`](docs/VALIDATION_BY_DEPLOYER.md). Either way we add a row
and credit you by name, in the release notes and in the documentation.

## 1. Submit your framework's own signatures

If you maintain an AI pentest framework, you know your markers better than a static
audit does. We audit by downloading repositories and reading source; that takes days per
refresh, and one UA change invalidates a rule.

Open an issue with the `new-framework-signature` template, or send a pull request that
adds a rule to `signatures/rules.json`. A usable rule needs:

| Field | Requirement |
|---|---|
| `framework` | The framework name |
| `field` | `user_agent` / `header` / `uri` / `body` / `oast_dns` / `other` |
| `pattern` | The literal or pattern as it appears **in the request**, not in the source |
| `source` | `path/to/file.py:123` in the upstream repository |
| `scope` | `target` for anything the target can observe |
| `stability` | How many upstream repositories share it (`1/1` means exclusive) |

Rules are validated in CI: the pattern must compile as a regex, must be free of `\s`
(Lucene/KQL incompatible), must not match a synthetic benign browser request, and must
not match anything in the public-traffic scan fixture.

**You may also ask us to remove a signature for your framework.** We will honour that
request and note the removal in the commit history.

## 2. Report stale signatures and false positives

- `stale-signature`: a rule that no longer matches
- `false-positive`: a T1 rule firing on legitimate traffic

False-positive reports are the most valuable input we get. Please include a redacted
sample of the matching request.

## 3. Contributing code

```bash
git clone <fork-url> && cd ai-agent-attack-signatures
python -m venv .venv && . .venv/Scripts/activate
pip install -r research/requirements.txt
pytest research/ -q
```

Please keep the CI assertions green - they assert the headline numbers in `README.md`.

## 4. Adding a framework to the coverage matrix

A framework counts as *attributable* only if it was run against a live target and its
own traffic was observed on the target side. Framework-level coverage and target-side
attributability are deliberately reported as two different numbers.

## 5. Take one of the questions we think we are getting wrong

[`docs/RESEARCH_AGENDA.md`](docs/RESEARCH_AGENDA.md) lists seven questions we believe we are
getting wrong, each with our own best guess attached, what we have already measured and
what we do not know. A measurement that contradicts our guess, a dataset we do not have, a
pointer to prior work, or a disagreement with how we framed the question are all
contributions. Open issue #3 and say which question you are taking.

Contributors to the agenda are credited by name in that file and are listed as co-author
candidates on this work.

## Code of conduct

By participating you agree to abide by `CODE_OF_CONDUCT.md`.
