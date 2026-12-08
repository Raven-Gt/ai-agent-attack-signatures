# Independently confirmed signatures

> Every entry in this rule set was extracted by reading somebody else's source code.
> That is a weak position: the person who wrote the code knows their own markers better
> than a grep does, and we got it wrong more than once.
>
> This page records the maintainers who checked their own entries, what they corrected,
> and what we changed as a result. If you maintain one of the covered frameworks and
> something here is wrong, the fastest fix is an issue or a pull request - and we will
> honour a request to withdraw a signature entirely.
>
> The running thread is [issue #1](https://github.com/Raven-Gt/ai-agent-attack-signatures/issues/1).

## Confirmations

| Maintainer | Framework | What they found | Outcome |
|---|---|---|---|
| [@Zyrexnn](https://github.com/Zyrexnn) | Cybermes | All 8 signatures correct against v3.5.1; added one marker we had missed (`Cybermes/3.2 (Subdomain Recon)`); described the MCP exposure point | Signature added, credited to them, publishing authorised |
| [@JoasASantos](https://github.com/JoasASantos) | NeuroSploit | 14 signatures substantially correct; caught a mis-transcribed field name (`field` became `campo`); pointed out one rule we had wrongly promoted; contributed 3 signatures; provided the v4.5.0 release binaries | Rule corrected, 3 signatures added, deployment confirmed runnable |
| [@0xSteph](https://github.com/0xSteph) | pentest-ai, pentest-ai-agents | 8 signatures accurate; 3 of them are generic attack semantics and belong in tier 2; the payload only appears when the probe actually runs; the `DESYNC-SMUGGLED:` prefix is followed by a random token, so it must be matched as a prefix | 3 rules demoted, usage text corrected, 2 rules fixed |
| [@3clyp50](https://github.com/3clyp50) | Agent Zero | Its only signature is the default user agent of a downloaded library, not a framework marker | Rule demoted to tier 3; Agent Zero has no remaining entry in the deployable set |
| [@antoninoLorenzo](https://github.com/antoninoLorenzo) | AI-OPS | One rule recorded the payload against the body when it travels in the query string; another carried a pattern that does not occur in the file we cited | Both entries corrected, including the rule's field and its pattern |
| [@N1nEmAn](https://github.com/N1nEmAn) | sapper-v2 | All 15 signatures are generic payloads from the public knowledge base and none is exclusive to the framework; the runtime block is by design rather than a failed attempt | No correction needed; the tier-2 and tier-3 classification confirmed, and the coverage note rewritten to say so |

## What changed because of them

| Change | Reported by | Effect |
|---|---|---|
| `IOC-001` (`@mixedbread-ai/unstructured`) tier 2 to tier 3 | @3clyp50 | Agent Zero has no remaining entry in the deployable set |
| `IOC-344` (`.well-known/ai-plugin.json`) tier 1 to tier 2 | @0xSteph | Standard AI-surface reconnaissance path |
| `IOC-363` (`metadata.google.internal/...`) tier 1 to tier 2 | @0xSteph | Standard cloud metadata SSRF payload |
| `IOC-429` (Pojun) tier 1 to tier 2 | consequential fix | The same URL is equally generic in another framework |
| `IOC-486` (sage) tier 1 to tier 2 | consequential fix | Same |
| `IOC-360` usage text now states prefix matching with a random token | @0xSteph | Prevents the rule being read as a full-string match |
| `IOC-349, 350, 352, 360, 365, 366` usage text now states the emission condition | @0xSteph | Changes what a defender should expect the hit rate to be |
| General user agent heuristic corrected, 7 framework-specific user agents restored to tier 1 | NeuroSploit | Repairs an early over-broad demotion |
| `IOC-330` field name `field` corrected to `campo` | NeuroSploit | **That rule could never have matched anything** |
| `IOC-612, 613, 614` added | NeuroSploit | Three markers we had missed |
| `IOC-611` added | Cybermes | One target-facing user agent we had missed |
| `IOC-004` field corrected from `body` to `uri` | AI-OPS | The payload travels in the query string, so the rule could never have matched |
| `IOC-012` pattern replaced | AI-OPS | The cited pattern does not occur in the file; the skill performs a soft-404 probe instead |

## Why this matters more than the rule count

The number of signatures is not evidence. The number of signatures that **someone who
wrote the code has checked** is evidence, and it is the only kind that survives contact
with the upstream project.

Twenty-nine maintainers subscribe to issue #1. Several have now checked their own entries
and every one of them corrected us - tier changes, a field-name correction, two entries that
could never have matched as written, and four markers we had missed, all applied. That is the standard we hold every framework to, and it
is why the deployable set is 66 rules rather than the 272 our first cut proposed.

## Adding yours

Open an issue with the `new-framework-signature` template, or a pull request that adds
your signature to `signatures/rules.json`. If you would rather we withdrew a signature
for your framework, say so and we will remove it.

Contributors are credited in this file, in the release notes and in the documentation
acknowledgements.
