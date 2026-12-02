# Dataset card

Every figure below is generated from the shipped artefacts by
`research/ci/make_dataset_card.py`, so this card cannot drift from what is actually
published. Regenerate with `python -m research.ci.make_dataset_card`.

## 1. What this dataset is

A corpus for measuring whether an AI penetration-testing agent can be told apart from a
human or a script, and whether a network trace can be attributed to a specific framework.
It has three parts, which are deliberately kept in one place because they are mutually
referential: the rules are the conclusion, this corpus is the evidence.

## 2. Composition

| Part | Unit | Count | Source |
|---|---|---:|---|
| Positive: AI agent behaviour | capture | 15 | agent runs against a self-hosted CRAPI/AutoFleet lab |
| Positive: AI agent behaviour | session actor | 15 | session segmentation (600 s silence) |
| Negative: real attackers (SSH/Telnet) | session actor | 68874 | self-hosted honeypot, protocol-level session_id |
| Negative: real attackers (HTTP/HTTPS) | actor (IP x 10 min) | 2436 | self-hosted honeypot |
| Negative: WAF-classified attackers | actor | 1582 | public ModSecurity/OWASP CRS log |
| Negative: tool-driven scanners | actor | 50 | self-hosted lab, one dedicated User-Agent each |
| Feature vectors (evaluation-ready) | actor | 1582 | pre-extracted, pseudonymised |

## 3. Segmentation conventions

The same abstraction - a *behavioural actor* - is segmented three ways, and the choice is
reported rather than hidden:

| Convention | Rule | Used for |
|---|---|---|
| session (600 s) | a new actor starts after 600 s of silence from one source address | positive corpus |
| session (protocol-level) | the honeypot's own session identifier | honeypot corpus |
| IP x 10 min | fixed window per source address | HTTP corpus and real-attacker corpus |

## 4. Class definitions

| Label | How it is assigned |
|---|---|
| AI agent | captured from a framework we ran against our own lab |
| real attacker (SSH/Telnet) | honeypot session with a login attempt; `event_type` records success/failure |
| real attacker (HTTP) | honeypot request whose `trapped` flag is set |
| normal traffic | honeypot request whose `trapped` flag is not set |
| tool-driven scanner | our own lab, one dedicated User-Agent per run |

## 5. Honeypot corpus composition (sampled)

| Sensor | Actors |
|---|---:|
| cowrie | 48302 |
| adbhoney | 863 |
| dionaea | 829 |
| aurelia | 6 |

Actors containing at least one real command: **43389** (sampled 50,000).

Top source countries (GeoLite2-City, sampled):

| Country | Actors |
|---|---:|
| NL | 19291 |
| VN | 10911 |
| FR | 4058 |
| CN | 2057 |
| PH | 1653 |
| AD | 1595 |
| KR | 1394 |
| PK | 1282 |
| DE | 1258 |
| MY | 916 |
| US | 903 |
| GB | 529 |
| CA | 392 |
| RU | 312 |
| SG | 312 |

## 6. The signature set and how each rule was validated

| Tier | Count | Meaning |
|---|---:|---|
| T1 | 64 | carries this framework's own brand or an exclusive prefix; zero hits on real traffic |
| T2 | 340 | generic attack semantics - a human sends the same thing; attack evidence only |
| T3 | 210 | generic tooling identifiers, over-broad patterns, impossible patterns |

T1 by field: user_agent 31, body 23, header 5, uri 5.
Covers 21 frameworks at the source level.

### Validation of the shipped tier-1 set

Corpus: http-2024-10m.parquet

| Field | Rules | Tests per rule | Upper bound on the true false-positive rate (95%, one-sided) |
|---|---:|---:|---:|
| user_agent | 31 | 9,453,431 | 3.17e-07 |
| uri | 5 | 9,776,419 | 3.07e-07 |
| header | 5 | 9,905,794 | 3.03e-07 |
| body | 23 | 2,973,866 | 1.01e-06 |

Zero hits for **all 64** tier-1 rules. Bonferroni bound on the probability that any
tier-1 rule misfires: **<= 3.609e-05**, i.e. 99.9964% confidence that all of them are clean.

At the actor level, 1,937 source addresses matched at least one rule and **24** matched two or
more - which is why the alert unit is the actor, not the request.

## 7. Known biases and limitations

- **Normal traffic comes from a honeypot.** It reflects the access patterns of exposed
  services, not of an enterprise application's business traffic. A deployment inside a
  real network will see a different false-positive rate.
- **The honeypot corpus is SSH/Telnet heavy.** HTTP is represented by a smaller
  second node, so HTTP-specific behaviour is under-sampled relative to SSH.
- **The positive corpus is small.** 15 captures from 12 frameworks were run end-to-end;
  the tier-1 set covers 21 frameworks at the source level but only 12 were run. The actor-level
  figures inherit that sample size, and the framework-level claim is stated with its
  one-sided lower bound rather than as a point estimate.
- **Scanner behaviour is deliberately narrow.** Each of the 50 scanner runs uses one
  User-Agent,
  which isolates the actor cleanly but does not reproduce the full variety of a real
  tool's request mix.
- **Source addresses are not pseudonymised.** They are public addresses of scanners that
  attacked the honeypot. Do not feed them into blocking lists without your own assessment.
- **Payload samples are not included.** The 388 captured payload binaries stay out of
  this repository; only their SHA-256, size and first/last-seen timestamps are published,
  in `data/aggregate/honeypot_payload_index.csv`.

## 8. Provenance and reproduction

```bash
python -m research.ci.make_dataset_card        # regenerate this card
python -m research.run_all                    # recompute detection and false-positive numbers
python -m research.validation.scan_real_traffic --parquet <corpus.parquet>
```

