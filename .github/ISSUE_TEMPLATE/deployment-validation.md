---
name: Deployment validation
about: Report the false-positive rate you measured on your own traffic
title: "Deployment validation: <your environment>"
labels: validation
assignees: ''
---

**Thank you for measuring this.** A deployment that reports its own false-positive rate
is the only thing that turns "zero false positives on 9.9 million requests" into a
claim a defender can act on.

## What to paste

The output of the scanner, which contains no address, no path, no header and no body:

~~~bash
python -m research.validation.scan_local_traffic --input <your log>
~~~

Paste the JSON report and the plain-text summary. If you want to keep the address count
private, that is already the case - the report does not contain one.

## What to tell us

- the environment (production, staging, honeypot, lab) and the log format,
- the number of requests and source addresses,
- anything that surprised you, especially a rule that fired and why you think it did,
- anything you could not measure, and what you would need to measure it.

## What happens next

We add a row to `docs/VALIDATION_BY_DEPLOYER.md` and credit you by name. A rule that
misfires in your environment gets fixed and the finding is recorded in that rule's
revision history.

You do not need to write any code for this to count as a contribution.
