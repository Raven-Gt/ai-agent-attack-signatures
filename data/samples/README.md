# Samples

Small, real, shippable inputs for the deployment scanner. They exist so that a new user
can run one command and see a number before they point the tool at anything of their own.

## Files

| File | Format | What it is |
|---|---|---|
| `nginx_access_sample.log` | nginx combined access log | The four scanner captures in `data/negative/scanner-0X/`, converted to nginx format |
| `ecs_jsonl_sample.jsonl` | JSON lines, Elastic Common Schema shape | The `scanner-01` capture, converted to the ECS shape a Filebeat or Vector collector produces |

## Provenance

Both files are derived from the scanner captures already in this repository. The traffic
is real traffic produced by our own scanner containers against our own lab; the source
addresses are the lab loopback, and the paths are the lab's own paths. Nothing here is
synthetic and nothing here is anyone's production data.

## Running them

~~~bash
# nginx format
python -m research.validation.scan_local_traffic --input data/samples/nginx_access_sample.log

# ECS JSON lines
python -m research.validation.scan_local_traffic --input data/samples/ecs_jsonl_sample.jsonl
~~~

## What they show

The nginx sample produces the result we would like other people to reproduce:

- the signature layer stays silent: 0 of the 36 evaluable tier-1 rules fire on scanner
  traffic, which is the correct outcome, because scanner traffic is not an AI agent,
- the behavioural layer does not stay silent: 1 of 3 actors is flagged.

That second line is the point of the sample. A user who runs it learns in ten seconds
that the signature set is the deployable part and the behavioural detector needs work
before it is worth an on-call rotation.
