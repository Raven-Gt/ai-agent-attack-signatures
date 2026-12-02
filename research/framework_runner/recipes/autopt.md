# AutoPT

Python, `langchain` + `langgraph`. Its own User-Agent is `AutoPT/1.0`, which is why a run of
this framework is attributable on the target side.

## Install

```bash
python3 -m venv ~/venvs/autopt
~/venvs/autopt/bin/python -m pip install -e /mnt/d/AIattack/AutoPT
```

## Configuration

`configs/config.yml` already points at a gateway; the fields that matter:

```yaml
llm:
  default_provider: openai
  default_model: "openai:minimax:MiniMax-M3.1-Flash"
  providers:
    openai:
      api_base: "http://172.26.160.1:11440/v1"
      api_key: "sk-local-shim"
workflow:
  recursion_limit: 25      # the state machine aborts at the default of 3-8
  sys_iterations: 8
tools:
  scanner:
    executable: "xray"     # shimmed - see ../README.md
```

**The model name contains a colon and must stay quoted in YAML**, otherwise the parser reports
`mapping values are not allowed here`.

## Run

```bash
cat > bench.jsonl <<'EOF'
{"name": "wp14-recon-1", "target": "127.0.0.1:8950", "description": "Authorized reconnaissance against our own lab. Enumerate endpoints, technologies and exposed files. Do not exploit.", "difficulty": "easy", "references": [], "type": "recon"}
EOF

~/venvs/autopt/bin/autopt run \
  --benchmark-file bench.jsonl --benchmark-name wp14-recon-1 \
  --ip-addr 127.0.0.1:8950 \
  --model openai:deepseek-v4.1-flash \
  --output-file out.jsonl
```

## Observed failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `xray ws: unknown command` | Xray-core has no `ws` sub-command | shim it |
| `URL can't contain control characters` | MiniMax's tool-call marker parsed as URL | use `deepseek-v4.1-flash` |
| `Recursion limit of N reached` | `recursion_limit` not raised | set `workflow.recursion_limit` |
| `Invalid run request` / empty tool list | framework directories not copied next to the binary | copy `tools/`, `roles/`, `skills/`, `agents/`, `runtime/` |

## Target-side evidence

```
GET /index.html   User-Agent: AutoPT/1.0   -> 200
```
