# airecon

Python, `httpx` + `textual`. The agent has a FastAPI proxy in front of it; the TUI is only a
client. Its request fingerprint is the `airecon-cache-<8 hex>` User-Agent.

## Install

```bash
python3 -m venv ~/venvs/airecon
~/venvs/airecon/bin/python -m pip install -e /mnt/d/AIattack/airecon
```

## Configuration

`~/.airecon/config.yaml`:

```yaml
openai_base_url: "http://172.26.160.1:11440/v1"
openai_api_key: "sk-local-shim"
openai_model: "minimax:MiniMax-M3.1-Flash"
llm_timeout: 300.0
llm_chunk_timeout: 300.0
llm_context_window: 32768
llm_context_window_small: 16384
```

## Run

```bash
airecon proxy     # starts the server only; `airecon start` would open the TUI
```

It listens on `127.0.0.1:4000` and exposes `/api/chat`, `/api/brain`, `/api/scope`, `/api/shell`,
`/api/status`, `/api/skills`, `/api/tools`, `/api/sessions`, `/api/history`, `/api/progress`.

## Open items

- The Kali sandbox image (`airecon-sandbox`) is built from `kalilinux/kali-rolling:latest` and
  fails for the reason described in `../README.md`; the local base image fixes it.
- The proxy also expects a Caido instance for interception (`Caido auth failed (is Caido
  running?)`). That is not needed for plain HTTP reconnaissance, but the startup path still
  tries to reach it.
