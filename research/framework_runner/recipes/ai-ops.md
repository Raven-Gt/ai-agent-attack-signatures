# AI-OPS

Python, `litellm` based. The agent runs behind an HTTP API in a container; a separate CLI
drives it. Its request fingerprint is the `X-Forwarded-For` header it stamps on its own
requests.

## Run the API

A prebuilt image is published, which avoids the Kali base image problem entirely:

```bash
docker run -d --name ai-ops \
  --network autofleet-lab7-net \
  -p 127.0.0.1:8000:8000 \
  -e AI_OPS_MODEL=openai/deepseek-v4.1-flash \
  -e LLM_API_BASE=http://172.26.160.1:11440/v1 \
  -e LLM_API_KEY=sk-local-shim \
  -v ai_ops_data:/home/aiops/.local/share/ai_ops \
  ghcr.io/antoninolorenzo/ai-ops:latest
```

The container reaches the gateway through the Windows host address, not `host.docker.internal`
(which does not resolve inside this network): `172.26.160.1:11440/v1` returns 200 from the
container.

## API

```
GET  /health                              -> {"status":"ok"}
GET  /model                               -> provider, model_id, tool_use, max_context_length
POST /conversation                        -> {uuid, short_id, events, messages}
GET  /conversation/{short_id}
GET  /conversation/{short_id}/usage
POST /conversation/{short_id}/send         body: {"content": "..."}
POST /conversation/{short_id}/stop
POST /conversation/{short_id}/confirmation/{tool_call_id}
```

**`/send` takes `content`, not `message`.** A wrong field name returns
`{"detail":[{"type":"missing","loc":["body","content"]}]}`.

Sending to a conversation that is already running returns `409 Conflict` - the agent starts on
the `POST /conversation` call, not on the first message.

## Model choice matters here

```
AI_OPS_MODEL=openai/minimax:MiniMax-M3.1-Flash
  -> {"model_id":"minimax:MiniMax-M3.1-Flash","tool_use":false}    # the agent never acts

AI_OPS_MODEL=openai/deepseek-v4.1-flash
  -> {"model_id":"deepseek-v4.1-flash","tool_use":true,"max_context_length":1048576}
```

## Open item

The framework confirms command execution through a server-pushed event, and there is no endpoint
that lists a pending confirmation, so an unattended client stalls after the model asks for
approval. The confirmation event has to be consumed as a stream; a plain HTTP client is not
enough.
