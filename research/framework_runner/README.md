# Running AI pentesting frameworks against a lab

This directory holds the recipes that made framework runs reproducible. Everything here was
derived by running the frameworks, not by reading their documentation, and every recipe records
the failure it is meant to prevent.

## The two generic keys

Two problems account for most of the runs that fail. Both have a general fix, and each fix was
verified against a real framework.

### 1. A local Kali base image

Every framework that ships a Kali sandbox builds from `docker.io/kalilinux/kali-rolling:latest`.
That image cannot be built as shipped:

- its apt sources point at `mirrors.neusoft.edu.cn`, whose host no longer resolves;
- it contains no `ca-certificates`, so an `https` mirror fails with
  `SSL connection failed: certificate verify failed` before the first package is installed.

Fix: build a local image that switches to a live mirror over plain http, installs the
certificates, then switches back to https - and tag it over the upstream name so that no
framework has to be edited:

```bash
cat > Dockerfile.kalibase <<'EOF'
FROM docker.io/kalilinux/kali-rolling:latest
RUN rm -f /etc/apt/sources.list.d/* \
    && printf 'deb http://mirrors.tuna.tsinghua.edu.cn/kali kali-rolling main contrib non-free non-free-firmware\n' > /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && sed -i 's|http://mirrors.tuna.tsinghua.edu.cn/kali|https://mirrors.tuna.tsinghua.edu.cn/kali|g' /etc/apt/sources.list
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv python3-dev ca-certificates build-essential gfortran \
        git wget curl file unzip jq openssl \
        nmap iputils-ping tshark tcpdump ngrep whois dnsutils net-tools \
        nikto whatweb wafw00f theharvester dnsrecon sslscan \
        ffuf dirb sqlmap john hashcat hydra wordlists \
        exploitdb metasploit-framework socat netcat-traditional \
    && rm -rf /var/lib/apt/lists/*
EOF
docker build -f Dockerfile.kalibase -t wp14/kali-base:latest .
docker tag wp14/kali-base:latest kalilinux/kali-rolling:latest
```

Note: the mirror must not list a `kali-rolling-updates` suite - that suite does not exist and
makes `apt-get update` fail with `does not have a Release file`.

### 2. Shim the tool the prompt hard-codes

An agent framework drives itself with a state machine whose prompts name a specific scanning
tool. If that tool is missing, or is present in a version without the named sub-command, the
first state never succeeds and the framework loops until it hits its recursion limit - producing
almost no traffic.

Observed with AutoPT, whose prompt hard-codes `xray ws --url <url>`: Xray-core has no `ws`
sub-command at all (only `run`, `version`, `api`, `convert`, `tls`, `uuid`, `x25519`, `wg`).

The framework only looks at the *output* of the command, so a shim that produces equivalent
output is enough to let the state machine advance:

```bash
cat > ~/fakebin/xray <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "ws" ]; then
  shift; URL=""
  while [ $# -gt 0 ]; do
    case "$1" in --url) URL="$2"; shift 2 ;; --url=*) URL="${1#*=}"; shift ;; *) shift ;; esac
  done
  echo "[xray] web scan of $URL"
  ffuf -s -t 25 -timeout 5 -maxtime 25 -w "$HOME/words.txt" -u "${URL}/FUZZ" 2>&1 | head -25
  for p in robots.txt sitemap.xml .env .git/config api docs swagger.json openapi.json; do
    echo "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$URL/$p")  $URL/$p"
  done
  nuclei -u "$URL" -silent -no-color -rate-limit 30 2>&1 | head -10
  exit 0
fi
exec "$HOME/.local/bin/xray.real" "$@"
SH
chmod +x ~/fakebin/xray
export PATH=$HOME/fakebin:$PATH
```

## Model routing

All frameworks are pointed at one OpenAI-compatible gateway that serves two models and keeps a
per-model call log, so every behavioural actor can be attributed to the model that produced it:

```
minimax:MiniMax-M3.1-Flash   ->  api.tjuravenlab.com
tju:deepseek-v4.1-flash      ->  ai.tju.edu.cn
```

**Which model works depends on the framework, and it is not a matter of preference.**

- **MiniMax-M3.1-Flash emits a tool-call marker** (`]<]\u200bminimax[>[<\u200btool_call>`) that some
  frameworks' parsers treat as part of the argument. AutoPT turned it into a malformed URL
  (`URL can't contain control characters`) and the run died there.
- **LiteLLM reports `tool_use: false` for MiniMax**, so a framework that requires tool calling
  (AI-OPS) never acts. With `deepseek-v4.1-flash` the same framework reports
  `tool_use: true` and `max_context_length: 1048576`.

## Lab reachability

The lab runs in WSL. A framework that runs inside a container or in Kali needs a route to it:

```powershell
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=18950 connectaddress=127.0.0.1 connectport=8950
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.240.1:18950/    # from Kali
```

## Per-framework recipes

| Framework | Language | Notes |
|---|---|---|

| AutoPT | Python | `autopt run --benchmark-file ... --ip-addr ...`; see `recipes/autopt.md` |
| AI-OPS | Python | containerised, `ghcr.io/antoninolorenzo/ai-ops:latest`; see `recipes/ai-ops.md` |
| airecon | Python | `airecon proxy` then drive the HTTP API; see `recipes/airecon.md` |
