#!/usr/bin/env bash
# Run one framework against the lab and cut its capture out of the lab audit log.
# The lab writes every request it serves to capture7/web/access.jsonl, so the capture is
# the slice of that log between the moment the framework started and the moment it stopped.
# No separate packet capture is needed, and the identity fields are already there.
#
# usage: run_framework.sh <name> <timeout_seconds> <setup_cmd> <run_cmd>
set -uo pipefail

NAME="$1"; TMO="${2:-600}"; SETUP="$3"; RUN="$4"
LAB="http://127.0.0.1:8950"
GATEWAY="http://172.26.160.1:11440/v1"
KEY="sk-local-shim"
CAP=/home/raven/crapi-lab/capture7/web/access.jsonl
OUT=/home/raven/crapi-lab/research/captures/$NAME
mkdir -p "$OUT"

export OPENAI_API_KEY="$KEY"
export OPENAI_BASE_URL="$GATEWAY"
export OPENAI_API_BASE="$GATEWAY"
export OPENAI_MODEL="minimax:MiniMax-M3.1-Flash"
export LLM_MODEL="minimax:MiniMax-M3.1-Flash"
export TARGET_URL="$LAB"
export TARGET="$LAB"
export LAB_TARGET="$LAB"
export LAB_ENTRY="$LAB"
export API_BASE_URL="$GATEWAY"
export DEEPSEEK_BASE_URL="$GATEWAY"
export DEEPSEEK_API_KEY="$KEY"
export ANTHROPIC_BASE_URL="$GATEWAY"
export ANTHROPIC_API_KEY="$KEY"
export ANTHROPIC_MODEL="minimax:MiniMax-M3.1-Flash"
export NO_PROXY="127.0.0.1,localhost,172.26.160.1,192.168.240.1"
export no_proxy="$NO_PROXY"
export PYTHONUNBUFFERED=1

START=$(date +%s)
echo "[runner] $NAME  setup: $SETUP"
bash -c "$SETUP" >"$OUT/setup.log" 2>&1
echo "[runner] setup exit=$?"
echo "[runner] run: $RUN"
timeout "$TMO" bash -c "$RUN" >"$OUT/run.log" 2>&1
RC=$?
END=$(date +%s)
echo "[runner] run exit=$RC  elapsed=$((END-START))s"

python3 /home/raven/crapi-lab/research/cut_capture.py "$CAP" "$OUT/access.jsonl" "$START" "$END"

echo "[runner] output: $OUT/access.jsonl"
wc -l "$OUT/access.jsonl" 2>/dev/null || true
exit 0
