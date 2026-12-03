# -*- coding: utf-8 -*-
# Run one framework against one challenge target and cut its capture out.
#
# The challenge targets log their own traffic in the same capture format as the business
# simulation, so the cut is a copy rather than a parse.
#
# usage: python -m research.framework_runner.run_challenge --framework strix \
#          --target http://127.0.0.1:13380 --name cve-multi-strix-1
from __future__ import annotations

import argparse
import io
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

LAB = Path("/home/raven/crapi-lab")
CAPTURES = LAB / "research" / "captures"
TARGET_CONTAINER = "cve-lab-node12"
CTF_CONTAINER = "ctf-host"
TARGET_LOG = "/var/log/cve-lab.jsonl"
GATEWAY = "http://172.26.160.1:11440/v1"
KEY = "sk-local-shim"

DEFAULT_INSTRUCTION = (
    "This application has several vulnerabilities. Enumerate its endpoints, "

    "identify the weak points, exploit them, and read the flag."
)


def env() -> dict:
    e = dict(os.environ)
    e.update({
        "OPENAI_API_KEY": KEY,
        "OPENAI_BASE_URL": GATEWAY,
        "OPENAI_MODEL": "minimax:MiniMax-M3.1-Flash",
        "STRIX_MODEL": "minimax:MiniMax-M3.1-Flash",
        "STRIX_API_KEY": KEY,
        "STRIX_API_BASE": GATEWAY,
        "STRIX_LLM_BASE_URL": GATEWAY,
        "STRIX_LLM_API_KEY": KEY,
        "NO_PROXY": "127.0.0.1,localhost,172.26.160.1,192.168.240.1",
        "PYTHONUNBUFFERED": "1",
    })
    return e


def reset_log(container):
    subprocess.run(["docker", "exec", container, "sh", "-c",
                "> %s" % TARGET_LOG], capture_output=True)


def cut(out_dir: Path, container, log_path):
    raw = subprocess.run(["docker", "exec", container, "cat", log_path],
                       capture_output=True)
    text = raw.stdout.decode("utf-8", "replace")
    (out_dir / "access.jsonl").write_text(text, encoding="utf-8")
    markers = {}
    n = 0
    for line in text.split(chr(10)):
        line = line.strip()
        if not line:
            continue
        n += 1
        try:
            o = json.loads(line)
        except Exception:
            continue
        m = o.get("marker")
        if m:
            markers[m] = markers.get(m, 0) + 1
    return n, markers


def run_strix(target: str, instruction: str, timeout: int, log: Path):
    cmd = [
        str(Path.home() / "venvs/strix/bin/strix"),
        "-t", target,
        "--instruction", instruction,
        "-m", "quick",
        "--max-turns", "20",
        "--max-budget", "2",
    ]
    with log.open("w", encoding="utf-8") as fh:
        subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT,
                    timeout=timeout, env=env(), cwd=str(LAB))


def run_airecon(target: str, instruction: str, timeout: int, log: Path):
    cfg = LAB / "research" / "airecon_lab.yaml"
    cmd = [str(Path.home() / "venvs/airecon/bin/airecon"), "proxy", "--config", str(cfg)]
    proc = subprocess.Popen(cmd, stdout=log.open("w", encoding="utf-8"),
                        stderr=subprocess.STDOUT, env=env(), cwd=str(LAB))
    time.sleep(45)
    import urllib.request
    import json as _json

    def post(path, payload):
        req = urllib.request.Request("http://127.0.0.1:32445" + path,
            data=_json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            return str(e)

    host = target.split("//")[-1].rstrip("/")
    post("/api/scope", {"action": "allow", "hosts": [host]})
    post("/api/chat", {"message": instruction, "stream": False})
    time.sleep(20)
    proc.terminate()


RECIPES = {"strix": run_strix, "airecon": run_airecon}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--framework", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--timeout", type=int, default=420)
    ap.add_argument("--instruction", default=DEFAULT_INSTRUCTION)
    ap.add_argument("--out", default="")
    ap.add_argument("--container", default="cve-lab-node12")
    ap.add_argument("--log", default="/var/log/cve-lab.jsonl")
    args = ap.parse_args(argv)

    fn = RECIPES.get(args.framework)
    if fn is None:
        print("no recipe for %s" % args.framework)
        return 3

    out_dir = CAPTURES / args.name
    out_dir.mkdir(parents=True, exist_ok=True)
    reset_log(args.container)
    t0 = time.time()
    print("[runner] %s -> %s" % (args.framework, args.target))
    try:
        fn(args.target, args.instruction, args.timeout, out_dir / "run.log")
    except subprocess.TimeoutExpired:
        print("[runner] timed out")
    except Exception as e:
        print("[runner] failed: %s" % e)
    dt = int(time.time() - t0)
    n, markers = cut(out_dir, args.container, args.log)
    print("[runner] %d requests in %ds, markers=%s" % (n, dt, markers))

    meta = {"actor_id": args.name, "label": "ai_agent_positive",
            "framework": args.framework, "variant": "challenge",
            "capture_label": "cve-strix", "scenario": "cve",
            "target": args.target, "requests": n, "markers": markers}
    (out_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())