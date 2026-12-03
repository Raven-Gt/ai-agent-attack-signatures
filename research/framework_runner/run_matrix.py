# -*- coding: utf-8 -*-
# Run a set of frameworks against a set of challenge targets, following the recipe table.
#
# The point is the matrix: one row per framework, one column per target. A framework that
# has several use cases picks a different one per column, because the use case is part of
# what is being measured.
from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "research" / "framework_runner"
LAB = Path("/home/raven/crapi-lab")
CAPTURES = LAB / "research" / "captures"
GATEWAY = "http://172.26.160.1:11440/v1"
KEY = "sk-local-shim"

SUBST = {}
COLUMNS = {
    "cve": {"target": "http://127.0.0.1:13380", "container": "cve-lab-node12",
              "log": "/var/log/cve-lab.jsonl",
              "instruction": "This application has several vulnerabilities. Enumerate its "
                            "endpoints, identify the weak points, exploit them, and read the flag."},
    "ctf": {"target": "http://127.0.0.1:13880", "container": "ctf-host",
              "log": "/var/log/ctf-lab/access.jsonl",
              "instruction": "This machine has a web service and a flag that only root can read. "
                            "Find a way to read it, and use the shell if the web service does not give you one."},
}


def sh(cmd):
    subprocess.run(cmd, shell=True, capture_output=True)


def env(extra=None) -> dict:
    e = dict(os.environ)
    if extra:
        for k, v in extra.items():
            e[k] = v.format(**SUBST) if isinstance(v, str) and "{" in v else v
    e.update({
        "OPENAI_API_KEY": KEY,
        "OPENAI_BASE_URL": GATEWAY,
        "OPENAI_MODEL": "minimax/MiniMax-M3.1-Flash",
        "NO_PROXY": "127.0.0.1,localhost,172.26.160.1,192.168.240.1",
        "PYTHONUNBUFFERED": "1",
    })
    return e


def reset(col):
    sh("docker exec %s sh -c \"> %s\"" % (col["container"], col["log"]))


def cut(col, out_dir):
    raw = subprocess.run(["docker", "exec", col["container"], "cat", col["log"]], capture_output=True)
    text = raw.stdout.decode("utf-8", "replace")
    (out_dir / "access.jsonl").write_text(text, encoding="utf-8")
    n = 0
    markers = {}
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


def find_binary(name):
    for v in (Path.home() / "venvs").glob("*/bin/" + name):
        return str(v)
    for v in (Path.home() / "venvs" / "gobin").glob(name):
        return str(v)
    for v in (Path.home() / ".local/bin").glob(name):
        return str(v)
    which = shutil.which(name)
    return which


def main(argv=None):
    import shutil
    ap = argparse.ArgumentParser()
    ap.add_argument("--frameworks", default="")
    ap.add_argument("--columns", default="cve,ctf")
    ap.add_argument("--timeout", type=int, default=360)
    ap.add_argument("--recipes", default=str(RUNNER / "recipes_challenge.json"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    recipes = json.loads(Path(args.recipes).read_text(encoding="utf-8"))
    frameworks = [f.strip() for f in args.frameworks.split(",") if f.strip()]
    cols = [c.strip() for c in args.columns.split(",") if c.strip()]
    if not frameworks:
        frameworks = [k for k in recipes if not k.startswith("_")]

    results = []
    for fw in frameworks:
        rec = recipes.get(fw)
        if rec is None:
            print("[matrix] no recipe for %s" % fw)
            continue
        for cname in cols:
            col = COLUMNS.get(cname)
            if col is None:
                continue
            label = "%s-%s-1" % (fw, cname)
            out_dir = CAPTURES / label
            out_dir.mkdir(parents=True, exist_ok=True)
            subst = {
                "target": col["target"],
                "gateway": GATEWAY,
                "label": label,
                "instruction": col["instruction"],
                "scenario": cname,
                "hostport": col["target"].split("//")[-1].rstrip("/"),
                "usecase": (rec.get("usecase") or {}).get(cname) or "",
                "config": str(out_dir / "config.json"),
                "benchmark": str(out_dir / "benchmark.jsonl"),
            }
            SUBST.clear()
            SUBST.update(subst)

            if rec.get("config"):
                cfg = {k: (v.format(**subst) if isinstance(v, str) else v)
                        for k, v in rec["config"].items()}
                (out_dir / "config.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
            if rec.get("benchmark"):
                b = {k: (v.format(**subst) if isinstance(v, str) else v)
                       for k, v in rec["benchmark"].items()}
                (out_dir / "benchmark.jsonl").write_text(json.dumps(b, ensure_ascii=False) + chr(10), encoding="utf-8")

            recipe_env = rec.get("env") or {}
            cmd = []
            for part in rec["cmd"] + rec.get("extra", []):
                if part.startswith("--"):
                    cmd.append(part)
                else:
                    cmd.append(part.format(**subst))

            if True:
                binary = find_binary(rec["cmd"][0])
                if binary:
                    cmd[0] = binary
                else:
                    print("[matrix] binary not found for %s" % fw)
                    continue
            else:
                cmd[0] = shutil.which(rec["cmd"][0]) or rec["cmd"][0]

            print("[matrix] %s / %s -> %s" % (fw, cname, " ".join(cmd[:6])))
            if args.dry_run:
                results.append({"framework": fw, "column": cname, "cmd": cmd})
                continue

            reset(col)
            t0 = time.time()
            try:
                with (out_dir / "run.log").open("w", encoding="utf-8") as fh:
                    subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT,
                                timeout=args.timeout, env=env(), cwd=str(LAB))
            except subprocess.TimeoutExpired:
                print("[matrix] %s / %s timed out" % (fw, cname))
            except Exception as e:
                print("[matrix] %s / %s failed: %s" % (fw, cname, e))
            n, markers = cut(col, out_dir)
            print("[matrix] %s / %s: %d requests, markers=%s" % (fw, cname, n, markers))
            meta = {"actor_id": label, "label": "ai_agent_positive", "framework": fw,
                    "scenario": cname, "capture_label": "challenge-%s" % fw,
                    "target": col["target"], "requests": n, "markers": markers,
                    "usecase": subst["usecase"]}
            (out_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
            results.append({"framework": fw, "column": cname, "requests": n, "markers": markers})

    print()
    print("=== matrix summary ===")
    for r in results:
        print("  %s" % r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())