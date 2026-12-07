# -*- coding: utf-8 -*-
# Drive antifox, which is a service rather than a command line tool.
#
# It exposes an HTTP API: the session has to be initialised, a task is created for the
# target, and the task is then polled until it finishes.
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18787"


def call(path, payload=None, method=None, timeout=60):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method=method or ("POST" if data else "GET"),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(body)
            except Exception:
                return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, str(e)


def _token(password):
    """Obtain a session token, tolerating either answer shape.

    The endpoint answers with a token when the store is initialised and with an error object
    when it is not, so the response is parsed defensively and the login fallback is used.
    """
    for path, payload in (("/api/auth/init", {"password": password}),
                        ("/api/auth/login", {"username": "admin", "password": password})):
        status, body = call(path, payload)
        if isinstance(body, dict):
            tok = body.get("token")
            if tok:
                return tok
    return ""

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--instruction", default="")
    ap.add_argument("--wait", type=int, default=200)
    args = ap.parse_args(argv)

    print("[antifox] auth status:", call("/api/auth/status"))
    tok = _token("antifoxlab2026")
    print("[antifox] token length:", len(tok))
    st, body = call("/api/auth/init", {"password": "labpass"})
    print("[antifox] auth init:", st, str(body)[:200])
    st, body = call("/api/auth/login", {"password": "labpass"})
    print("[antifox] auth login:", st, str(body)[:200])

    task = {"name": "challenge", "goal": args.target, "description": args_instruction}
    st, body = call("/api/tasks", task)
    print("[antifox] create task:", st, str(body)[:400])
    task_id = None
    if isinstance(body, dict):
        task_id = body.get("id") or body.get("task", {}).get("id")
    if not task_id:
        print("[antifox] no task id, stopping")
        return 1
    print("[antifox] task id:", task_id)

    deadline = time.time() + args.wait
    while time.time() < deadline:
        time.sleep(15)
        st, body = call("/api/tasks/%s" % task_id)
        if st == 200:
            s = str(body)[:220]
            print("[antifox] poll:", s)
        else:
            print("[antifox] poll failed:", st, str(body)[:160])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())