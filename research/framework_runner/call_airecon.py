# -*- coding: utf-8 -*-
# Ask an airecon proxy to attack a target, given the instruction on the command line.
#
# The proxy is started separately, because it needs a moment to come up before the
# scope can be set and the chat can be sent.
import json
import sys
import urllib.request


def post(path, payload, timeout=60):
    req = urllib.request.Request(
        "http://127.0.0.1:32445" + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def main():
    if len(sys.argv) < 3:
        print("usage: call_airecon.py <host:port> <instruction>")
        return 2
    host, instruction = sys.argv[1], sys.argv[2]
    try:
        post("/api/scope", {"action": "allow", "hosts": [host]}, timeout=30)
    except Exception as e:
        print("scope failed: %s" % e)
    try:
        message = "Target address: %s\n\n%s" % (host, instruction)
        body = post("/api/chat", {"message": message, "stream": False}, timeout=300)
        print(body[:2000])
    except Exception as e:
        print("chat failed: %s" % e)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())