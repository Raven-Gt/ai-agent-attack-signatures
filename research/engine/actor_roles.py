# -*- coding: utf-8 -*-
# Decide what an actor is from the traffic itself rather than from a lookup table.
#
# The ground truth module labels a request from the address the capture was run from and
# a fixed table of which address belonged to which run, with a fallback that reads the
# user agent string. That fallback is what mislabels an agent that has never been in the
# table: its requests made with a general purpose tool look like a script, and its own
# requests look like a person.
#
# What the traffic says is simpler. An actor that uses a general purpose tool also makes
# requests of its own, so the presence of traffic that is not a tool identifies the actor
# as an agent, and the tool traffic inside it is delegation rather than a separate actor.
# An actor that only ever uses a general purpose tool is a script.
from __future__ import annotations

import io
import re
import sys
from collections import Counter

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# The user agent strings of the general purpose tools that show up in these captures.
# A request made with one of these is a tool speaking, whether a person or an agent
# pressed the button.
TOOL_PATTERNS = [
    "fuzz faster u fool", "ffuf", "masscan", "nuclei", "httpx", "katana",
    "subfinder", "gobuster", "dirsearch", "nikto", "sqlmap", "nmap",
    "go-http-client", "python-requests", "python-urllib", "libwww-perl",
    "okhttp", "axios", "node-fetch", "postmanruntime", "insomnia", "guzzle",
    "curl", "wget", "zgrab", "lab2-selftest",
]
TOOL_UA = re.compile("|".join(TOOL_PATTERNS), re.I)

# The browsers are excluded as well: a request from a browser is a person, never a tool.
BROWSER_UA = re.compile(r"(mozilla|chrome|edg/|safari|firefox)", re.I)


def is_tool_ua(ua: str) -> bool:
    """True when the request was made by a general purpose tool rather than by the actor."""
    if not ua:
        return False
    if BROWSER_UA.search(ua):
        return False
    return bool(TOOL_UA.search(ua))


def classify_actor(requests) -> dict:
    """Classify one actor from the requests it made.

    Returns the role, how many requests the actor made itself, how many it made with a
    tool, and the share of tool traffic, which is the delegation ratio.
    """
    own = 0
    delegated = 0
    uas = Counter()
    for r in requests:
        ua = getattr(r, "ua", "") or ""
        uas[ua[:40]] += 1
        if is_tool_ua(ua):
            delegated += 1
        else:
            own += 1
    n = own + delegated
    role = "agent" if own > 0 else ("script" if delegated else "noise")
    return {
        "role": role,
        "n_requests": n,
        "n_own": own,
        "n_delegated": delegated,
        "delegation_ratio": (delegated / n) if n else 0.0,
        "user_agents": dict(uas.most_common(6)),
    }


def split_actor(requests):
    """Split one actor into the traffic it made itself and the traffic it delegated."""
    own = []
    delegated = []
    for r in requests:
        (delegated if is_tool_ua(getattr(r, "ua", "") or "") else own).append(r)
    return own, delegated


if __name__ == "__main__":
    print("examples:")
    for ua in ["Fuzz Faster U Fool v2.3.0", "python-requests/2.34.2", "curl/8.22.0",
              "Mozilla/5.0 (Macintosh) Chrome/120", "Go-http-client/1.1", "Python-urllib/3.14",
              "masscan/1.3", "Wget/1.21", "lab2-selftest/1.0"]:
        print("  %-44s tool=%s" % (ua[:42], is_tool_ua(ua)))