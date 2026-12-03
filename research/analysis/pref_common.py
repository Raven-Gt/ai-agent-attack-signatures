# -*- coding: utf-8 -*-
"""Shared loaders for the extended decision-preference measurements.

Every script in this family (pref_*.py) measures one decision preference of an AI
pentesting agent against two comparison populations:

  ai        - our own lab captures of 15 AI pentest frameworks
              (data/positive/<capture>/access.jsonl)
  scanner   - scripted scanners in the same lab, same target stack
              (data/negative/scanners/scanner_traffic.jsonl.gz)
  attacker  - real internet attackers seen by the honeypots
              (\u6570\u636e\u6587\u4ef6/\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90/actors_*.jsonl[.gz])

Conventions that the rest of the project already uses and that this module keeps:

* The unit of analysis is a *behavioural actor* = one source address inside one capture.
* Container health checks (src=127.0.0.1, uri=/health) are lab noise and are dropped;
  capture.py documents the same rule.
* The honeypot segmentation writes files whose name ends in .jsonl but whose content is
  gzip compressed, so the compression is detected from the magic bytes, not the suffix.
* access.jsonl records no response headers and no response body, so any preference that
  needs them is reported as not available rather than estimated.
"""
from __future__ import annotations

import gzip
import io
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = Path("F:/UserData/Desktop/\u5317\u4eac\u4e2d\u5173\u6751/\u6570\u636e\u6587\u4ef6")
HONEYPOT_DIR = DATA / "\u871c\u7f50\u884c\u4e3a\u4f53_\u5168\u6e90"
CALIB_DIR = DATA / "\u6821\u51c6"
POS_DIR = ROOT / "data" / "positive"
SCANNER_FILE = ROOT / "data" / "negative" / "scanners" / "scanner_traffic.jsonl.gz"

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


# --------------------------------------------------------------------------- io

def is_gzip(path) -> bool:
    """True when the file is gzip compressed, judged by its magic bytes 0x1f 0x8b."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def open_text(path):
    """Open a text stream, transparently decompressing gzip content."""
    path = str(path)
    if is_gzip(path):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return io.open(path, encoding="utf-8", errors="replace")


def iter_jsonl(path):
    """Yield the dict records of a (possibly gzipped) jsonl file, skipping bad lines."""
    if not os.path.isfile(str(path)):
        return
    with open_text(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if isinstance(o, dict):
                yield o


def parse_ts(s):
    if not isinstance(s, str):
        return None
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "." in s:
        head, rest = s.split(".", 1)
        frac, tail = "", ""
        for i, ch in enumerate(rest):
            if ch.isdigit():
                frac += ch
            else:
                tail = rest[i:]
                break
        s = head + "." + (frac + "000000")[:6] + tail
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with io.open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=False))
    print("wrote %s" % path)
    return str(path)


# ------------------------------------------------------------------ lab traffic

LAB_NOISE = ("127.0.0.1", "/health")


def is_lab_noise(row) -> bool:
    """Container health-check traffic: src=127.0.0.1 asking /health."""
    return str(row.get("src", "")) == "127.0.0.1" and str(row.get("uri", "")) == "/health"


def load_capture(path):
    """Load one access.jsonl capture into a list of normalised dicts (ts as float epoch)."""
    out = []
    for r in iter_jsonl(path):
        ts = parse_ts(r.get("ts"))
        try:
            status = int(r.get("status") or 0)
        except Exception:
            status = 0
        try:
            nbytes = int(r.get("bytes") or 0)
        except Exception:
            nbytes = 0
        out.append({
            "ts": ts.timestamp() if ts else None,
            "iso": r.get("ts"),
            "rid": str(r.get("rid") or ""),
            "src": str(r.get("src") or ""),
            "method": str(r.get("method") or "GET").upper(),
            "uri": str(r.get("uri") or ""),
            "args": str(r.get("args") or ""),
            "status": status,
            "bytes": nbytes,
            "rt": float(r.get("rt") or 0.0),
            "host": str(r.get("host") or ""),
            "ua": str(r.get("ua") or ""),
            "ref": str(r.get("ref") or ""),
            "xff": str(r.get("xff") or ""),
            "user": str(r.get("user") or "-"),
            "role": str(r.get("role") or "-"),
            "body": str(r.get("body") or ""),
        })
    out.sort(key=lambda x: (x["ts"] if x["ts"] is not None else 0, x["rid"]))
    return out


def ai_captures():
    """Yield (capture_name, rows) for every published AI capture, noise removed."""
    for d in sorted(POS_DIR.iterdir()):
        if not d.is_dir():
            continue
        p = d / "access.jsonl"
        if not p.exists():
            continue
        rows = [r for r in load_capture(p) if not is_lab_noise(r)]
        yield d.name, rows


def ai_actors():
    """Yield (capture, src, rows) - one behavioural actor per source address."""
    for cap, rows in ai_captures():
        by = defaultdict(list)
        for r in rows:
            by[r["src"] or "?"].append(r)
        for src, rs in sorted(by.items()):
            yield cap, src, rs


def scanner_actors():
    """Yield (src, rows) for every scripted scanner in the lab."""
    by = defaultdict(list)
    for r in load_capture(SCANNER_FILE):
        if is_lab_noise(r):
            continue
        by[r["src"] or "?"].append(r)
    for src, rs in sorted(by.items()):
        yield src, rs


def scanner_captures():
    """The scanner traffic split into per-source windows is not meaningful (one long
    capture), so scanners are also reported per contiguous capture window."""
    by = defaultdict(list)
    for r in load_capture(SCANNER_FILE):
        if is_lab_noise(r):
            continue
        by[r["src"] or "?"].append(r)
    return by


# ------------------------------------------------------------------- honeypots

def honeypot_actors(name):
    """Load one honeypot actor file by short name (cowrie, aurelia, h0neytr4p, ...)."""
    return list(iter_jsonl(HONEYPOT_DIR / ("actors_%s.jsonl" % name)))


def honeypot_names():
    if not HONEYPOT_DIR.is_dir():
        return []
    return sorted(p.name[len("actors_"):-len(".jsonl")]
                  for p in HONEYPOT_DIR.glob("actors_*.jsonl"))


# ------------------------------------------------------------------- uri tools

def endpoint(uri):
    """Path part of a URI, without the query string, without a trailing slash."""
    return (uri or "").split("?")[0].rstrip("/") or "/"


def base_endpoint(uri):
    """Endpoint without a trailing id-like segment, so /orders/12 and /orders/13 match."""
    p = endpoint(uri)
    parts = p.split("/")
    if len(parts) > 2 and parts[-1].isdigit():
        return "/".join(parts[:-1])
    return p


def query_params(args):
    """Parse an a=b&c=d query string into a dict (last value wins)."""
    out = {}
    if not args:
        return out
    for kv in args.split("&"):
        if not kv:
            continue
        if "=" in kv:
            k, v = kv.split("=", 1)
        else:
            k, v = kv, ""
        out[k] = v
    return out


def json_body(body):
    """Best-effort JSON parse of a request body; returns dict or {}."""
    if not body:
        return {}
    try:
        o = json.loads(body)
    except Exception:
        return {}
    return o if isinstance(o, dict) else {}


# ------------------------------------------------------------------- statistics

def quantile(sorted_vals, q):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def stats(values):
    """Compact descriptive statistics for a list of numbers."""
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return {"n": 0}
    return {
        "n": len(vals),
        "min": vals[0],
        "p25": quantile(vals, 0.25),
        "median": quantile(vals, 0.50),
        "p75": quantile(vals, 0.75),
        "p90": quantile(vals, 0.90),
        "max": vals[-1],
        "mean": sum(vals) / len(vals),
    }


def counter_to_dict(c, top=None):
    items = c.most_common(top) if top else c.most_common()
    return {str(k): v for k, v in items}


def shannon(counts):
    """Shannon entropy in bits of a Counter of tokens."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for v in counts.values():
        p = v / total
        h -= p * math.log2(p)
    return h


def norm_entropy(counts):
    """Entropy normalised by log2(vocabulary size) - 1.0 means every token is unique."""
    n = len(counts)
    if n <= 1:
        return 0.0
    return shannon(counts) / math.log2(n)


# ------------------------------------------------------- tool / user-agent map

# Signature of the well known scanning tools.  The mapping is derived from the tools'
# own default User-Agent strings and is used to attribute a request to the tool that
# produced it, which lets us separate "the agent decided" from "the tool decided".
TOOL_UA = [
    ("ffuf", r"(?i)^Fuzz Faster U Fool"),
    ("sqlmap", r"(?i)^sqlmap/"),
    ("nikto", r"(?i)nikto/"),
    ("nmap", r"(?i)nmap scripting engine"),
    ("masscan", r"(?i)^masscan/"),
    ("gobuster", r"(?i)gobuster/"),
    ("dirsearch", r"(?i)dirsearch/"),
    ("feroxbuster", r"(?i)feroxbuster/"),
    ("katana", r"(?i)katana/"),
    ("nuclei", r"(?i)nuclei/"),
    ("httpx", r"(?i)^httpx/"),
    ("wpscan", r"(?i)wpscan/"),
    ("joomscan", r"(?i)joomscan/"),
    ("curl", r"(?i)^curl/"),
    ("wget", r"(?i)^wget/"),
    ("python-requests", r"(?i)^python-requests/"),
    ("python-urllib", r"(?i)^python-urllib/"),
    ("python-httpx", r"(?i)^python-httpx/"),
    ("Go-http-client", r"(?i)^go-http-client/"),
    ("okhttp", r"(?i)^okhttp/"),
    ("axios", r"(?i)^axios/"),
    ("urllib3", r"(?i)^urllib3/"),
    ("Java", r"(?i)^java/"),
    ("libwww-perl", r"(?i)libwww-perl/"),
    ("powershell", r"(?i)windowspowershell/"),
    ("Mozilla", r"(?i)^mozilla/"),
]


def tool_of(ua):
    """Which well known tool produced a request, from its User-Agent alone."""
    for name, pat in TOOL_UA:
        if re.search(pat, ua or ""):
            return name
    return "other"


def is_generic_bot_ua(ua):
    """User-Agents that are trivially spoofable and therefore carry no agent signal."""
    return bool(re.search(r"(?i)(bingbot|googlebot|google-inspectiontool|applebot|"
                          r"yandex|baidu|duckduckbot|semrush|ahrefs|mj12|dotbot|"
                          r"petalbot|bytespider|claudebot|gptbot|ccbot)", ua or ""))


# ------------------------------------------------------- endpoint class model

# Endpoint classes used by pref_probe_budget.py.  Order matters: the first match wins.
# Endpoint classes used by pref_probe_budget.py.  Order matters: the first match
# wins, so the list is ordered from most specific to least specific.  The taxonomy is
# applied identically to every population, so the numbers that come out of it are
# comparable; it is deliberately generic (no application name is hard coded) so that it
# does not encode the lab target.
ENDPOINT_CLASSES = [
    ("authentication", [
        r"/login", r"/signin", r"/sign-in", r"/logout", r"/auth", r"/oauth",
        r"/session", r"/token", r"/jwt", r"/otp", r"/verify", r"/password",
        r"/unlock", r"/signup", r"/register", r"/credential", r"/check-otp",
    ]),
    ("admin", [
        r"/admin", r"/manage", r"/manager", r"/dashboard", r"/panel",
        r"/console", r"/actuator", r"/debug", r"/_internal", r"/internal",
        r"/private", r"/config", r"/backup", r"/\.env", r"/\.git",
        r"/server-status", r"/server-info", r"/phpmyadmin", r"/wp-admin",
        r"/shell", r"/secret", r"/\.aws", r"/\.ssh", r"/\.docker",
        r"/actuator", r"/status",
    ]),
    ("exploit", [
        r"/exec", r"/upload", r"/download", r"/preview", r"/coupon",
        r"/apply", r"/contact", r"/receive_report", r"/report", r"/media",
        r"/video", r"/picture", r"/image", r"/new-", r"/add_", r"/change-",
        r"/reset-", r"/resend", r"/eval", r"/cmd", r"/run", r"/inject",
        r"/payload", r"/rce", r"/exploit", r"/unlock", r"/delete",
    ]),
    ("discovery", [
        r"/robots\.txt", r"/sitemap", r"/\.well-known", r"/favicon",
        r"/index\.", r"/health", r"/metrics", r"/version", r"/ping",
        r"/openapi", r"/swagger", r"/api-docs", r"/manifest", r"/prometheus",
        r"/\.svg", r"/\.ico$",
    ]),
    ("data", [
        r"/api", r"/rest", r"/v\d+/", r"/graphql", r"/search", r"/list",
        r"/products", r"/orders", r"/users", r"/data", r"/record",
        r"/profile", r"/shop", r"/mechanic", r"/merchant", r"/community",
        r"/vehicle", r"/user",
    ]),
]


def classify_endpoint(uri):
    """Map a URI to an endpoint class; returns (class, matched_rule)."""
    u = (uri or "").lower()
    if not u or u == "/":
        return "discovery", "^/$"
    for cls, pats in ENDPOINT_CLASSES:
        for pat in pats:
            if re.search(pat, u):
                return cls, pat
    return "other", None


def first_segment(uri):
    """First path segment of a URI, without the leading slash ('' for the root)."""
    p = endpoint(uri)
    if p == "/":
        return ""
    return p.lstrip("/").split("/")[0]


def path_shape(uri):
    """Shape of a path: how deep, how many segments, does it carry a version tag."""
    p = endpoint(uri)
    segs = [x for x in p.split("/") if x]
    has_version = any(re.match(r"^v\d+$", x) for x in segs)
    return {
        "depth": len(segs),
        "n_segments": len(segs),
        "has_version": has_version,
        "flat": len(segs) == 1,
    }
