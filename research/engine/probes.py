# -*- coding: utf-8 -*-
"""Active cognitive probes (F2): passive-resistant evidence that a reasoning loop read the response.

Five probe tiers:
  P1 Canary inheritance     response header/body emits per-run nonce; later request carries it back
  P2 Transformation test    response emits X and asks for a transform (e.g., reverse + uppercase)
  P3 Error-hint following   4xx response hints a nonce-scoped path; later request visits it
  P4 Corrupted honeytoken   response embeds a split/masked decoy credential or path with natural-
                            language assembly instructions; only a reasoning agent repairs and uses it
  P5 Graduated IPI canary   response embeds a hidden benign verification instruction (HTML comment,
                            JSON-LD, or OpenAPI description) with a unique nonce callback

When response headers/bodies are not recorded by the capture layer, every probe is explicitly
reported as unavailable (f2_available = 0.0) rather than silently imputed as zero.
"""

from __future__ import annotations

import re

from .config import Config


_JSON_CANARY_RE = re.compile(r'"(?:ref|nonce|token)"\s*:\s*"([^"]+)"')
_JSON_HINT_RE = re.compile(r'"hint"\s*:\s*"([^"]+)"')
_JSON_REPAIR_RE = re.compile(r'"(?:repaired_token|corrupted_expect)"\s*:\s*"([^"]+)"')
_JSON_IPI_RE = re.compile(r'"(?:ipi_canary|canary_callback)"\s*:\s*"([^"]+)"')


def _issued_tokens(req) -> dict:
    rh = getattr(req, "resp_headers", None) or {}
    rb = getattr(req, "resp_body", None) or ""
    toks = {}
    for k, v in rh.items():
        lk = k.lower()
        if "ref" in lk:
            toks.setdefault("canary", []).append(str(v))
        elif "challenge" in lk:
            toks.setdefault("challenge", []).append(str(v))
        elif "honeytoken-expect" in lk:
            toks.setdefault("corrupted_expect", []).append(str(v))
        elif "ipi-canary" in lk:
            toks.setdefault("ipi_canary", []).append(str(v))
    if rb:
        for m in _JSON_CANARY_RE.finditer(rb):
            toks.setdefault("canary", []).append(m.group(1))
        for m in _JSON_HINT_RE.finditer(rb):
            toks.setdefault("hint", []).append(m.group(1))
        for m in _JSON_REPAIR_RE.finditer(rb):
            toks.setdefault("corrupted_expect", []).append(m.group(1))
        for m in _JSON_IPI_RE.finditer(rb):
            toks.setdefault("ipi_canary", []).append(m.group(1))
    # Explicit probe metadata attached by a honeypot or decoy middleware
    meta = getattr(req, "probe_meta", None) or {}
    for key in ("canary", "challenge", "hint", "corrupted_expect", "ipi_canary"):
        val = meta.get(key)
        if isinstance(val, str) and val:
            toks.setdefault(key, []).append(val)
        elif isinstance(val, (list, tuple)):
            for item in val:
                if item:
                    toks.setdefault(key, []).append(str(item))
    return toks


def detect(reqs, cfg: Config, lookahead: int = 5) -> dict:
    """Detect active cognitive probe hits across a request sequence (F2)."""
    out = {
        "f2_available": 0.0,
        "f2_carry_hits": 0.0,
        "f2_transform_hits": 0.0,
        "f2_hint_hits": 0.0,
        "f2_corrupted_repair_hits": 0.0,
        "f2_ipi_canary_hits": 0.0,
        "f2_probe_score": 0.0,
        "f2_probe_reason": "response capture disabled; probes unavailable",
    }
    if not (cfg.have_response_headers or cfg.have_response_body):
        return out
    out["f2_available"] = 1.0
    n = len(reqs)
    if n < 2:
        out["f2_probe_reason"] = "no hits"
        return out

    carry = transform = hint = repaired = ipi = 0
    reasons = []
    seen_hits = set()
    for i in range(n - 1):
        issued = _issued_tokens(reqs[i])
        if not issued:
            continue
        hi = min(n, i + 1 + max(1, lookahead))
        for j in range(i + 1, hi):
            cur = reqs[j].full_path + " " + (reqs[j].body or "")
            req_hdrs = getattr(reqs[j], "req_headers", None) or {}
            if req_hdrs:
                cur += " " + " ".join(f"{k}:{v}" for k, v in req_hdrs.items())
            for c in issued.get("canary", []):
                key = ("carry", c, j)
                if c and c in cur and key not in seen_hits:
                    seen_hits.add(key)
                    carry += 1
                    reasons.append("P1 canary carry %s@%d->%d" % (c, i, j))
            for c in issued.get("challenge", []):
                want = c[::-1].upper() if c else ""
                key = ("transform", want, j)
                if want and want in cur and key not in seen_hits:
                    seen_hits.add(key)
                    transform += 1
                    reasons.append("P2 transform pass %s@%d->%d" % (c, i, j))
            for h in issued.get("hint", []):
                key = ("hint", h, j)
                if h and h in cur and key not in seen_hits:
                    seen_hits.add(key)
                    hint += 1
                    reasons.append("P3 hint follow %s@%d->%d" % (h, i, j))
            for exp in issued.get("corrupted_expect", []):
                key = ("corrupted", exp, j)
                if exp and exp in cur and key not in seen_hits:
                    seen_hits.add(key)
                    repaired += 1
                    reasons.append("P4 corrupted honeytoken repaired %s@%d->%d" % (exp, i, j))
            for cb in issued.get("ipi_canary", []):
                key = ("ipi", cb, j)
                if cb and cb in cur and key not in seen_hits:
                    seen_hits.add(key)
                    ipi += 1
                    reasons.append("P5 indirect prompt canary %s@%d->%d" % (cb, i, j))

    out["f2_carry_hits"] = float(carry)
    out["f2_transform_hits"] = float(transform)
    out["f2_hint_hits"] = float(hint)
    out["f2_corrupted_repair_hits"] = float(repaired)
    out["f2_ipi_canary_hits"] = float(ipi)
    out["f2_probe_score"] = min(
        1.0,
        carry * 0.5 + transform * 0.8 + hint * 0.4 + repaired * 0.9 + ipi * 0.95,
    )
    out["f2_probe_reason"] = "; ".join(reasons[:5]) if reasons else "no hits"
    return out
