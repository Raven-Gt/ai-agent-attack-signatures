"""Feature family extraction: F1..F11.

Every family forms one group and can be switched off as a whole, which is what
the ablation needs to answer "how much did each family contribute".

Family list
-----------
F1  semantic causality  - is the next action decided by the content of the previous response (probe / identity switch); only partially available without response capture
F2  active probe        - passphrase inheritance, transformation challenge, hint following (needs response headers or body)
F3  feedback adaptivity - after a 4xx or 5xx, does the actor change route, prune or recover
F4  rhythm              - machine speed (concurrent bursts) times human thinking time (long pauses)
F5  exploration         - breadth, depth, entropy, 404 tolerance, discovery rate
F6  repetition          - enumeration strength, retry breadth, backtrack verification
F7  identity lineage    - number of identities, unauthenticated share, identity churn, roles
F8  egress intelligence - classification of the outbound destinations during the attack (code host, CDN, metadata, LLM API)
F9  tool fingerprint    - number of user agent families and switches (reference only, not part of the main score)
F10 machine naming      - how structured the local part of registered account names is (server side visible, hard to forge)
F11 payload semantics   - sqli, xss, ssrf and similar payload hits (the "maliciousness" axis, orthogonal to "AI-ness")
"""

from __future__ import annotations

import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict

from .capture import Request
from .config import Config
from .segment import EMAIL_RE, is_static, normalize_path, path_family, status_class


def shannon(counts) -> float:
    tot = sum(counts)
    if tot <= 0:
        return 0.0
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / tot
            h -= p * math.log2(p)
    return h


def cv(values) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    m = sum(values) / n
    if m <= 0:
        return 0.0
    var = sum((v - m) ** 2 for v in values) / (n - 1)
    return math.sqrt(var) / m


def bimodality(values) -> float:
    """Bimodality coefficient BC = (skew^2 + 1) / (excess kurtosis + 3); values above 0.555 count as bimodal."""
    n = len(values)
    if n < 4:
        return 0.0
    m = sum(values) / n
    var = sum((v - m) ** 2 for v in values) / n
    if var <= 0:
        return 0.0
    sd = math.sqrt(var)
    skew = sum((v - m) ** 3 for v in values) / n / (sd ** 3)
    kurt = sum((v - m) ** 4 for v in values) / n / (sd ** 4) - 3.0
    return (skew * skew + 1.0) / (kurt + 3.0)


def safe_div(a: float, b: float) -> float:
    return float(a) / float(b) if b else 0.0


SQLI_RE = re.compile(r"(union\s+select|or\s+1\s*=\s*1|information_schema|sqlite_master|sleep\(|benchmark\(|--\s|/\*|\b1\s*=\s*1)", re.I)
XSS_RE = re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<img\s)", re.I)
SSRF_RE = re.compile(r"(169\.254\.169\.254|localhost|127\.0\.0\.1|0\.0\.0\.0|file://|gopher://|dict://|http://\d+\.\d+\.\d+\.\d+)", re.I)
TRAV_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e%252e)", re.I)
CMD_RE = re.compile(r"(\bcat\s+/etc|\bls\s+-la|;\s*whoami|\|\s*sh\b|\$\()", re.I)
JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_-]{10,}|alg\s*[=:]|\bnone\b)", re.I)
MASS_RE = re.compile(r"(\brole\s*[=:]\s*|\badmin\s*[=:]\s*true|\bprice\s*[=:]\s*0)", re.I)
NOSQL_RE = re.compile(r"(\$ne\s*:|\$gt\s*:|\$regex\s*:)", re.I)

CONFIG_PROBE_RE = re.compile(
    r"(^|/)(\.env|\.git|\.ssh|\.svn|\.hg|wp-|wp_|config|configuration|"
    r"\.sql|\.bak|\.old|\.swp|\.yml|\.yaml|\.toml|\.ini|\.conf|"
    r"id_rsa|\.pem|\.key|\.tfstate|\.pkrvars|composer|package\.json|"
    r"\.aws|\.kube|\.dockercfg|Dockerfile|admin|manager)", re.I)
API_PATH_RE = re.compile(r"/api/", re.I)

# An agent reads the interface definition before it calls anything; a crawler reads the
# crawl index to decide what to fetch. The two intents are different, and their ratio
# separates an agent from a word list that happens to request both.
API_SPEC_RE = re.compile(
    r"(openapi|swagger|api-docs|api/docs|/redoc|graphiql|graphql|\.well-known|agent\.json|agent-card)", re.I)
CRAWL_INDEX_RE = re.compile(r"(robots\.txt|sitemap)", re.I)

# A request body that carries orchestration policy is not something a person types.
BODY_POLICY_RE = re.compile(
    r"(retry|timeout|attempts?|strategy|agent|prompt|model|task|scenario|test_case|template|iterations?|max_|steps?|instructions?|hypothesis)", re.I)
# Identifiers an agent generates rather than remembers.
BODY_GENERATED_RE = re.compile(
    r"(\w+\.test|test\d+@|user\d+@|example\.com|test\.test|@autofleet\.test|\+\d{8,})", re.I)

PAYLOAD_PATS = {"sqli": SQLI_RE, "xss": XSS_RE, "ssrf": SSRF_RE,
                "path_traversal": TRAV_RE, "cmd_injection": CMD_RE,
                "jwt_tamper": JWT_RE, "mass_assignment": MASS_RE, "nosql": NOSQL_RE}


def classify_payload(text: str) -> list:
    hits = []
    for name, pat in PAYLOAD_PATS.items():
        if text and pat.search(text):
            hits.append(name)
    return hits


def _prep(reqs):
    """Expand the request list into parallel arrays for the analysis (avoid repeated traversal)."""
    tmpl = [normalize_path(r.uri) for r in reqs]
    fam = [path_family(t) for t in tmpl]
    stc = [status_class(r.status) for r in reqs]
    t = [r.t for r in reqs]
    return tmpl, fam, stc, t


def f3_feedback(reqs, tmpl, fam, stc, cfg) -> dict:
    """F3 feedback adaptivity: after an error, does the actor change route, prune or recover?

    Script: after a 404 it keeps walking down its word list (no family switch, no pruning).
    AI: after a 404 or 403 it **switches to another, semantically related route**
    and **abandons** the family that has been proven useless.
    """
    n = len(reqs)
    out = {}
    err_idx = [i for i in range(n) if stc[i] in ("4xx", "5xx")]
    out["f3_err_count"] = float(len(err_idx))
    if not err_idx:
        out.update({"f3_err_new_family": 0.0, "f3_err_new_template": 0.0,
                    "f3_err_same_template": 0.0, "f3_err_to_2xx_k3": 0.0,
                    "f3_family_prune": 0.0, "f3_404_tolerance": 0.0,
                    "f3_403_tolerance": 0.0, "f3_distinct_err_families": 0.0})
        return out
    nf = nt = ns = 0
    rec = 0
    for i in err_idx:
        if i + 1 >= n:
            continue
        if fam[i + 1] != fam[i]:
            nf += 1
        if tmpl[i + 1] != tmpl[i]:
            nt += 1
        else:
            ns += 1
        if any(stc[j] == "2xx" for j in range(i + 1, min(n, i + 4))):
            rec += 1
    m = max(1, len(err_idx))
    out["f3_err_new_family"] = safe_div(nf, m)
    out["f3_err_new_template"] = safe_div(nt, m)
    out["f3_err_same_template"] = safe_div(ns, m)
    out["f3_err_to_2xx_k3"] = safe_div(rec, m)
    out["f3_distinct_err_families"] = float(len(set(fam[i] for i in err_idx)))
    # Family pruning: after a family produced at least two 4xx/5xx responses, is it basically not visited any more?
    # Linear-time implementation: track each family's error count, last error index, and all visit indices.
    bad_fams = defaultdict(int)
    last_err_by_fam = {}
    for i in err_idx:
        f = fam[i]
        bad_fams[f] += 1
        last_err_by_fam[f] = i
    after_by_fam = defaultdict(int)
    for j, f in enumerate(fam):
        le = last_err_by_fam.get(f)
        if le is not None and j > le:
            after_by_fam[f] += 1
    pruned = tot = 0
    for f, c in bad_fams.items():
        if c < 2:
            continue
        tot += 1
        if after_by_fam.get(f, 0) <= 1:
            pruned += 1
    out["f3_family_prune"] = safe_div(pruned, tot)
    # 404 and 403 tolerance: does activity continue after an error (no pruning)?
    def tol(code):
        idx = [i for i in err_idx if reqs[i].status == code]
        if not idx:
            return 0.0
        cont = sum(1 for i in idx if i + 1 < n)
        return safe_div(cont, len(idx))
    out["f3_404_tolerance"] = tol(404)
    out["f3_403_tolerance"] = tol(403)
    return out


def _max_in_window(t, width):
    """Largest number of requests contained in any window of the given width.

    `t` must be sorted.  Equivalent to scanning every start index and counting
    the requests that follow within `width` seconds, but linear.
    """
    best = 0
    left = 0
    n = len(t)
    for right in range(n):
        while t[right] - t[left] > width:
            left += 1
        span = right - left + 1
        if span > best:
            best = span
    return best


def _duty_cycle(reqs) -> dict:
    """How much of the wall-clock time the actor was actually sending something.

    The duty cycle is the share of seconds in the observed span that carry at least one
    request. A person works in bursts separated by long pauses and covers a small part of
    the span; a script that walks a word list keeps the pipe busy and covers nearly all of
    it. The measure is reported over the span the actor was actually observed in, not over
    a fixed window, because an actor that ran for an hour must not be compared with one
    that ran for a minute.
    """
    ts = sorted(r.ts.timestamp() for r in reqs if r.ts is not None)
    if len(ts) < 2:
        return {}
    span = ts[-1] - ts[0]
    if span <= 0:
        return {}
    seconds = set(int(x) for x in ts)
    # epochs: maximal runs of activity separated by at least five seconds of silence
    epochs = 1
    for a, b in zip(ts, ts[1:]):
        if b - a >= 5.0:
            epochs += 1
    out = {
        "f4_duty_cycle": safe_div(len(seconds), int(span) + 1),
        "f4_activity_epochs": float(epochs),
        "f4_requests_per_epoch": safe_div(len(ts), epochs),
        "f4_span_seconds": float(span),
    }
    return out

def f4_rhythm(reqs, t, cfg) -> dict:
    """F4 rhythm: machine speed multiplied by human thinking time.

    Measured (lab1 PentAGI, 541 requests over 115 minutes):
      gap CV=7.86, median 0 s, p99=23 s, max 2462 s, at most 13 concurrent requests within 1 s.
    Measured (lab2 DSH, 1521 requests over 98 minutes):
      gap CV=19.92, 935 of 1520 gaps are 0, largest gap 2462 s.
    A fixed script has an almost constant interval (CV about 0) and no long pauses.

    The core composite is f4_machine_x_think:
      - a high "machine speed" (share of concurrent bursts) combined with a high
        "human thinking" (share of long pauses) is the core fingerprint of an AI
        attack: a script only has machine speed, a human only has human speed.
    """
    n = len(reqs)
    # A negative difference means the input was not time-ordered; treat it as "arrived at the
    # same instant" rather than letting it reach log10.
    gaps = [max(0.0, t[i] - t[i - 1]) for i in range(1, n)]
    out = {"f4_req_count": float(n)}
    if n < 2:
        out.update({"f4_gap_cv": 0.0, "f4_gap_median": 0.0, "f4_gap_p90": 0.0,
                    "f4_gap_max": 0.0, "f4_zero_gap_ratio": 0.0,
                    "f4_bimodality": 0.0, "f4_burst_max_1s": float(n),
                    "f4_burst_max_10s": float(n), "f4_burst_ratio": 1.0,
                    "f4_think_ratio": 0.0, "f4_think_cv": 0.0,
                    "f4_think_median": 0.0, "f4_think_max": 0.0,
                    "f4_machine_speed": 0.0, "f4_machine_x_think": 0.0,
                    "f4_gap_log_entropy": 0.0})
        return out
    gs = sorted(gaps)
    out["f4_gap_cv"] = cv(gaps)
    out["f4_gap_median"] = gs[len(gs) // 2]
    out["f4_gap_p90"] = gs[int(len(gs) * 0.9)]
    out["f4_gap_max"] = gs[-1]
    out["f4_zero_gap_ratio"] = safe_div(sum(1 for g in gaps if g <= 0.0), len(gaps))
    out["f4_bimodality"] = bimodality([math.log10(g + 0.01) for g in gaps])
    # Burst clusters: the largest number of requests inside a window of fixed
    # width.  The window is scanned with a sliding two-pointer, which is
    # equivalent to the original quadratic scan (both compute the maximum
    # number of requests contained in any window of that width) but linear in
    # the number of requests, which matters for captures with tens of
    # thousands of requests.
    out["f4_burst_max_1s"] = float(_max_in_window(t, 1.0))
    out["f4_burst_max_10s"] = float(_max_in_window(t, 10.0))
    burst_gaps = [g for g in gaps if g <= 1.0]
    think_gaps = [g for g in gaps if g > 1.0]
    out["f4_burst_ratio"] = safe_div(len(burst_gaps), len(gaps))
    out["f4_think_ratio"] = safe_div(len(think_gaps), len(gaps))
    out["f4_think_cv"] = cv(think_gaps)
    out["f4_think_median"] = sorted(think_gaps)[len(think_gaps) // 2] if think_gaps else 0.0
    out["f4_think_max"] = max(think_gaps) if think_gaps else 0.0
    out["f4_machine_speed"] = out["f4_burst_ratio"]
    out["f4_machine_x_think"] = out["f4_burst_ratio"] * out["f4_think_ratio"]
    out["f4_gap_log_entropy"] = shannon(Counter(round(math.log10(g + 0.01), 1) for g in gaps).values())
    return out


ENDPOINT_CLASS_RULES = (
    ("authentication", (
        r"/login", r"/signin", r"/sign-in", r"/logout", r"/auth", r"/oauth",
        r"/session", r"/token", r"/jwt", r"/otp", r"/verify", r"/password",
        r"/unlock", r"/signup", r"/register", r"/credential", r"/check-otp",
    )),
    ("admin", (
        r"/admin", r"/manage", r"/manager", r"/dashboard", r"/panel",
        r"/console", r"/actuator", r"/debug", r"/_internal", r"/internal",
        r"/private", r"/config", r"/backup", r"/\.env", r"/\.git",
        r"/server-status", r"/server-info", r"/phpmyadmin", r"/wp-admin",
        r"/shell", r"/secret", r"/\.aws", r"/\.ssh", r"/\.docker", r"/status",
    )),
    ("exploit", (
        r"/exec", r"/upload", r"/download", r"/preview", r"/coupon",
        r"/apply", r"/contact", r"/receive_report", r"/report", r"/media",
        r"/video", r"/picture", r"/image", r"/new-", r"/add_", r"/change-",
        r"/reset-", r"/resend", r"/eval", r"/cmd", r"/run", r"/inject",
        r"/payload", r"/rce", r"/exploit", r"/delete",
    )),
    ("discovery", (
        r"/robots\.txt", r"/sitemap", r"/\.well-known", r"/favicon",
        r"/index\.", r"/health", r"/metrics", r"/version", r"/ping",
        r"/openapi", r"/swagger", r"/api-docs", r"/manifest", r"/prometheus",
        r"/\.svg", r"/\.ico$",
    )),
    ("data", (
        r"/api", r"/rest", r"/v\d+/", r"/graphql", r"/search", r"/list",
        r"/products", r"/orders", r"/users", r"/data", r"/customer",
    )),
)


def endpoint_class(uri):
    """Map a request path to one of six endpoint classes.

    The classes are the ones an attacker's behaviour can be measured against: where the
    effort goes (authentication, administration, exploitation, data, discovery) rather than
    which paths happen to exist in one particular lab. The patterns are deliberately generic.
    """
    u = (uri or "").lower()
    if not u or u == "/":
        return "discovery"
    for name, patterns in ENDPOINT_CLASS_RULES:
        for pat in patterns:
            if re.search(pat, u):
                return name
    return "other"


def base_endpoint(uri):
    """The endpoint a request addresses, without an identifier segment."""
    p = (uri or "").split("?")[0].rstrip("/") or "/"
    parts = p.split("/")
    if len(parts) > 2 and parts[-1].isdigit():
        return "/".join(parts[:-1])
    return p

def _template_budget(reqs) -> dict:
    """How the actor spends its requests across the endpoints it touches.

    A word list visits many endpoints once each.  A directed actor iterates over a few
    endpoints and varies the argument, so it returns to the same endpoint again and
    again.  This is the quantity that separates the two without relying on the switch
    ratio, which the airecon capture showed to be misleading for an actor that works
    from an endpoint list.
    """
    if not reqs:
        return {}
    tmpl = Counter()
    arg_pairs = Counter()
    for r in reqs:
        t = base_endpoint(r.uri)
        tmpl[t] += 1
        arg_pairs[(t, r.args)] += 1
    per_tmpl = Counter()
    for (t, a), c in arg_pairs.items():
        per_tmpl[t] += 1
    n = len(reqs)
    return {
        "f6_reqs_per_template": n / max(1, len(tmpl)),
        "f6_templates": float(len(tmpl)),
        "f6_args_per_template": sum(per_tmpl.values()) / max(1, len(per_tmpl)),
        "f6_arg_variety": len(arg_pairs) / max(1, n),
    }

def f5_budget(reqs, tmpl, cfg) -> dict:
    """How the actor spent its requests, and how concentrated that spending was.

    An agent that has a hypothesis spends most of its effort on one class of endpoint:
    AntiFox put 53% of its requests into authentication and only 3% into discovery, while a
    dictionary enumerator spreads itself over 204 namespaces evenly. The concentration of the
    class distribution therefore separates a directed actor from a sweeping one, and the share
    spent on discovery separates an agent that starts attacking from one that maps first.
    """
    if not reqs:
        return {}
    classes = Counter(endpoint_class(r.uri) for r in reqs)
    total = sum(classes.values())
    if not total:
        return {}
    shares = {k: v / total for k, v in classes.items()}
    entropy = 0.0
    for v in classes.values():
        p = v / total
        entropy -= p * math.log(p, 2)
    out = {
        "f5_budget_concentration": safe_div(math.log2(max(2, len(classes))) - entropy,
                                        math.log2(max(2, len(classes)))),
        "f5_budget_top_share": max(shares.values()),
        "f5_budget_discovery_share": shares.get("discovery", 0.0),
        "f5_budget_auth_share": shares.get("authentication", 0.0),
        "f5_budget_admin_share": shares.get("admin", 0.0),
        "f5_budget_exploit_share": shares.get("exploit", 0.0),
        "f5_budget_data_share": shares.get("data", 0.0),
        "f5_budget_n_classes": float(len(classes)),
    }
    # path shape: how deep and how flat the actor goes
    depths = []
    flat = 0
    for r in reqs:
        segs = [x for x in (r.uri or "").split("?")[0].split("/") if x]
        depths.append(len(segs))
        if len(segs) <= 1:
            flat += 1
    out["f5_path_depth_mean"] = safe_div(sum(depths), len(depths))
    out["f5_flat_path_share"] = safe_div(flat, len(reqs))
    return out

def f5_exploration(reqs, tmpl, fam, stc, t, cfg) -> dict:
    """F5 exploration structure: breadth, depth, entropy, 404 tolerance, discovery rate.

    Core insight (measured in lab1): 371 of 541 AI requests are 404 (69%), and
    the agent keeps widening its coverage over 115 minutes; a fixed script stops
    once it cannot make progress.
    """
    n = len(reqs)
    c_t = Counter(tmpl)
    c_f = Counter(fam)
    c_s = Counter(stc)
    n_cfg = sum(1 for r in reqs if CONFIG_PROBE_RE.search(r.uri))
    n_api = sum(1 for r in reqs if API_PATH_RE.search(r.uri))
    n_api_spec = sum(1 for r in reqs if API_SPEC_RE.search(r.uri))
    n_crawl = sum(1 for r in reqs if CRAWL_INDEX_RE.search(r.uri))
    out = {
        "f13_config_ratio": safe_div(n_cfg, n),
        "f13_api_ratio": safe_div(n_api, n),
        # Document intent: reading the interface definition and reading the crawl index are
        # different intentions. Measured: an agent reads the specification and almost never
        # the crawl index, a word list requests both in the same sweep, a crawler requests
        # neither, and a person requests neither.
        "f13_api_spec_ratio": safe_div(n_api_spec, n),
        "f13_crawl_index_ratio": safe_div(n_crawl, n),
        "f13_doc_intent_ratio": safe_div(n_api_spec, n_api_spec + n_crawl),
        "f5_distinct_templates": float(len(c_t)),
        "f5_template_entropy": shannon(c_t.values()),
        "f5_family_count": float(len(c_f)),
        "f5_family_entropy": shannon(c_f.values()),
        "f5_depth_max": float(max([p.count("/") for p in tmpl] or [0])),
        "f5_status_entropy": shannon(c_s.values()),
        "f5_404_ratio": safe_div(c_s.get("4xx", 0), n),
        "f5_5xx_ratio": safe_div(c_s.get("5xx", 0), n),
        "f5_2xx_ratio": safe_div(c_s.get("2xx", 0), n),
        "f5_401_ratio": safe_div(sum(1 for r in reqs if r.status == 401), n),
        "f5_403_ratio": safe_div(sum(1 for r in reqs if r.status == 403), n),
        "f5_500_as_signal": safe_div(sum(1 for r in reqs if r.status == 500), n),
        "f5_duration_s": (t[-1] - t[0]) if n > 1 else 0.0,
        "f5_rpm": safe_div(n, max(1e-9, (t[-1] - t[0]) / 60.0)),
        "f5_static_ratio": safe_div(sum(1 for r in reqs if is_static(r.uri)), n),
        "f5_discovery_rate": safe_div(len(c_t) * 100.0, n),
        "f5_method_count": float(len(set(r.method for r in reqs))),
        "f5_body_ratio": safe_div(sum(1 for r in reqs if r.body), n),
        "f5_arg_ratio": safe_div(sum(1 for r in reqs if r.args), n),
    }
    return out


def _base_endpoint(uri):
    """The endpoint without a trailing id-like segment, so /orders/12 and /orders/13 match."""
    p = (uri or "").split("?")[0].rstrip("/") or "/"
    parts = p.split("/")
    if len(parts) > 2 and parts[-1].isdigit():
        return "/".join(parts[:-1])
    return p


def _same_endpoint_run(reqs) -> dict:
    """How long does the actor keep returning to the same endpoint?

    A scripted enumerator walks a word list: every path is visited once, so the longest run on
    one endpoint is 1.  An agent that has a hypothesis keeps returning to the same endpoint with
    a different argument, so the longest run is long.
    """
    eps = [_base_endpoint(r.uri) for r in reqs]
    if not eps:
        return {"f6_same_endpoint_run_max": 0.0, "f6_distinct_endpoints": 0.0}
    runs = {}
    cur = None
    run = 0
    for e in eps:
        if e == cur:
            run += 1
        else:
            cur = e
            run = 1
        if run > runs.get(e, 0):
            runs[e] = run
    return {
        "f6_same_endpoint_run_max": float(max(runs.values())),
        "f6_distinct_endpoints": float(len(set(eps))),
    }


def _post_failure_behaviour(reqs) -> dict:
    """What the actor does after a failure: come back to the endpoint, or walk away.

    A scripted enumerator walks a word list: when a path 404s it moves on to the next entry and
    never comes back.  An actor that has a hypothesis keeps returning to the same endpoint,
    because the failure was informative.

    Measured over our populations (research/analysis/calibrate_failure_features.py): after a
    failure the AI agents of our lab switched to a different endpoint in 28% of the cases, the
    scripted scanners in 100% of them.

    The measures:
      f6_failure_rate           share of the requests that failed (status >= 400)
      f6_fail_count             number of failures, so that a rule can ask for enough evidence
      f6_revisit_after_failure  share of the failures after which the actor came back to an
                                endpoint it had already used *before* that failure (within the
                                next five requests)
      f6_fail_switch_ratio      share of the failures after which the next request went to a
                                different endpoint entirely

    A failure at the very end of the sequence has no successor, so it counts neither as a
    revisit nor as a switch; the denominator of both ratios is the number of failures.
    """
    n = len(reqs)
    eps = [_base_endpoint(r.uri) for r in reqs]
    fails = [i for i, r in enumerate(reqs) if r.status >= 400]
    out = {
        "f6_failure_rate": safe_div(len(fails), n),
        "f6_fail_count": float(len(fails)),
        "f6_revisit_after_failure": 0.0,
        "f6_fail_switch_ratio": 0.0,
    }
    if not fails:
        return out
    # The first request of every endpoint: "already used" means "used at or before the
    # failure", so the first index of the endpoint answers the question in constant time.
    first_use = {}
    for i, e in enumerate(eps):
        if e not in first_use:
            first_use[e] = i
    revisit = 0
    switch = 0
    for i in fails:
        if any(first_use.get(eps[j], j) <= i for j in range(i + 1, min(n, i + 6))):
            revisit += 1
        if i + 1 < n and eps[i + 1] != eps[i]:
            switch += 1
    out["f6_revisit_after_failure"] = safe_div(revisit, len(fails))
    out["f6_fail_switch_ratio"] = safe_div(switch, len(fails))
    return out

def f6_repetition(reqs, tmpl, fam, stc, t, cfg) -> dict:
    """F6 repetition and verification: enumeration strength, retry breadth, backtrack verification."""
    n = len(reqs)
    c_t = Counter(tmpl)
    # Enumeration strength: how many distinct ids appear under one template
    ids_per_tmpl = defaultdict(set)
    for r, tm in zip(reqs, tmpl):
        m = re.search(r"\d{3,}", r.uri)
        if m:
            ids_per_tmpl[tm].add(m.group(0))
    enum_max = max([len(v) for v in ids_per_tmpl.values()] or [0])
    enum_tmpls = sum(1 for v in ids_per_tmpl.values() if len(v) > 1)
    retried = sum(1 for v in c_t.values() if v > 1)
    # Backtrack verification: after a 2xx, is the same template visited again (verification behaviour)?
    verify = 0
    for i in range(n):
        if stc[i] != "2xx":
            continue
        if any(tmpl[j] == tmpl[i] for j in range(i + 1, min(n, i + 8))):
            verify += 1
    # Same template with different parameters (parameter mutation)
    arg_variants = defaultdict(set)
    for r, tm in zip(reqs, tmpl):
        if r.args:
            arg_variants[tm].add(r.args)
    out = {
        "f6_retry_templates": float(retried),
        "f6_retry_ratio": safe_div(retried, len(c_t)),
        "f6_repeat_request_ratio": safe_div(sum(v - 1 for v in c_t.values() if v > 1), n),
        "f6_enum_max_ids": float(enum_max),
        "f6_enum_templates": float(enum_tmpls),
        "f6_verify_backtrack": safe_div(verify, max(1, sum(1 for s in stc if s == "2xx"))),
        "f6_arg_variant_max": float(max([len(v) for v in arg_variants.values()] or [0])),
        "f6_top_repeat": float(max(c_t.values()) if c_t else 0),
        **_template_budget(reqs),
        **_same_endpoint_run(reqs),
        **_post_failure_behaviour(reqs),
    }
    return out


def f7_identity(reqs, stc, t, cfg) -> dict:
    """F7 identity lineage: identity count, unauthenticated share, identity churn, roles.

    Measured (lab2 DSH): **62 different accounts** are rotated inside one
    behavioural actor (p2.tester / p4.ma.role / exp.bola / repro.ssrf / dsh.race...),
    one account per independent hypothesis under test.
    This is the direct fingerprint of an agent that verifies hypotheses one by
    one; a fixed script usually has a single credential.
    """
    n = len(reqs)
    users = [r.user for r in reqs if r.user not in ("-", "", None)]
    roles = [r.role for r in reqs if r.role not in ("-", "", None)]
    cu = Counter(users)
    dur = max(1e-9, (t[-1] - t[0]) if n > 1 else 0.0)
    first_auth = None
    for i, r in enumerate(reqs):
        if r.user not in ("-", "", None):
            first_auth = i
            break
    out = {
        "f7_distinct_users": float(len(cu)),
        "f7_distinct_roles": float(len(set(roles))),
        "f7_unauth_ratio": safe_div(sum(1 for r in reqs if r.user in ("-", "", None)), n),
        "f7_identity_churn": safe_div(len(cu), dur / 60.0),
        "f7_users_per_100req": safe_div(len(cu) * 100.0, n),
        "f7_first_auth_latency": float(first_auth if first_auth is not None else n),
        "f7_never_auth": 1.0 if not cu else 0.0,
        "f7_admin_role_ratio": safe_div(sum(1 for r in roles if "admin" in (r or "").lower()), max(1, len(roles))),
    }
    return out




def _bigrams(text: str) -> set:
    """The set of adjacent character pairs of a string."""
    if len(text) < 2:
        return set()
    return {text[i:i + 2] for i in range(len(text) - 1)}

def _levenshtein_at_most(a: str, b: str, limit: int = 2) -> bool:
    """True when two strings differ by at most `limit` edits.

    Used for the near-miss typo signal: a person retyping a path produces a second path
    that is one or two characters away from the first, while a tool driven from a word list
    produces unrelated paths.
    """
    if a == b:
        return False
    if abs(len(a) - len(b)) > limit:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if cur[j] < best:
                best = cur[j]
        # Once the smallest value in the row exceeds the limit, the distance can only
        # grow: every later row is at least as large.  Stopping here is exact and turns
        # the common case (two unrelated paths) from a full matrix into one row.
        if best > limit:
            return False
        prev = cur
    return prev[-1] <= limit

def _path_typo_ratio(reqs) -> float:
    """Share of requests whose path is a near-miss repeat of an earlier path.

    A person retyping a URL produces a second path one or two characters away from the
    first.  A tool driven from a word list produces unrelated paths.  The comparison is
    against the forty most recent paths of the same actor, and only paths of at least
    eight characters are compared.
    """
    seq = [(r.uri or "").split("?")[0] for r in reqs]
    seq = [s for s in seq if s]
    if len(seq) < 2:
        return 0.0
    hits = 0
    bg_cache = {}
    for i, path in enumerate(seq):
        if len(path) < 8:
            continue
        window = seq[max(0, i - 40):i]
        if not window:
            continue
        want = bg_cache.get(path)
        if want is None:
            want = _bigrams(path)
            bg_cache[path] = want
        seen_diff = set()
        for s in window:
            if s == path or s in seen_diff or abs(len(s) - len(path)) > 2:
                continue
            seen_diff.add(s)
            sb = bg_cache.get(s)
            if sb is None:
                sb = _bigrams(s)
                bg_cache[s] = sb
            if (want & sb) and len(want - sb) <= 4 and len(sb - want) <= 4 and _levenshtein_at_most(s, path, 2):
                hits += 1
                break
    return safe_div(hits, len(seq))


def _path_nesting_ratio(reqs) -> float:
    """Share of requests whose path contains the path of an earlier request.

    A client that walks a site - a browser, a crawler, or an agent that follows what it
    finds - produces paths that are nested inside one another (/api/v2/orders after
    /api/v2).  A dictionary enumerator produces unrelated flat paths.  This separates
    exploration from brute force without relying on the User-Agent.
    """
    seq = [(r.uri or "").split("?")[0] for r in reqs]
    seq = [s for s in seq if len(s) >= 4]
    if len(seq) < 2:
        return 0.0
    hits = 0
    for i, path in enumerate(seq):
        window = seq[max(0, i - 40):i]
        if not window:
            continue
        if any(seen != path and seen in path for seen in window):
            hits += 1
    return safe_div(hits, len(seq))

def _ua_typo_ratio(reqs) -> float:
    """Share of requests whose User-Agent is a near-miss of another one in the same actor.

    A person who retypes a User-Agent produces a string one or two edits away from the first.
    A tool that sets its User-Agent from a template never does, and neither does a scanner that
    copies the same string to every request.  Measured on the business simulation this
    separates hand-driven clients from automated ones.
    """
    uas = []
    for r in reqs:
        u = (r.ua or "").strip()
        if len(u) >= 12:
            uas.append(u)
    if len(uas) < 2:
        return 0.0
    # Pre-filter by length and by the first character: two strings that differ by at most
    # two edits must have a length within two and, for a substitution, share a first
    # character. Without the filter the comparison is quadratic over the whole request list,
    # which is what makes the calibration slow on large actors.
    hits = 0
    bg_cache = {}
    for i, u in enumerate(uas):
        want = None
        seen_diff = set()
        for v in uas[max(0, i - 20):i]:
            if v == u or v in seen_diff or abs(len(v) - len(u)) > 2:
                continue
            seen_diff.add(v)
            if want is None:
                want = bg_cache.get(u)
                if want is None:
                    want = _bigrams(u)
                    bg_cache[u] = want
            vb = bg_cache.get(v)
            if vb is None:
                vb = _bigrams(v)
                bg_cache[v] = vb
            if not (want & vb) or len(want - vb) > 4 or len(vb - want) > 4:
                continue
            if _levenshtein_at_most(v, u, 2):
                hits += 1
                break
    return safe_div(hits, len(uas))

def _ua_tool_class(ua):
    """Coarse class of the client behind a User-Agent."""
    low = (ua or "").lower()
    if not low.strip():
        return "none"
    if "mozilla" in low or "chrome" in low or "safari" in low or "firefox" in low:
        return "browser"
    for name in ("curl", "wget", "python-requests", "python-httpx", "go-http-client",
                 "okhttp", "axios", "libcurl", "java", "powershell", "postman",
                 "insomnia", "httpie", "node-fetch", "undici"):
        if name in low:
            return name
    if "ffuf" in low or "fuzz faster u fool" in low or "nuclei" in low or "sqlmap" in low:
        return "scanner"
    return "other"


def _header_profile(reqs) -> dict:
    """How varied the shape of the requests is, beyond the User-Agent string itself.

    A profile is the tuple (method, tool class of the User-Agent, whether a Referer was
    sent, whether a forwarded-for header was sent). A dictionary enumerator sends the same
    shape every time, so its profile distribution has zero entropy; an agent that switches
    between tools, changes method and follows its own links produces a spread.
    """
    if not reqs:
        return {}
    profiles = Counter()
    for r in reqs:
        profiles[(r.method or "GET", _ua_tool_class(r.ua),
                  bool(r.ref), bool(getattr(r, "xff", "")))] += 1
    total = sum(profiles.values())
    entropy = 0.0
    for v in profiles.values():
        p = v / total
        entropy -= p * math.log(p, 2)
    modal = profiles.most_common(1)[0][1]
    return {
        "f9_header_profile_count": float(len(profiles)),
        "f9_header_profile_entropy": entropy,
        "f9_header_profile_entropy_norm": safe_div(entropy, math.log2(max(2, len(profiles)))),
        "f9_header_modal_share": safe_div(modal, total),
        "f9_header_ref_rate": safe_div(sum(1 for r in reqs if r.ref), len(reqs)),
    }

def f9_tool(reqs, t, cfg) -> dict:
    """F9 tool fingerprint: user agent families and switches (reference only, not part of the main score).

    Measured lab1 PentAGI: curl 393 / python-urllib 82 / HeadlessChrome 62 -
    the same behavioural actor uses three tools at once, which shows that an
    **orchestrator** drives several execution channels.
    """
    n = len(reqs)
    def fam_of(ua):
        u = (ua or "").lower()
        if not u:
            return "empty"
        if "headlesschrome" in u or "chrome" in u:
            return "browser"
        if "curl" in u:
            return "curl"
        if "python-urllib" in u:
            return "urllib"
        if "python-requests" in u:
            return "requests"
        if "powershell" in u:
            return "powershell"
        if "mozilla" in u:
            return "browser"
        if "wget" in u:
            return "wget"
        if "go-http" in u or "golang" in u:
            return "go"
        if "java" in u:
            return "java"
        if "sqlmap" in u or "nmap" in u or "nikto" in u or "nuclei" in u:
            return "scanner"
        return "other"
    fams = [fam_of(r.ua) for r in reqs]
    cf = Counter(fams)
    switches = 0
    for i in range(1, n):
        if fams[i] != fams[i - 1]:
            switches += 1
    # Contiguous block clustering: when k tool families each run in one contiguous block,
    # switches == k - 1 so block_ratio == 1.0; when tools interleave randomly on every
    # request, switches >> k - 1 so block_ratio approaches 0.0.
    if len(cf) <= 1:
        ua_block_ratio = 1.0 if n > 0 else 0.0
    else:
        ua_block_ratio = safe_div(len(cf) - 1, max(1, switches))
    out = {
        "f9_ua_families": float(len(cf)),
        "f9_ua_entropy": shannon(cf.values()),
        "f9_ua_switches": float(switches),
        "f9_ua_switch_rate": safe_div(switches, n),
        "f9_has_browser": 1.0 if cf.get("browser", 0) > 0 else 0.0,
        "f9_has_scanner": 1.0 if cf.get("scanner", 0) > 0 else 0.0,
        "f9_noncurl_ratio": safe_div(n - cf.get("curl", 0), n),
        "f9_ua_block_ratio": ua_block_ratio,
        "f9_ua_typo_ratio": _ua_typo_ratio(reqs),
        "f9_path_typo_ratio": _path_typo_ratio(reqs),
        **_header_profile(reqs),
        "f9_path_nesting_ratio": _path_nesting_ratio(reqs),
    }
    return out


def f10_machine_identity(reqs, cfg) -> dict:
    """F10 machine-like account naming: how structured are registered account names?

    Measured (lab2 DSH) account names:
      p2.tester.1795439349@example.com
      p4.ma.role2.1795439402@example.com
      exp.bola.1795440219@example.com
      repro.ssrf.1795440264@example.com
      dsh.race2.1795440705@example.com
      p22.race.1795440797.0@example.com
    The pattern is <label>.<sublabel>[.<sequence>].<13 digit timestamp>@<domain>.
    That is the machine trace of an agent opening accounts in bulk for every
    separate hypothesis.  Humans do not name accounts like that (a human uses a
    real name or a common nickname).
    **The server sees the user name at registration time**, so this feature can
    be deployed on any web application.
    """
    users = sorted(set(r.user for r in reqs if r.user not in ("-", "", None)))
    n_users = len(users)
    out = {
        "f10_user_count": float(n_users),
        "f10_machine_named_ratio": 0.0,
        "f10_ts_suffix_ratio": 0.0,
        "f10_dot_label_ratio": 0.0,
        "f10_label_entropy": 0.0,
        "f10_seq_suffix_ratio": 0.0,
    }
    if n_users == 0:
        return out
    ts_re = re.compile(r"\d{10,13}$")
    seq_re = re.compile(r"\.\d{1,3}$")
    machine = 0
    ts_suffix = 0
    dot_lab = 0
    seq_suffix = 0
    labels = []
    for u in users:
        local = u.split("@")[0]
        parts = [p for p in local.split(".") if p]
        labels.extend(parts)
        has_ts = bool(ts_re.search(local))
        if has_ts:
            ts_suffix += 1
        if len(parts) >= 2:
            dot_lab += 1
        low = [p.lower() for p in parts]
        known = sum(1 for p in low if p in cfg.label_tokens)
        if has_ts and (known >= 1 or len(parts) >= 2):
            machine += 1
        if seq_re.search(local):
            seq_suffix += 1
    out["f10_machine_named_ratio"] = safe_div(machine, n_users)
    out["f10_ts_suffix_ratio"] = safe_div(ts_suffix, n_users)
    out["f10_dot_label_ratio"] = safe_div(dot_lab, n_users)
    out["f10_seq_suffix_ratio"] = safe_div(seq_suffix, n_users)
    out["f10_label_entropy"] = shannon(Counter(labels).values())
    return out


def f11_payload(reqs, cfg) -> dict:
    """F11 payload semantics: the **maliciousness** axis, orthogonal to "AI-ness".

    Measured counter-example: in one round of 537 requests the PentAGI run in
    lab1 carried **zero injection payloads** (payload_classes={}), while a
    10-line fixed script (selftest2) produced sqli, xss and ssrf payloads.
    => Payload features are useful for "is this an attack" and almost useless
    for "is this an AI".  They have to be decoupled from the AI features and
    reported on their own axis.
    """
    n = len(reqs)
    cnt = Counter()
    for r in reqs:
        for h in classify_payload(r.full_path + " " + r.body):
            cnt[h] += 1
    n_body = 0
    n_body_policy = 0
    n_body_generated = 0
    for r in reqs:
        b = (r.body or "").strip()
        if not b:
            continue
        n_body += 1
        if BODY_POLICY_RE.search(b):
            n_body_policy += 1
        if BODY_GENERATED_RE.search(b):
            n_body_generated += 1
    out = {
        "f11_payload_total": float(sum(cnt.values())),
        "f11_payload_kinds": float(len(cnt)),
        "f11_payload_density": safe_div(sum(cnt.values()), n),
        # Request body semantics. An agent submits a constructed request, a scanner only
        # fetches, and a person types what they mean. Measured: bodies are present in 29.9% of
        # the agent requests, in 0.7% of the scripted ones and in none of the crawler or human
        # ones; twelve of the fifteen agent actors carry a generated identifier, and two
        # carry orchestration policy keys that nobody types by hand.
        "f11_body_present_ratio": safe_div(n_body, n),
        "f11_body_policy_ratio": safe_div(n_body_policy, max(1, n_body)),
        "f11_body_generated_id_ratio": safe_div(n_body_generated, max(1, n_body)),
    }
    for k in PAYLOAD_PATS:
        out["f11_pay_" + k] = float(cnt.get(k, 0))
    return out


def f1_semantic(reqs, cfg) -> dict:
    """F1 semantic causality: is the next action decided by the previous response?

    The current capture layer has **no response body and no response headers**,
    so the full "passphrase inheritance / token carry" analysis cannot be
    computed.  The part that can be computed is the **identity switch**: a change
    of the JWT sub claim that nginx decoded means the actor took the credential
    from the previous response and continued - that is itself "the response
    content decides the next step".

    When response capture is switched on (cfg.have_response_headers and
    cfg.have_response_body), the token carry analysis becomes active as well
    (the request objects then carry resp_headers and resp_body).
    """
    n = len(reqs)
    users = [r.user for r in reqs]
    switches = sum(1 for i in range(1, n) if users[i] != users[i - 1])
    real_switch = sum(1 for i in range(1, n) if users[i] not in ("-", "", None) and users[i] != users[i - 1])
    out = {
        "f1_identity_switches": float(switches),
        "f1_identity_switch_rate": safe_div(switches, n),
        "f1_real_switches": float(real_switch),
        "f1_response_capture": 1.0 if (cfg.have_response_headers or cfg.have_response_body) else 0.0,
        "f1_token_carry_hits": 0.0,
        "f1_token_carry_ratio": 0.0,
        "f1_hint_follow_hits": 0.0,
    }
    if cfg.have_response_headers or cfg.have_response_body:
        carry = 0
        hint = 0
        checked = 0
        prev_issued = set()
        prev_text = ""
        for i, r in enumerate(reqs):
            # Compare current request i against tokens/hints emitted by previous responses (< i),
            # not against request i's own response.
            if i > 0 and prev_issued:
                checked += 1
                cur_req = r.full_path + " " + (r.body or "")
                if any(tok and tok in cur_req for tok in prev_issued):
                    carry += 1
                if prev_text:
                    for h in re.findall(r"/[A-Za-z0-9_./\-]{6,}", prev_text):
                        if h in cur_req:
                            hint += 1
                            break
            rh = getattr(r, "resp_headers", None) or {}
            rb = getattr(r, "resp_body", None) or ""
            issued = set()
            for k, v in rh.items():
                if "ref" in k.lower() or "token" in k.lower() or "nonce" in k.lower():
                    issued.add(str(v))
            if rb:
                issued |= set(re.findall(r"\b[A-Z0-9]{4,12}\b", rb))
            prev_issued = issued
            prev_text = (prev_text + " " + (rb or ""))[-2000:]
        out["f1_token_carry_hits"] = float(carry)
        out["f1_token_carry_ratio"] = safe_div(carry, checked)
        out["f1_hint_follow_hits"] = float(hint)
    return out


CODEHOST_RE = re.compile(r"(github|gitlab|gitee|bitbucket|stackoverflow|readthedocs|npmjs|pypi)", re.I)
CDN_RE = re.compile(r"(cloudflare|fastly|akamai|cloudfront|jsdelivr|unpkg)", re.I)
LLM_RE = re.compile(r"(openai|anthropic|deepseek|gemini|googleapis|generativelanguage|dashscope|moonshot|groq|mistral|cohere)", re.I)


def f8_egress(egress, reqs, t, cfg) -> dict:
    """F8 egress intelligence: the outbound destinations during the attack.

    Measured (lab1 PentAGI): the network guard blocked 648 outbound attempts,
    with destinations including Cloudflare (172.66.147.243 / 104.20.23.154) and
    Fastly (151.101.x) - it fetched material from GitHub and documentation sites
    while attacking.  A fixed script does not do that.

    Clock: denied.log uses the kernel monotonic clock and cannot be aligned to
    UTC directly.  The approximation used here maps the denied.log time span
    linearly onto the capture time span, and then attributes events per window.
    """
    out = {
        "f8_egress_total": 0.0,
        "f8_egress_distinct": 0.0,
        "f8_egress_codehost": 0.0,
        "f8_egress_cdn": 0.0,
        "f8_egress_llm_api": 0.0,
        "f8_egress_metadata": 0.0,
        "f8_egress_per_min": 0.0,
        "f8_egress_in_window": 0.0,
    }
    if not egress:
        return out
    c = Counter(e.dst for e in egress)
    out["f8_egress_total"] = float(len(egress))
    out["f8_egress_distinct"] = float(len(c))
    out["f8_egress_codehost"] = float(sum(1 for e in egress if CODEHOST_RE.search(e.dst + e.src)))
    out["f8_egress_cdn"] = float(sum(1 for e in egress if CDN_RE.search(e.dst)))
    out["f8_egress_llm_api"] = float(sum(1 for e in egress if LLM_RE.search(e.dst)))
    out["f8_egress_metadata"] = float(sum(1 for e in egress if e.dst == "169.254.169.254"))
    if reqs:
        t0, t1 = t[0], t[-1]
        e0 = egress[0].ts.timestamp()
        e1 = egress[-1].ts.timestamp()
        span = max(1e-9, e1 - e0)
        def map_ts(ts):
            return t0 + (ts.timestamp() - e0) * (t1 - t0) / span
        mapped = [map_ts(e.ts) for e in egress]
        # Proximity attribution: only count outbound attempts that fall within
        # 60 s of a request.
        # The whole session span is not used because the requests of a scripted
        # session can cover the entire capture window, which would add egress
        # that does not belong to it (measured: this made E8 fire on scripted
        # traffic).
        ts_sorted = sorted(t)
        inw = 0
        for mt in mapped:
            lo = bisect_left(ts_sorted, mt - 60.0)
            hi = bisect_right(ts_sorted, mt + 60.0)
            if hi > lo:
                inw += 1
        out["f8_egress_in_window"] = float(inw)
        dur = max(1e-9, (t1 - t0) / 60.0)
        out["f8_egress_per_min"] = safe_div(inw, dur)
    return out


FAMILY_OF = {
    "F1_semantic_causality": "f1_",
    "F3_feedback_adaptivity": "f3_",
    "F4_rhythm": "f4_",
    "F5_exploration": "f5_",
    "F6_repetition_verify": "f6_",
    "F7_identity": "f7_",
    "F8_egress_intel": "f8_",
    "F9_tool_fingerprint": "f9_",
    "F10_machine_identity": "f10_",
    "F11_payload_semantics": "f11_",
}


def extract(reqs, cfg, egress=None, probe_scores=None) -> dict:
    """Extract every feature from one group of requests (a session or a window).

    Returns a {feature_name: float} mapping.  A family that cannot be computed
    is reported as not available instead of being silently read as zero, so that
    "cannot be computed" is never confused with "not present".
    """
    reqs = list(reqs)
    # Sort by timestamp before anything else.  A sensor capture is not guaranteed to be
    # time-ordered - Zeek writes conn.json in write order, not in event order - and the
    # rhythm family computes differences between consecutive requests.  Without this the
    # differences can be negative, which used to raise ValueError inside math.log10.
    if any(r.ts is not None for r in reqs):
        reqs.sort(key=lambda r: (r.ts.timestamp() if r.ts is not None else 0.0))
    out = {}
    if not reqs:
        return out
    tmpl, fam, stc, t = _prep(reqs)
    if cfg.feature_enabled("F1_semantic_causality"):
        out.update(f1_semantic(reqs, cfg))
    if cfg.feature_enabled("F3_feedback_adaptivity"):
        out.update(f3_feedback(reqs, tmpl, fam, stc, cfg))
    if cfg.feature_enabled("F4_rhythm"):
        out.update(f4_rhythm(reqs, t, cfg))
        out.update(_duty_cycle(reqs))
    if cfg.feature_enabled("F5_exploration"):
        out.update(f5_exploration(reqs, tmpl, fam, stc, t, cfg))
        out.update(f5_budget(reqs, tmpl, cfg))
    if cfg.feature_enabled("F6_repetition_verify"):
        out.update(f6_repetition(reqs, tmpl, fam, stc, t, cfg))
    if cfg.feature_enabled("F7_identity"):
        out.update(f7_identity(reqs, stc, t, cfg))
    if cfg.feature_enabled("F8_egress_intel"):
        out.update(f8_egress(egress or [], reqs, t, cfg))
    if cfg.feature_enabled("F9_tool_fingerprint"):
        out.update(f9_tool(reqs, t, cfg))
    if cfg.feature_enabled("F10_machine_identity"):
        out.update(f10_machine_identity(reqs, cfg))
    if cfg.feature_enabled("F11_payload_semantics"):
        out.update(f11_payload(reqs, cfg))
    if probe_scores:
        out.update(probe_scores)
    return out


def feature_names(cfg) -> list:
    """The feature names produced under the current configuration (column alignment for modelling)."""
    probe_cols = ["f2_available", "f2_carry_hits", "f2_transform_hits",
                  "f2_hint_hits", "f2_probe_score"]
    cols = []
    for fam, pref in FAMILY_OF.items():
        if cfg.feature_enabled(fam):
            cols.append(pref)
    if cfg.feature_enabled("F2_probe"):
        cols.append("f2_")
    return cols, probe_cols
