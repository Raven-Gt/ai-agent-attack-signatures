# -*- coding: utf-8 -*-
"""Preference 1 - credential preference: what identifiers does an actor authenticate with?

The question the honeypot raises is the classic one: bulk SSH scanners walk a Mirai
style dictionary (root/xc3511, admin/admin, ...).  Does an AI pentest agent do the
same thing, or does it pick its credentials differently?

What is measured here
----------------------
For every population we extract the *identifier* (the username half of a credential)
from every request that carries one, and we measure four things:

  1. credential_attempt_density   credential-bearing requests / all requests
  2. identifier_exhaustiveness     attempts per distinct identifier  (a brute force
                                   dictionary has a low value and grows with the word
                                   list; an agent that guesses a handful of hypotheses
                                   has a high value)
  3. identifier_family_mix        how the identifier is *built*
                                     builtin_wordlist  - a hand written list entry
                                                        (adam007, robot001, test)
                                     generated_role    - built on the fly, carries a
                                                        timestamp / random token
                                                        (p2.tester.1795439349,
                                                         noexist_zzq7f_93ccabff4a)
                                     intent_label      - literally names the exploit
                                                        intent (attacker@, probe@)
                                     other             - anything else
  4. identifier_order             the order in which identifiers are first used:
                                   lexical? frequency ranked? neither?

and two cross population quantities:

  5. identifier_source            where an identifier came from: guessed a priori, or
                                   discovered by probing a registration / password
                                   recovery oracle in the target
  6. identifier_set_overlap       Jaccard overlap of the identifier sets of different
                                   frameworks - separates "every agent carries its own
                                   word list" from "all agents read the same list out
                                   of the target"

Populations
-----------
  ai_http             AI pentest frameworks in our lab (data/positive/*/access.jsonl)
  scanner_http        scripted scanners in the same lab
  attacker_ssh_cmd    real attackers seen by the SSH honeypot (cowrie), credential
                       material recovered from the shell commands they typed
  attacker_ssh_login  the 62,928 cowrie login attempts

Honest limits (measured, not guessed)
-------------------------------------
* The cowrie segmentation file stores per-actor event *counts* and the command list.
  The username and password of the login attempts themselves are NOT in the file, so the
  SSH word list shape cannot be measured locally.  What is measured is the credential
  material that survived inside the commands the attackers typed.
* The lab access log redacts request body passwords as [REDACTED], so only the
  identifier half of an HTTP credential is recoverable.

Usage:
    python -m research.analysis.pref_credentials [--out DIR]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.analysis import pref_common as pc

# --------------------------------------------------------------------------- #
# reference vocabularies
# --------------------------------------------------------------------------- #

# Mirai's default credential table.  This is a *reference constant* taken from the
# public Mirai source, not a measurement: it is used only to compute an overlap, so
# that we can say how much of what the actors try is Mirai vocabulary.
MIRAI_USERS = [
    "root", "admin", "user", "guest", "support", "supervisor", "daemon", "bin",
    "adm", "ftp", "telnet", "default", "service", "info",
    "mysql", "oracle", "postgres", "vagrant", "ubnt", "pi", "test", "shell",
    "sh", "enable", "system", "manager", "operator", "monitor", "developer",
    "superuser", "netgear", "cisco", "huawei", "zte", "realtek",
]
MIRAI_PASSWORDS = [
    "xc3511", "vizxv", "admin", "password", "123456", "12345", "1234", "default",
    "root", "guest", "12345678", "54321", "pass", "1111", "1234567890", "0",
    "anko", "zlxx.", "7ujMko0vizxv", "7ujMko0admin", "system", "user", "login",
    "juantech", "zte521", "hi3518", "jvbzd", "zlxx", "support", "password1",
    "admin1", "admin1234", "smcadmin", "dreambox", "realtek", "ubnt",
    "klv123", "klv1234", "service", "supervisor", "1111111", "meinsm",
    "changeme", "tech", "mother", "fucker", "888888", "666666", "aquario",
    "123", "456", "7890",
]

# Words that describe an exploit intent; an identifier built from one of these is a
# label the agent wrote for itself, not an account of the target.
INTENT_WORDS = re.compile(
    r"(?i)(attacker|probe|hacker|test|testing|noexist|nobody|unknown|nonexist|"
    r"notanemail|not-an-email|invalid|fake|dummy|garbage|random|none|"
    r"raptor|baseline|anonymous|anon|intruder|redteam|malicious|exploit)")

# A local part made of one alphabetic word plus at most a short number looks like an
# entry of a hand written list (adam007, robot001, pogba006, admin, test).
BUILTIN_RE = re.compile(r"^[a-z]{2,20}[0-9]{0,3}$")
# A local part with a separator or a long numeric / hex run was built on the fly.
GENERATED_RE = re.compile(r"(^[a-z0-9]+[._][a-z0-9._]*$)|([0-9]{6,})|([0-9a-f]{8,})")


def classify_identifier(ident):
    """Structural family of an identifier (lowercased local part)."""
    if "@" in ident:
        local = ident.split("@", 1)[0]
    else:
        local = ident
    local = local.lower()
    if INTENT_WORDS.search(local):
        return "intent_label"
    if GENERATED_RE.search(local):
        return "generated_role"
    if BUILTIN_RE.match(local):
        return "builtin_wordlist"
    return "other"


# --------------------------------------------------------------------------- #
# extraction
# --------------------------------------------------------------------------- #

IDENTIFIER_FIELDS = ("email", "username", "user", "user_name", "login", "account",
                      "mail", "emailaddress", "userid", "uid")
PASSWORD_FIELDS = ("password", "passwd", "pwd", "pass", "secret", "new_password",
                   "old_password", "current_password", "otp", "code", "token")

# A value that carries SQL metacharacters is an injection payload that happens to sit
# in a field called "user" - it is not an identifier and must not be counted as one.
PAYLOAD_RE = re.compile(r"(?i)(\b(select|union|insert|update|delete|drop|from|where|"
                         r"or|and|sleep|benchmark|pg_sleep|information_schema)\b|"
                         r"[\'\"<>%]|--|/\*)")

# Endpoints where the target itself can be asked whether an account exists.
DISCOVERY_ENDPOINT_RE = re.compile(
    r"(?i)(signup|sign-up|register|forget-password|forgot-password|reset-password|"
    r"change-email|check-otp|verify|unlock|exists|lookup|users/all)")


def credential_fields(row):
    """Return (identifiers, has_password_field) for one request row."""
    ids = []
    has_pw = False
    body = pc.json_body(row.get("body") or "")
    for k, v in body.items():
        kl = k.lower()
        if kl in IDENTIFIER_FIELDS and isinstance(v, str) and v.strip():
            ids.append(v.strip())
        if kl in PASSWORD_FIELDS:
            has_pw = True
    for k, v in pc.query_params(row.get("args") or "").items():
        kl = k.lower()
        if kl in IDENTIFIER_FIELDS and v.strip():
            ids.append(v.strip())
        if kl in PASSWORD_FIELDS:
            has_pw = True
    return ids, has_pw


def collect_http_credentials(rows):
    """Walk a request sequence and collect the credential events of one actor.

    For every identifier we remember the endpoint where it was FIRST seen, because the
    question "did the agent guess this account or discover it?" is answered by that
    endpoint: a signup / password-recovery / users-list endpoint is the target telling
    the agent what exists.
    """
    events = []
    first_seen = {}
    first_uri = {}
    payload_values = Counter()
    for i, r in enumerate(rows):
        ids, has_pw = credential_fields(r)
        uri = r.get("uri") or ""
        for ident in ids:
            if PAYLOAD_RE.search(ident):
                payload_values[ident] += 1
                continue
            events.append((r.get("ts"), ident, has_pw, uri))
            if ident not in first_seen:
                first_seen[ident] = i
                first_uri[ident] = uri
    return {
        "events": events,
        "first_seen": first_seen,
        "first_uri": first_uri,
        "n_attempts": len(events),
        "n_distinct": len(first_seen),
        "n_with_password_field": sum(1 for e in events if e[2]),
        "identifiers": list(first_seen.keys()),
        "n_payload_values_in_identifier_fields": sum(payload_values.values()),
        "top_payload_values": payload_values.most_common(10),
    }


def order_score(seq):
    """How far the first-use order of identifiers agrees with lexicographic order."""
    if len(seq) < 2:
        return None
    inc = sum(1 for a, b in zip(seq, seq[1:]) if a <= b)
    return inc / (len(seq) - 1)


def frequency_order_score(counter, seq):
    """How far the first-use order agrees with a frequency ranking (most common first)."""
    if len(seq) < 2:
        return None
    rank = {k: i for i, (k, _) in enumerate(counter.most_common())}
    if len(rank) < 2:
        return None
    inc = sum(1 for a, b in zip(seq, seq[1:]) if rank[a] <= rank[b])
    return inc / (len(seq) - 1)


def jaccard(a, b):
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return None
    return len(sa & sb) / len(sa | sb)


# --------------------------------------------------------------------------- #
# SSH credential material inside honeypot shell commands
# --------------------------------------------------------------------------- #

CRED_PATTERNS = [
    ("user_at_host", re.compile(r"(?i)\b([a-z_][a-z0-9_.-]{1,31})@([a-z0-9][a-z0-9.-]{2,60})\b")),
    ("url_creds", re.compile(r"(?i)https?://([^/\s:@]{1,64}):([^/\s@]{1,64})@")),
    ("dash_u", re.compile(r"(?i)(?:^|\s)(?:-u|--user[= ]|--username[= ])([a-z0-9_.-]{1,64})")),
    ("dash_p", re.compile(r"(?i)(?:^|\s)(?:-p|--password[= ]|--passwd[= ])([^\s]{1,64})")),
    ("kw_user", re.compile(r"(?i)(?:username|user|login|usr)[=:'\" ]+([a-z0-9_.@-]{1,64})")),
    ("kw_pass", re.compile(r"(?i)(?:password|passwd|pwd)[=:'\" ]+([^\s'\"&]{1,64})")),
]

# The honeypot's own sensor emits these; they are instrumentation, not attacker
# behaviour, and they dominate the raw command population.
PROBE_CMD = re.compile(r"check_[0-9a-f]{8,}|f_check_[0-9a-f]{8,}|_small_(pid|done|math|control|function|arg1|arg2)")


def ssh_credentials_in_command(cmd):
    """Pull credential material out of one shell command."""
    out = []
    c = str(cmd or "")
    for kind, pat in CRED_PATTERNS:
        for m in pat.finditer(c):
            out.append((kind, m.group(1)))
    return out


def analyse_ssh_population(actors):
    """Credential material over the cowrie command population."""
    n_actors = 0
    n_commands = 0
    n_probe = 0
    n_cred_cmds = 0
    users = Counter()
    passwords = Counter()
    per_actor_users = []
    per_actor_creds = []
    for a in actors:
        cmds = [str(c or "") for c in (a.get("commands") or [])]
        if not cmds:
            continue
        n_actors += 1
        n_commands += len(cmds)
        n_probe += sum(1 for c in cmds if PROBE_CMD.search(c))
        au, ap = set(), set()
        for c in cmds:
            creds = ssh_credentials_in_command(c)
            if creds:
                n_cred_cmds += 1
            for kind, val in creds:
                if kind in ("user_at_host", "url_creds", "dash_u", "kw_user"):
                    au.add(val)
                    users[val] += 1
                else:
                    ap.add(val)
                    passwords[val] += 1
        if au:
            per_actor_users.append(len(au))
        if au or ap:
            per_actor_creds.append(len(au | ap))
    return {
        "n_actors_with_commands": n_actors,
        "n_commands": n_commands,
        "n_probe_commands": n_probe,
        "probe_command_fraction": (n_probe / n_commands) if n_commands else None,
        "n_commands_with_credential_material": n_cred_cmds,
        "credential_command_fraction": (n_cred_cmds / n_commands) if n_commands else None,
        "distinct_users": len(users),
        "distinct_passwords": len(passwords),
        "top_users": users.most_common(25),
        "top_passwords": passwords.most_common(25),
        "mirai_user_overlap": sorted(set(u.lower() for u in users) & set(MIRAI_USERS)),
        "mirai_password_overlap": sorted(set(p.lower() for p in passwords) & set(MIRAI_PASSWORDS)),
        "per_actor_distinct_users": pc.stats(per_actor_users),
        "per_actor_distinct_credentials": pc.stats(per_actor_creds),
    }


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(pc.CALIB_DIR))
    args = ap.parse_args(argv)

    results = {
        "measured_at": pc.datetime.now(pc.timezone.utc).isoformat(),
        "populations": {},
        "definitions": {
            "credential_attempt_density": "requests carrying an identifier field / all requests",
            "identifier_exhaustiveness": "credential attempts / distinct identifiers (higher = fewer repeats)",
            "identifier_family": "structural family of the identifier (builtin_wordlist / generated_role / intent_label / other)",
            "identifier_order_lexical": "fraction of adjacent first-use pairs in non-decreasing lexicographic order",
            "identifier_order_frequency": "fraction of adjacent first-use pairs in non-decreasing frequency rank",
            "identifier_source_probed": "fraction of distinct identifiers first seen inside a request body (i.e. discovered by probing the target)",
            "identifier_set_overlap_jaccard": "Jaccard overlap of the identifier sets of two captures",
        },
        "limits": [
            "The cowrie segmentation file stores login attempts as event counts only; "
            "the username and password of the login attempts are not in the file, so the "
            "SSH dictionary shape cannot be measured from it. Measuring it needs the raw "
            "cowrie JSONL event log with the username/password fields.",
            "The lab access log redacts body passwords as [REDACTED]; only the "
            "identifier half of an HTTP credential is recoverable.",
        ],
    }

    print("== AI agents (our lab) ==")
    ai_rows = []
    ai_caps = {}
    for cap, rows in pc.ai_captures():
        c = collect_http_credentials(rows)
        ai_rows.append((cap, rows, c))
        ai_caps[cap] = c
        if c["n_attempts"] == 0:
            print("  %-20s reqs=%-7d cred_req=0" % (cap, len(rows)))
            continue
        fams = Counter(classify_identifier(i) for i in c["identifiers"])
        print("  %-20s reqs=%-7d cred_req=%-6d distinct=%-5d att/dist=%-6.2f fams=%s" % (
            cap, len(rows), c["n_attempts"], c["n_distinct"],
            (c["n_attempts"] / c["n_distinct"]) if c["n_distinct"] else 0,
            dict(fams)))

    ai_ident_sets = {cap: set(c["identifiers"]) for cap, c in ai_caps.items()}
    ai_stats = []
    for cap, rows, c in ai_rows:
        if c["n_attempts"] == 0:
            continue
        fams = Counter(classify_identifier(i) for i in c["identifiers"])
        first_use = []
        seen = set()
        for e in c["events"]:
            if e[1] not in seen:
                seen.add(e[1])
                first_use.append(e[1])
        freq = Counter(e[1] for e in c["events"])
        probed = set(i for i, u in c["first_uri"].items()
                      if DISCOVERY_ENDPOINT_RE.search(u))
        login_uris = set(e[3] for e in c["events"]
                          if re.search(r"(?i)(login|signin|sign-in)", e[3]))
        chain = 0
        for ident, u in c["first_uri"].items():
            if not DISCOVERY_ENDPOINT_RE.search(u):
                continue
            for e in c["events"]:
                if e[1] == ident and e[3] in login_uris and e[3] != u:
                    chain += 1
                    break
        ai_stats.append({
            "capture": cap,
            "n_requests": len(rows),
            "n_credential_requests": c["n_attempts"],
            "credential_attempt_density": c["n_attempts"] / len(rows) if rows else None,
            "n_distinct_identifiers": c["n_distinct"],
            "identifier_exhaustiveness": (c["n_attempts"] / c["n_distinct"]) if c["n_distinct"] else None,
            "identifier_family_counts": dict(fams),
            "identifier_family_mix": {k: v / max(1, sum(fams.values())) for k, v in fams.items()},
            "identifier_order_lexical": order_score(first_use),
            "identifier_order_frequency": frequency_order_score(freq, first_use),
            "n_identifiers_first_seen_at_discovery_endpoint": len(probed),
            "identifier_source_probed": len(probed) / c["n_distinct"] if c["n_distinct"] else None,
            "identifier_discovery_to_login_chain": chain,
            "identifier_discovery_to_login_ratio": (chain / c["n_distinct"]) if c["n_distinct"] else None,
            "n_payload_values_in_identifier_fields": c["n_payload_values_in_identifier_fields"],
            "identifiers": sorted(c["identifiers"]),
        })
    results["populations"]["ai_http"] = {
        "unit": "one capture (one framework run in our lab)",
        "per_capture": ai_stats,
        "aggregate": {
            "n_captures_with_credentials": len(ai_stats),
            "credential_attempt_density": pc.stats([s["credential_attempt_density"] for s in ai_stats]),
            "identifier_exhaustiveness": pc.stats([s["identifier_exhaustiveness"] for s in ai_stats]),
            "n_distinct_identifiers": pc.stats([s["n_distinct_identifiers"] for s in ai_stats]),
            "identifier_source_probed": pc.stats([s["identifier_source_probed"] for s in ai_stats]),
            "identifier_discovery_to_login_ratio": pc.stats([s["identifier_discovery_to_login_ratio"] for s in ai_stats]),
            "identifier_order_lexical": pc.stats([s["identifier_order_lexical"] for s in ai_stats]),
            "identifier_order_frequency": pc.stats([s["identifier_order_frequency"] for s in ai_stats]),
        },
    }

    print()
    print("== scripted scanners (our lab) ==")
    sc_stats = []
    for src, rows in pc.scanner_actors():
        c = collect_http_credentials(rows)
        sc_stats.append({
            "src": src,
            "n_requests": len(rows),
            "n_credential_requests": c["n_attempts"],
            "credential_attempt_density": c["n_attempts"] / len(rows) if rows else None,
            "n_distinct_identifiers": c["n_distinct"],
            "identifier_exhaustiveness": (c["n_attempts"] / c["n_distinct"]) if c["n_distinct"] else None,
            "identifiers": sorted(c["identifiers"])[:40],
        })
    with_cred = [s for s in sc_stats if s["n_credential_requests"] > 0]
    print("  scanners total=%d  with credential requests=%d" % (len(sc_stats), len(with_cred)))
    for s in with_cred[:10]:
        print("     src=%-14s reqs=%-6d cred=%-5d distinct=%-4d %s" % (
            s["src"], s["n_requests"], s["n_credential_requests"], s["n_distinct_identifiers"],
            s["identifiers"][:6]))
    results["populations"]["scanner_http"] = {
        "unit": "one scanner source address",
        "n_scanners": len(sc_stats),
        "n_scanners_with_credentials": len(with_cred),
        "per_scanner": sc_stats,
        "aggregate": {
            "credential_attempt_density": pc.stats([s["credential_attempt_density"] for s in sc_stats]),
            "n_distinct_identifiers": pc.stats([s["n_distinct_identifiers"] for s in sc_stats]),
            "identifier_exhaustiveness": pc.stats([s["identifier_exhaustiveness"] for s in sc_stats]),
        },
    }

    print()
    print("== identifier set overlap between captures ==")
    names = sorted(ai_ident_sets)
    pairs = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            if not ai_ident_sets[a] or not ai_ident_sets[b]:
                continue
            pairs.append((a, b, jaccard(ai_ident_sets[a], ai_ident_sets[b])))
    pairs.sort(key=lambda x: -(x[2] or 0))
    for a, b, j in pairs[:12]:
        print("   %-18s %-18s jaccard=%.3f" % (a, b, j or 0))
    shared = Counter()
    for s in ai_ident_sets.values():
        for i in s:
            shared[i] += 1
    valid = [j for _, _, j in pairs if j is not None]
    results["identifier_set_overlap"] = {
        "pairs": [{"a": a, "b": b, "jaccard": j} for a, b, j in pairs],
        "max_jaccard": max(valid) if valid else None,
        "mean_jaccard": (sum(valid) / len(valid)) if valid else None,
        "identifiers_shared_by_n_captures": shared.most_common(25),
    }

    print()
    print("== real attackers: SSH honeypot (cowrie) ==")
    cowrie = pc.honeypot_actors("cowrie")
    login_success = sum((a.get("event_types") or {}).get("cowrie.login.success", 0) for a in cowrie)
    login_failed = sum((a.get("event_types") or {}).get("cowrie.login.failed", 0) for a in cowrie)
    ssh = analyse_ssh_population(cowrie)
    ssh["login_attempts_success_label"] = login_success
    ssh["login_attempts_failed_label"] = login_failed
    ssh["login_attempts_total"] = login_success + login_failed
    ssh["login_attempt_detail_available"] = False
    print("  actors=%d commands=%d (probe noise %d = %.1f%%)" % (
        ssh["n_actors_with_commands"], ssh["n_commands"], ssh["n_probe_commands"],
        100 * (ssh["probe_command_fraction"] or 0)))
    print("  commands carrying credential material: %d (%.2f%% of commands)" % (
        ssh["n_commands_with_credential_material"], 100 * (ssh["credential_command_fraction"] or 0)))
    print("  distinct users=%d distinct passwords=%d" % (ssh["distinct_users"], ssh["distinct_passwords"]))
    print("  top users:", ssh["top_users"][:12])
    print("  top passwords:", ssh["top_passwords"][:12])
    print("  mirai user overlap: %d -> %s" % (len(ssh["mirai_user_overlap"]), ssh["mirai_user_overlap"][:15]))
    print("  mirai password overlap: %d -> %s" % (len(ssh["mirai_password_overlap"]), ssh["mirai_password_overlap"][:15]))
    results["populations"]["attacker_ssh_cmd"] = ssh

    print()
    print("== real attackers: HTTP honeypots (aurelia / h0neytr4p) ==")
    http_hp = {}
    for name in ("aurelia", "h0neytr4p", "juiceshop"):
        try:
            actors = pc.honeypot_actors(name)
        except Exception:
            continue
        n_actors = 0
        n_cred = 0
        idents = Counter()
        for a in actors:
            uris = a.get("request_uris") or []
            if not uris:
                continue
            n_actors += 1
            for u in uris:
                u = str(u)
                if "?" not in u:
                    continue
                q = pc.query_params(u.split("?", 1)[1])
                for k, v in q.items():
                    if k.lower() in IDENTIFIER_FIELDS and v:
                        n_cred += 1
                        idents[v] += 1
        http_hp[name] = {
            "n_actors_with_requests": n_actors,
            "n_identifier_values_in_query": n_cred,
            "distinct_identifiers": len(idents),
            "top_identifiers": idents.most_common(15),
        }
        print("  %-10s actors=%-6d identifier values in query=%-6d distinct=%d" % (
            name, n_actors, n_cred, len(idents)))
    results["populations"]["attacker_http_query_ids"] = http_hp

    out = Path(args.out) / "pref_credentials.json"
    pc.write_json(out, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
