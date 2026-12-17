# -*- coding: utf-8 -*-
"""Behavioural features for command-line actors (SSH/Telnet honeypot).

The HTTP feature set cannot score a command-line actor: there are no requests. The honeypot's
SSH and Telnet sensors collected 663,452 events and 63,431 behavioural actors, which is by far
the largest population of real attackers we have. This module derives the same kind of
evidence from a command sequence: how the commands are shaped, how they fail, and whether the
actor comes back.

It is a separate feature family (F14) because it answers a different question - not 'what did
this actor request' but 'how does this actor work at a shell'.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .features import safe_div

INTERACTIVE = ("vi ", "vim ", "emacs", "nano", "less", "more", "man ", "top", "htop",
              "ssh ", "scp ", "sftp", "tail -f", "watch ")
BUILD = ("gcc", "g++", "make", "cargo", "npm", "yarn", "pip", "pip3", "poetry", "cmake",
         "go build", "go get", "apt", "apt-get", "yum", "dnf")
RECON = ("nmap", "masscan", "nikto", "whatweb", "curl", "wget", "grep", "cat ", "ls ",
         "find ", "uname", "id", "whoami", "ps ", "netstat", "ss ", "ifconfig", "ip a",
         "df ", "mount", "env", "printenv")
CRED = ("cat /etc/shadow", "cat /etc/passwd", "unshadow", "hashcat", "john", "hydra",
        "medusa", "ncrack")
PERSIST = ("crontab", "systemctl", "service ", "chattr", "authorized_keys", "rc.local",
           "/etc/init.d")
PRIVESC = ("sudo ", "su -", "pkexec", "setcap", "chmod u+s", "python -c 'import pty'")
EXFIL = ("tar ", "zip ", "scp ", "sftp", "base64", "xxd", "openssl")
DESTRUCTIVE = ("rm -rf", "dd if=", "mkfs", "shred", ":(){", "chmod 777", "chown -R",
               "wipefs")

TRUNCATION_RE = re.compile(
    r"(\|\s*(head|tail|grep|egrep|rg|jq|cut|awk|wc)\b|2>&1|2>/dev/null|--max-time\b|\bcurl\b[^|]*\s-m\s|\bcurl\b[^|]*\s-s)",
    re.I,
)
TMP_ARTIFACT_RE = re.compile(
    r"(/tmp/[A-Za-z0-9_.-]+|\b(recon|notes|scan|findings|report|output)_[A-Za-z0-9_.-]*|\.(json|jsonl|md|log)\b)",
    re.I,
)
ONELINER_RE = re.compile(
    r"\b(python3?|perl|ruby|node|php|bash|sh)\s+-[ce]\b|\bbase64\s+-d\b",
    re.I,
)
STDERR_MERGE_RE = re.compile(r"(2>&1|2>/dev/null)")

TOKEN_RE = re.compile(r"^[a-zA-Z0-9_./-]{1,24}$")


def _split_words(cmd):
    return [w for w in re.split(r"[^A-Za-z0-9_./=-]+", cmd or "") if w]


def _ratio_of(cmds, prefixes):
    if not cmds:
        return 0.0
    hit = 0
    for c in cmds:
        low = (c or "").strip().lower()
        if any(low.startswith(p) for p in prefixes):
            hit += 1
    return hit / len(cmds)


def f14_command_actor(commands, results=None):
    """F14 command-line behaviour: shape, diversity and intent of a shell session.

    The features describe what kind of operator the session looks like, which is what
    separates a person at a shell from a script and from an agent that drives a tool.
    """
    cmds = [(c or "").strip() for c in (commands or []) if (c or "").strip()]
    n = len(cmds)
    if not n:
        return {}
    words = [_split_words(c) for c in cmds]
    verbs = Counter(w[0].lower() for w in words if w)
    unique_cmds = len(set(cmds))
    unique_verbs = len(verbs)
    pipes = sum(1 for c in cmds if "|" in c.replace("||", ""))
    redirects = sum(1 for c in cmds if ">" in c)
    # Single trailing/standalone '&' excluding logical '&&' and fd redirections like '2>&1'
    bg_re = re.compile(r"(?<![&>])&(?![&>])")
    background = sum(1 for c in cmds if bg_re.search(c))
    chained = sum(1 for c in cmds if "&&" in c or "||" in c or ";" in c)
    cd_like = sum(1 for w in words if w and w[0].lower() in ("cd", "pushd", "popd"))
    env_assign = sum(1 for c in cmds if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", c))
    # a person varies the command; a script repeats one template
    entropy = 0.0
    if verbs:
        total = float(sum(verbs.values()))
        entropy = -sum((v / total) * math.log(v / total, 2) for v in verbs.values())
    truncation = sum(1 for c in cmds if TRUNCATION_RE.search(c))
    tmp_art = sum(1 for c in cmds if TMP_ARTIFACT_RE.search(c))
    oneliner = sum(1 for c in cmds if ONELINER_RE.search(c))
    stderr_merge = sum(1 for c in cmds if STDERR_MERGE_RE.search(c))
    out = {
        "f14_cmd_count": float(n),
        "f14_cmd_unique_ratio": safe_div(unique_cmds, n),
        "f14_verb_count": float(unique_verbs),
        "f14_verb_entropy": entropy,
        "f14_top_verb_ratio": safe_div(verbs.most_common(1)[0][1], n) if verbs else 0.0,
        "f14_pipe_ratio": safe_div(pipes, n),
        "f14_redirect_ratio": safe_div(redirects, n),
        "f14_chain_ratio": safe_div(chained, n),
        "f14_bg_ratio": safe_div(background, n),
        "f14_cd_ratio": safe_div(cd_like, n),
        "f14_env_assign_ratio": safe_div(env_assign, n),
        "f14_interactive_ratio": _ratio_of(cmds, INTERACTIVE),
        "f14_build_ratio": _ratio_of(cmds, BUILD),
        "f14_recon_ratio": _ratio_of(cmds, RECON),
        "f14_cred_ratio": _ratio_of(cmds, CRED),
        "f14_persist_ratio": _ratio_of(cmds, PERSIST),
        "f14_privesc_ratio": _ratio_of(cmds, PRIVESC),
        "f14_exfil_ratio": _ratio_of(cmds, EXFIL),
        "f14_destructive_ratio": _ratio_of(cmds, DESTRUCTIVE),
        # AI terminal stylometry: output truncation to protect context window, temp artifact
        # notes, inline script execution, and stderr redirection.
        "f14_truncation_ratio": safe_div(truncation, n),
        "f14_tmp_artifact_ratio": safe_div(tmp_art, n),
        "f14_oneliner_ratio": safe_div(oneliner, n),
        "f14_stderr_merge_ratio": safe_div(stderr_merge, n),
    }
    if results:
        succ = sum(1 for r in results if r in (0, "success"))
        out["f14_success_ratio"] = safe_div(succ, len(results))
        out["f14_fail_ratio"] = safe_div(len(results) - succ, len(results))
        fail_same_verb = 0
        fail_pairs = 0
        m = min(n, len(results))
        for i in range(m - 1):
            if results[i] not in (0, "success"):
                fail_pairs += 1
                v0 = words[i][0].lower() if words[i] else ""
                v1 = words[i + 1][0].lower() if words[i + 1] else ""
                if v0 and v0 == v1:
                    fail_same_verb += 1
        out["f14_fail_same_verb_retry_ratio"] = safe_div(fail_same_verb, fail_pairs)
    return out
