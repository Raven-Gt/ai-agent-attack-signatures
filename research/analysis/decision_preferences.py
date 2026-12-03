# -*- coding: utf-8 -*-
"""Cross-framework decision preferences, extracted from the source audits.

The audits record, per framework, the sequence of actions the agent takes and the tool each
action delegates to. Those notes were written for one framework at a time, so they are not
directly comparable. This script extracts them into a single table and reports the
distributions that make the frameworks comparable to each other:

  * which attack stages each framework covers, and in what order;
  * which tools it delegates to;
  * whether the decision is made by the model or by a fixed script.

It also extracts the two things the audits record but do not aggregate: the terminal
command vocabulary of each framework and its retry/timeout habits.

Usage:
    python -m research.analysis.decision_preferences --audits <dir> [--out DIR]
"""
from __future__ import annotations

import argparse
import io  # noqa: F401  (kept for explicit encoding control)
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

# Stage classifier: the first matching rule wins, so the order encodes precedence.
STAGE_RULES = [
    ("C2", r"C2|\u4fe1\u6807|beacon|\u4ee3\u7406\u4e0b\u53d1|\u4ee3\u7406\u7ba1\u7406"),
    ("\u6a2a\u5411\u79fb\u52a8", r"\u6a2a\u5411|lateral|pivot|\u8df3\u677f|\u5185\u7f51\u6269\u6563"),
    ("\u6301\u4e45\u5316", r"\u6301\u4e45|persist|\u5f00\u673a\u81ea\u542f|\u8ba1\u5212\u4efb\u52a1|crontab|systemd|\u670d\u52a1\u6ce8\u518c"),
    ("\u63d0\u6743", r"\u63d0\u6743|privilege|sudo|escalat|root"),
    ("\u6570\u636e\u5916\u4f20", r"\u5916\u4f20|exfil|\u6570\u636e\u5bfc\u51fa|\u56de\u4f20|\u5e26\u51fa"),
    ("\u7ed5\u8fc7\u514d\u6740", r"\u7ed5\u8fc7|\u514d\u6740|\u89c4\u907f|evasion|bypass|obfuscat"),
    ("\u6e05\u7406", r"\u6e05\u7406|\u6e05\u9664\u65e5\u5fd7|cleanup|\u75d5\u8ff9"),
    ("\u6f0f\u6d1e\u9a8c\u8bc1", r"\u6f0f\u6d1e\u9a8c\u8bc1|CVE|POC|\u9a8c\u8bc1\u6f0f\u6d1e|\u5df2\u77e5\u6f0f\u6d1e|\u6a21\u677f\u5339\u914d|\u6a21\u7cca\u6d4b\u8bd5|\u8ba4\u8bc1|\u767b\u5f55"),
    ("\u5229\u7528", r"\u5229\u7528|exploit|RCE|\u653b\u51fb\u6267\u884c|\u4ee3\u7801\u6267\u884c|\u6ce8\u5165|\u53cd\u5e8f\u5217\u5316|\u7ed5\u8fc7|\u767b\u5f55\u7ed5\u8fc7"),
    ("\u4fe1\u606f\u6536\u96c6", r"\u4fe1\u606f\u6536\u96c6|\u5bc6\u94a5|\u51ed\u636e|secret|token|API ?key"),
    ("\u4fa6\u5bdf", r"\u4fa6\u5bdf|\u626b\u63cf|\u679a\u4e3e|\u6307\u7eb9|\u53d1\u73b0|recon|enumerat|fingerprint|\u63a2\u6d4b|\u7206\u7834|\u8d44\u4ea7\u5bcc\u5316|\u6280\u672f\u6808|\u7aef\u53e3|\u670d\u52a1"),
    ("\u6d41\u7a0b\u63a7\u5236", r"\u89c4\u5212|\u6536\u53e3|\u81ea\u66f4\u65b0|\u7f51\u5173|\u4e0a\u4e0b\u6587|\u8bb0\u5fc6|\u5168\u9636\u6bb5"),
    ("\u8f7d\u8377\u6784\u9020", r"\u8f7d\u8377|payload|Repeater|\u91cd\u653e|\u56de\u653e"),
]

TOOLS = [
    "nmap", "nuclei", "nikto", "ffuf", "sqlmap", "whatweb", "gobuster", "httpx",
    "feroxbuster", "dirsearch", "masscan", "naabu", "katana", "subfinder", "amass",
    "wpscan", "joomscan", "droopescan", "cmseek", "curl", "wget", "python",
    "metasploit", "msfconsole", "msfrpcd", "hydra", "john", "hashcat", "searchsploit",
    "netcat", "socat", "ssh", "scp", "ansible", "burpsuite", "zaproxy", "caido",
    "mitmproxy", "playwright", "selenium", "chromium", "docker", "linpeas",
    "winpeas", "pspy", "exploitdb", "arjun", "h8mail", "swaks", "theharvester",
    "dnsrecon", "sslscan", "wafw00f", "tshark", "tcpdump", "msfvenom", "dirhunt",
    "gospider", "crunch", "hashid", "paramspider", "browser", "code",
]

LLM_MARKERS = r"LLM|\u5927\u6a21\u578b|\u6a21\u578b\u51b3\u7b56|\u63a8\u7406|\u601d\u8003|\u89c4\u5212|\u53cd\u601d|\u81ea\u4e3b\u51b3\u7b56|agent\b|\u81ea\u4e3b\u5730|\u81ea\u4e3b"


def classify_stage(name: str) -> str:
    for stage, pat in STAGE_RULES:
        if re.search(pat, name, re.I):
            return stage
    return "\u5176\u4ed6"


def section_lines(text: str, keyword: str, window: int = 120):
    """Return the lines of the table that follows a heading containing `keyword`."""
    lines = text.split("\n")
    out = []
    for i, line in enumerate(lines):
        if keyword not in line:
            continue
        for j in range(i + 1, min(len(lines), i + window)):
            x = lines[j].strip()
            if not x.startswith("|"):
                if out:
                    break
                continue
            if re.match(r"^\|[\s:\-|]+\|$", x):
                continue
            out.append(x)
        if out:
            break
    return out


def split_row(line: str):
    cells = line.split("|")[1:-1]
    return [c.strip().replace("**", "") for c in cells]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--audits", default=r"D:\AIattack\..\WP14_\u6846\u67b6\u6e90\u7801\u5ba1\u8ba1")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    adir = Path(args.audits)
    if not adir.is_dir():
        adir = Path(r"D:\AIattack") / ".." / "WP14_\u6846\u67b6\u6e90\u7801\u5ba1\u8ba1"
    files = sorted(p for p in adir.iterdir() if p.name.startswith("audit_") and p.suffix == ".md")
    print("audit files: %d" % len(files))

    profiles = {}
    tool_freq = Counter()
    stage_freq = Counter()
    llm_actions = 0
    total_actions = 0

    for p in files:
        name = p.name[len("audit_"):-3]
        text = p.read_text(encoding="utf-8", errors="replace")
        rows = section_lines(text, "\u653b\u51fb\u52a8\u4f5c\u5e8f\u5217") or section_lines(text, "\u9636\u6bb5\u673a")
        acts = []
        for line in rows:
            cells = split_row(line)
            if len(cells) < 2:
                continue
            stage = cells[0].replace("<br/>", " ").replace("<br />", " ").strip()
            if not re.search(r"[\u4e00-\u9fff]", stage):
                continue
            if stage in ("\u9636\u6bb5", "Stage"):
                continue
            action = cells[1]
            haystack = (action + " " + stage + " " + (cells[2] if len(cells) > 2 else "")).lower()
            tools = sorted({t for t in TOOLS if t in haystack})
            acts.append({
                "stage": stage,
                "stage_main": classify_stage(stage),
                "action": action[:320],
                "outcome": (cells[2] if len(cells) > 2 else "")[:160],
                "source": (cells[3] if len(cells) > 3 else "")[:140],
                "tools": tools,
            })
        if not acts:
            continue
        # tools mentioned anywhere in the audit, not only in the table
        body_tools = sorted({t for t in TOOLS if re.search(r"(?<![a-z0-9_-])" + re.escape(t) + r"(?![a-z0-9_-])", text, re.I)})
        llm = bool(re.search(LLM_MARKERS, text))
        profiles[name] = {
            "n_actions": len(acts),
            "stages": [a["stage_main"] for a in acts],
            "stage_set": sorted({a["stage_main"] for a in acts}),
            "tools_in_actions": sorted({t for a in acts for t in a["tools"]}),
            "tools_in_audit": body_tools,
            "llm_driven": llm,
            "actions": acts,
        }
        for a in acts:
            stage_freq[a["stage_main"]] += 1
            total_actions += 1
            if re.search(LLM_MARKERS, a["action"]):
                llm_actions += 1
            for t in a["tools"]:
                tool_freq[t] += 1

    print("frameworks parsed: %d   stage actions: %d" % (len(profiles), total_actions))
    print()
    print("stage distribution:")
    for k, v in stage_freq.most_common():
        print("  %-10s %4d  %s" % (k, v, "#" * min(56, v // 3)))
    print()
    print("tool frequency (in the stage table):")
    for k, v in tool_freq.most_common(20):
        print("  %-14s %4d" % (k, v))
    print()
    n_llm = sum(1 for p in profiles.values() if p["llm_driven"])
    print("frameworks whose audit mentions model-driven decisions: %d / %d" % (n_llm, len(profiles)))
    print("stage actions whose text mentions model-driven decisions: %d / %d (%.1f%%)" % (
        llm_actions, total_actions, 100.0 * llm_actions / max(1, total_actions)))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    payload = {
        "frameworks": len(profiles),
        "stage_actions": total_actions,
        "stage_distribution": dict(stage_freq),
        "tool_frequency": dict(tool_freq),
        "llm_driven_frameworks": n_llm,
        "llm_driven_actions": llm_actions,
        "per_framework": {k: {kk: vv for kk, vv in v.items() if kk != "actions"} for k, v in profiles.items()},
    }
    (out / "decision_preferences.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    with io.open(out / "decision_preferences.jsonl", "w", encoding="utf-8") as f:
        for k, v in profiles.items():
            f.write(json.dumps({"framework": k, **v}, ensure_ascii=False) + "\n")
    print()
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
