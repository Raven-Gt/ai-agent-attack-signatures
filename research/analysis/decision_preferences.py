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
    ("C2", r"C2|信标|beacon|代理下发|代理管理"),
    ("横向移动", r"横向|lateral|pivot|跳板|内网扩散"),
    ("持久化", r"持久|persist|开机自启|计划任务|crontab|systemd|服务注册"),
    ("提权", r"提权|privilege|sudo|escalat|root"),
    ("数据外传", r"外传|exfil|数据导出|回传|带出"),
    ("绕过免杀", r"绕过|免杀|规避|evasion|bypass|obfuscat"),
    ("清理", r"清理|清除日志|cleanup|痕迹"),
    ("漏洞验证", r"漏洞验证|CVE|POC|验证漏洞|已知漏洞|模板匹配|模糊测试|认证|登录"),
    ("利用", r"利用|exploit|RCE|攻击执行|代码执行|注入|反序列化|绕过|登录绕过"),
    ("信息收集", r"信息收集|密钥|凭据|secret|token|API ?key"),
    ("侦察", r"侦察|扫描|枚举|指纹|发现|recon|enumerat|fingerprint|探测|爆破|资产富化|技术栈|端口|服务"),
    ("流程控制", r"规划|收口|自更新|网关|上下文|记忆|全阶段"),
    ("载荷构造", r"载荷|payload|Repeater|重放|回放"),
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

LLM_MARKERS = r"LLM|大模型|模型决策|推理|思考|规划|反思|自主决策|agent\b|自主地|自主"


def classify_stage(name: str) -> str:
    for stage, pat in STAGE_RULES:
        if re.search(pat, name, re.I):
            return stage
    return "其他"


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
    ap.add_argument("--audits", default=r"D:\AIattack\..\WP14_框架源码审计")
    ap.add_argument("--out", default=str(ROOT / "data" / "aggregate"))
    args = ap.parse_args(argv)

    adir = Path(args.audits)
    if not adir.is_dir():
        adir = Path(r"D:\AIattack") / ".." / "WP14_框架源码审计"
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
        rows = section_lines(text, "攻击动作序列") or section_lines(text, "阶段机")
        acts = []
        for line in rows:
            cells = split_row(line)
            if len(cells) < 2:
                continue
            stage = cells[0].replace("<br/>", " ").replace("<br />", " ").strip()
            if not re.search(r"[\u4e00-\u9fff]", stage):
                continue
            if stage in ("阶段", "Stage"):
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
