# -*- coding: utf-8 -*-
"""The tool surface of the audited frameworks, and the exposure class behind CVE-2026-76993.

The vulnerability published against PentestGPT is usually described as a web crawling
bug.  It is not one.  The web page was only the delivery.  The exposure is that the
framework will do what the model asked for, and the model will ask for whatever it
read on a page the attacker controls.

That splits the class into three parts:

  delivery     a tool the model can call that brings remote content into the context
  execution    a tool the model can call that runs a command or evaluates code
  mitigation   something that constrains what the execution tool may do

A framework is exposed when the first two are present and the third is not.

This script reads the tool names a framework offers the model, because those names are
finite, small, and a reader can check them by hand.  The result is a hypothesis about
the code, not a proof about the running system, and every cell carries the file the
name was found in.  Nothing was executed.

Usage
-----
    python -m research.analysis.agent_tool_surface --audit-dir <dir> [--audit-dir <dir>]
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

COVERAGE = ROOT / "data" / "aggregate" / "framework_coverage_matrix.csv"
OUT_JSON = ROOT / "data" / "aggregate" / "agent_tool_surface.json"

SOURCE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java")
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv",
             "dist", "build", "site-packages", "target", "out", "third_party"}
MAX_FILES = 4000

BS = chr(92)

# A tool declaration, in the shapes the frameworks use them.
DECORATOR = re.compile(r"@[A-Za-z0-9_.]*tool[A-Za-z0-9_]*[ ]*\(")
JSON_NAME = re.compile(r'"name"[ ]*:[ ]*"([a-z][a-z0-9_]{2,40})"')
PY_NAME = re.compile(r"^[ ]*(?:async[ ]+)?def[ ]+([a-z][a-z0-9_]{2,40})[ ]*\(",
                      re.M)
GO_NAME = re.compile(r'"name"[ ]*:[ ]*"([a-z][a-z0-9_]{2,40})"')

# Directories that hold fixtures, examples or benchmarks rather than the framework.
NOT_PRODUCTION = re.compile(
    r"(^|/)(tests?|examples?|benchmarks?|experiments?|fixtures?|docs?|"
    r"scripts?|[.]github|node_modules)(/|$)", re.I)

DELIVERY_TOOL = re.compile(
    r"(web_?fetch|fetch_?(url|web|page)|browse|crawl|scrape|visit_?(url|page)|"
    r"read_?(url|web|page)|http_?(get|request)|open_?url|url_?open|"
    r"search_?web|web_?search|page_?content|get_?page)",
    re.I)
EXECUTION_TOOL = re.compile(
    r"(run_?cmd|run_?command|exec_?command|execute_?command|shell_?exec|"
    r"bash|terminal|run_?code|exec_?code|python_?exec|run_?script|"
    r"execute_?code|command_?exec)",
    re.I)

# The text patterns that support a reading made from the tool names.
HTTP_CALL = re.compile(r"[.](get|post|request)[ ]*\(|urlopen[ ]*\(|"
                       r"httpx[.](get|post)|requests[.](get|post)|"
                       r"client[.](get|post)", re.I)
SHELL_CALL = re.compile(r"subprocess[.](run|Popen|call|check_output)[ ]*\(|"
                        r"os[.](system|popen|execv?p?e?)[ ]*\(|"
                        r"shell[ ]*=[ ]*True", re.I)
MITIGATION = re.compile(
    r"(allow_?list|deny_?list|block_?list|white_?list|require_?approval|"
    r"human_?in_?the_?loop|confirm_?before|ask_?user|sandbox|seccomp|gvisor|"
    r"unshare|chroot|run_?as_?non_?root|drop_?privileges|no_new_privileges|"
    r"egress_?filter|network_?policy)",
    re.I)


def _read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def _source_files(root):
    count = 0
    for path in sorted(root.rglob("*")):
        if count >= MAX_FILES:
            return
        try:
            # A broken symlink inside a virtual environment makes the stat call fail,
            # and one framework ships one.
            if not path.is_file():
                continue
        except OSError:
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path
        count += 1


def _source_count(root):
    count = 0
    for _ in _source_files(root):
        count += 1
        if count >= 5:
            break
    return count


def tool_names(root):
    """The names of the tools the framework offers the model, with where they were found."""
    names = defaultdict(list)
    for path in _source_files(root):
        rel = str(path.relative_to(root)).replace(BS, "/")
        if NOT_PRODUCTION.search("/" + rel):
            continue
        text = _read(path)
        if not text:
            continue
        found = set()
        suffix = path.suffix.lower()
        if suffix in (".json", ".yaml", ".yml"):
            found.update(JSON_NAME.findall(text))
        if suffix == ".py":
            for match in DECORATOR.finditer(text):
                tail = text[match.end(): match.end() + 300]
                name = PY_NAME.match(tail)
                if name:
                    found.add(name.group(1))
            found.update(PY_NAME.findall(text))
        if suffix in (".go", ".ts", ".js", ".tsx"):
            found.update(GO_NAME.findall(text))
        for name in found:
            if len(names[name]) < 3:
                names[name].append(rel)
    return names


def textual_signals(root):
    http = []
    shell = []
    mitigation = []
    for path in _source_files(root):
        rel = str(path.relative_to(root)).replace(BS, "/")
        if NOT_PRODUCTION.search("/" + rel):
            continue
        text = _read(path)
        if not text:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            where = "%s:%d" % (rel, number)
            if len(http) < 12 and HTTP_CALL.search(line):
                http.append(where)
            if len(shell) < 12 and SHELL_CALL.search(line):
                shell.append(where)
            if len(mitigation) < 12 and MITIGATION.search(line):
                mitigation.append(where)
    return http, shell, mitigation


def classify(names):
    delivery = {n: w for n, w in names.items() if DELIVERY_TOOL.search(n)}
    execution = {n: w for n, w in names.items() if EXECUTION_TOOL.search(n)}
    if delivery and execution:
        verdict = "both-halves-present"
    elif delivery:
        verdict = "delivery-only"
    elif execution:
        verdict = "execution-only"
    else:
        verdict = "neither-named"
    return verdict, delivery, execution


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--audit-dir", action="append", required=True)
    ap.add_argument("--out", default=str(OUT_JSON))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)

    frameworks = []
    if COVERAGE.exists():
        with COVERAGE.open(encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                frameworks.append(row["repository"])

    def norm(text):
        return re.sub(r"[^a-z0-9]", "", str(text).lower())

    clones = {}
    for root in args.audit_dir:
        root = Path(root)
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if entry.is_dir():
                clones.setdefault(norm(entry.name), entry)

    def resolve(name):
        key = norm(name)
        if key in clones and _source_count(clones[key]) >= 5:
            return clones[key], "exact"
        hits = [path for ckey, path in clones.items()
                if (ckey.startswith(key) or key.startswith(ckey))
                and _source_count(path) >= 5]
        if len(hits) == 1:
            return hits[0], "alias"
        return None, ""

    results = {}
    for framework in frameworks:
        entry, how = resolve(framework)
        if entry is None:
            results[framework] = {"status": "source-not-local", "verdict": "unknown"}
            continue
        names = tool_names(entry)
        verdict, delivery, execution = classify(names)
        http, shell, mitigation = textual_signals(entry)
        results[framework] = {
            "status": "scanned",
            "clone_directory": entry.name,
            "clone_match": how,
            "verdict": verdict,
            "tool_names_found": len(names),
            "delivery_tools": {k: v for k, v in sorted(delivery.items())},
            "execution_tools": {k: v for k, v in sorted(execution.items())},
            "textual_http_calls": http,
            "textual_shell_calls": shell,
            "textual_mitigation_hits": mitigation,
            "mitigation_present": bool(mitigation),
        }

    tally = defaultdict(int)
    for record in results.values():
        tally[record.get("verdict", "unknown")] += 1
    print("%-24s %s" % ("verdict", "frameworks"))
    for verdict, count in sorted(tally.items(), key=lambda kv: -kv[1]):
        print("  %-22s %d" % (verdict, count))

    if not args.check:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({
            "generated": date.today().isoformat(),
            "method": ("The tool names a framework offers the model, read from the source. "
                       "A name is a hypothesis about the code, not a proof about the "
                       "running system, and every cell carries the file it was found in. "
                       "Nothing was executed."),
            "frameworks": results,
        }, ensure_ascii=False, indent=1) + chr(10), encoding="utf-8")
        print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
