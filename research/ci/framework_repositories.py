# -*- coding: utf-8 -*-
"""Record the upstream repository of every audited framework.

The Sigma rules have to cite where each marker was read from, and a source path is
only useful with the repository it belongs to.  This script collects the candidates
from the two places the information exists - the git remote of the audited clone, and
the maintainer list - verifies each one against the GitHub API, and writes the result
to data/aggregate/framework_repositories.json.

A candidate that does not resolve is reported and left out, so the file never carries
a link that a reviewer would click and find broken.

Usage
-----
    python -m research.ci.framework_repositories
 \
        --audit-dir <audit directory> --maintainers <maintainer list>

Both arguments point outside the repository: the audit directory holds the
clones the markers were read from, and the maintainer list holds the owners
of the frameworks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.ci.export_sigma import MIT_RULES, load_rules

OUT = ROOT / "data" / "aggregate" / "framework_repositories.json"
USER_AGENT = "ai-agent-attack-signatures"


def _gh_api(path: str):
    """Call the GitHub API, preferring the command line client when it is signed in."""
    try:
        out = subprocess.run(["gh", "api", path], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=30)
        if out.returncode == 0 and out.stdout.strip():
            return json.loads(out.stdout)
    except Exception:
        pass
    request = urllib.request.Request(
        "https://api.github.com/" + path.lstrip("/"),
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=30) as handle:
            return json.loads(handle.read().decode("utf-8"))
    except Exception:
        return None


def _remote_of(directory: Path):
    config = directory / ".git" / "config"
    if not config.exists():
        return None
    text = config.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"url\s*=\s*(\S+)", text)
    if not match:
        return None
    url = match.group(1)
    url = re.sub(r"^git\+", "", url)
    url = re.sub(r"\.git$", "", url)
    if url.startswith("git@github.com:"):
        url = "https://github.com/" + url.split(":", 1)[1]
    if not url.startswith("https://github.com/"):
        return None
    return url


def collect_candidates(audit_dir, maintainers_file, frameworks):
    candidates = {}
    if audit_dir and Path(audit_dir).is_dir():
        for entry in sorted(Path(audit_dir).iterdir()):
            if not entry.is_dir():
                continue
            url = _remote_of(entry)
            if not url:
                continue
            name = entry.name
            candidates[name.lower()] = url
            for framework in frameworks:
                if framework.lower() == name.lower():
                    candidates[framework] = url
    if maintainers_file and Path(maintainers_file).is_file():
        try:
            data = json.loads(Path(maintainers_file).read_text(encoding="utf-8"))
        except Exception:
            data = []
        for entry in data if isinstance(data, list) else []:
            framework = str(entry.get("fw") or "")
            org = str(entry.get("org") or "")
            if not framework or not org:
                continue
            candidates.setdefault(framework, "https://github.com/%s/%s" % (org, framework))
    return candidates


def resolves(url: str) -> bool:
    path = url.replace("https://github.com/", "repos/")
    info = _gh_api(path)
    return bool(info and info.get("id"))


def search_repository(framework: str):
    """Look a repository up by name, for the frameworks whose owner is not the
    framework name."""
    import urllib.parse
    query = urllib.parse.quote("%s in:name" % framework)
    result = _gh_api("search/repositories?q=%s&per_page=5" % query)
    if not result or not result.get("items"):
        return None
    for item in result["items"]:
        if str(item.get("name", "")).lower() == framework.lower():
            return item.get("html_url")
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--audit-dir", default="")
    ap.add_argument("--maintainers", default="")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--check", action="store_true",
                    help="only report, write nothing")
    args = ap.parse_args(argv)

    rules = load_rules(MIT_RULES)
    frameworks = sorted({str(r.get("framework")) for r in rules if r.get("framework")})
    print("frameworks in the published set: %d" % len(frameworks))

    candidates = collect_candidates(args.audit_dir, args.maintainers, frameworks)
    resolved = {}
    unresolved = []
    for framework in frameworks:
        url = candidates.get(framework)
        if url and resolves(url):
            resolved[framework] = url
            print("  %-24s %s" % (framework, url))
            continue
        # The candidate from the maintainer list does not always use the repository
        # name, so fall back to a search before giving up on the framework.
        found = search_repository(framework)
        if found:
            resolved[framework] = found
            print("  %-24s %s  (found by search)" % (framework, found))
            continue
        if url:
            unresolved.append(framework)
            print("  %-24s UNRESOLVED (%s)" % (framework, url))
        else:
            unresolved.append(framework)
            print("  %-24s no candidate" % framework)

    print("")
    print("resolved %d of %d frameworks" % (len(resolved), len(frameworks)))
    if unresolved:
        print("no repository recorded for: %s" % ", ".join(unresolved))

    if args.check:
        return 0

    payload = {
        "generated": date.today().isoformat(),
        "note": ("The upstream repository of every framework whose markers are in the "
                 "published signature set. Used by the Sigma exporter to cite where a "
                 "marker was read from."),
        "frameworks": resolved,
        "unresolved": unresolved,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8")
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
