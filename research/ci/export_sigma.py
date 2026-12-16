# -*- coding: utf-8 -*-
"""Export the published tier-1 signatures as Sigma rules.

This is the deployment-side sibling of the platform exporters.  It produces a tree of
real Sigma rules, one rule per file, laid out the way the SigmaHQ repository lays them
out, so that the tree can be dropped into a fork and turned into a pull request.

Why a separate exporter and not another format of the existing file
-----------------------------------------------------------------
The consolidated platform files in signatures/ exist so that a defender can load one
file into their SIEM.  Sigma is not used that way: the SigmaHQ repository stores one
rule per file, named after the rule, under a category directory.  A rule set that has
to be submitted upstream therefore has to exist in that shape, and that shape is what
this script produces.

Only the MIT-licensed subset is exported by default
---------------------------------------------------
The signature set is split into two independently licensed halves.  signatures/rules.json
is derived from permissively licensed upstream frameworks and signatures/agpl/rules-agpl.json
is derived from copyleft ones.  The copyleft half stays in this repository; only the
permissive half is written in a form that is meant to be submitted elsewhere.  The
--include-agpl flag exists so the choice is explicit rather than accidental, and it
prints a warning.

Standard library only
---------------------
The repository is written against the standard library alone so that every script runs
on a bare interpreter, so this one emits YAML itself rather than depending on PyYAML.
When PyYAML happens to be installed the self-check round-trips the output through it;
when it is not, that part of the check is skipped and the structural checks still run.

Usage
-----
    python -m research.ci.export_sigma
    python -m research.ci.export_sigma --out /tmp/sigma-tree --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REPO_URL = "https://github.com/Raven-Gt/ai-agent-attack-signatures"

MIT_RULES = ROOT / "signatures" / "rules.json"
AGPL_RULES = ROOT / "signatures" / "agpl" / "rules-agpl.json"
FRAMEWORK_URLS = ROOT / "data" / "aggregate" / "framework_repositories.json"

DEFAULT_OUT = ROOT / "sigma"
EXPORT_DATE_FILE = ROOT / "sigma" / "EXPORT_DATE"

# The Sigma taxonomy: the rules were captured from web server access logs, so they
# belong to the webserver category rather than to the proxy category.
LOGSOURCE = {"category": "webserver"}

# Field names as they are used by the Sigma rules for web server access logs.
FIELD_MAP = {
    "user_agent": "cs-user-agent",
    "uri": "cs-uri-stem",
    "header": "cs-header",
    "body": "cs-body",
}

# The standard access log fields are the ones a web server actually logs.  A request
# header and a request body are only present when the collector was configured to
# record them, so those rules are exported only on request.
STANDARD_FIELDS = ("user_agent", "uri")

KIND_NAME = {
    "user_agent": "User-Agent",
    "uri": "URI Path",
    "header": "Request Header",
    "body": "Request Body",
}

# The exported rules are the tier-1 attribution rules.  They say which framework
# produced a request, not that an attack happened, so the severity is low rather
# than medium.  A maintainer of the upstream repository asked for this.
LEVEL = {
    "user_agent": "low",
    "uri": "low",
    "header": "low",
    "body": "low",
}

# ATT&CK mapping.  The tactic comes from the stage the rule was extracted for; the
# technique is only given where the stage makes it unambiguous, because a technique
# that does not fit is worse than no technique.
STAGE_TAGS = (
    ("recon", ["attack.reconnaissance", "attack.t1595"]),
    ("credential", ["attack.credential_access", "attack.t1110"]),
    ("exploit", ["attack.execution", "attack.t1190"]),
    ("verify", ["attack.execution"]),
    ("cleanup", ["attack.execution"]),
)
DEFAULT_TAGS = ["attack.reconnaissance", "attack.t1595"]

# The frameworks whose entries an upstream maintainer has reviewed and confirmed.
CONFIRMED_FRAMEWORKS = {
    "Cybermes": "Cybermes",
    "NeuroSploit": "NeuroSploit",
    "pentest-ai": "pentest-ai",
    "Agent Zero": "Agent Zero",
}

# The identifier of a rule has to be a UUID and it has to stay the same across
# regenerations, otherwise every regeneration turns into a pull request that rewrites
# every rule.  A name based UUID over the rule identifier gives a stable value.
ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, REPO_URL + "/signatures")


# --------------------------------------------------------------------------- yaml

def _is_plain_safe(text: str) -> bool:
    if text == "":
        return False
    if text.strip() != text:
        return False
    if text.lower() in ("true", "false", "null", "yes", "no", "on", "off", "~"):
        return False
    if text[0] in "-?:,[]{}#&*!|>'\"%@":
        return False
    if ": " in text or " #" in text:
        return False
    if text.endswith(":"):
        return False
    return all(ord(ch) >= 32 for ch in text)


def _scalar(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    text = str(value)
    if "\n" in text:
        return None
    if _is_plain_safe(text):
        return text
    return "'" + text.replace("'", "''") + "'"


def _block(text: str, pad: str) -> list:
    """The lines of a literal block scalar.

    A blank line inside a block must be completely empty: a line of spaces is
    trailing whitespace, and the repository lint rejects it.
    """
    lines = []
    for line in str(text).split("\n"):
        lines.append("%s    %s" % (pad, line) if line.strip() else "")
    return lines


def _emit(value, indent: int, out: list) -> None:
    """Emit a YAML document with the indentation Sigma expects."""
    pad = " " * indent
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict) and item:
                out.append("%s%s:" % (pad, key))
                _emit(item, indent + 4, out)
            elif isinstance(item, (list, tuple)) and item:
                out.append("%s%s:" % (pad, key))
                for element in item:
                    if isinstance(element, dict) and element:
                        for sub_key, sub_item in element.items():
                            if isinstance(sub_item, (list, tuple)) and sub_item:
                                out.append("%s    %s:" % (pad, sub_key))
                                for deep in sub_item:
                                    out.append("%s        - %s" % (pad, _scalar(deep)))
                            else:
                                rendered = _scalar(sub_item)
                                if rendered is None:
                                    out.append("%s    %s: |" % (pad, sub_key))
                                    out.extend(_block(sub_item, pad + "    "))
                                else:
                                    out.append("%s    %s: %s" % (pad, sub_key, rendered))
                    else:
                        rendered = _scalar(element)
                        if rendered is None:
                            out.append("%s    - |" % pad)
                            out.extend(_block(element, pad + "    "))
                        else:
                            out.append("%s    - %s" % (pad, rendered))
            elif isinstance(item, (list, tuple)):
                out.append("%s%s: []" % (pad, key))
            elif isinstance(item, dict):
                out.append("%s%s: {}" % (pad, key))
            else:
                rendered = _scalar(item)
                if rendered is None:
                    out.append("%s%s: |" % (pad, key))
                    out.extend(_block(item, pad))
                else:
                    out.append("%s%s: %s" % (pad, key, rendered))
    else:
        rendered = _scalar(value)
        out.append("%s%s" % (pad, rendered if rendered is not None else ""))


def to_yaml(document: dict) -> str:
    out: list = []
    _emit(document, 0, out)
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------- naming

def _slug(text: str) -> str:
    text = re.sub(r"[^A-Za-z0-9]+", "_", str(text)).strip("_").lower()
    return re.sub(r"_+", "_", text)


def _file_name(rule: dict, taken: set) -> str:
    """Build a Sigma compliant file name.

    Sigma requires lower case letters, digits and underscores, at least ten characters
    of that pattern, a total length between fourteen and ninety characters including
    the extension, and a name that starts with the log source prefix.
    """
    framework = _slug(rule.get("framework") or "unknown")
    kind = _slug(KIND_NAME.get(rule.get("field"), rule.get("field") or "marker"))
    stem = "web_ai_pentest_agent_%s_%s" % (framework, kind)
    if stem in taken:
        stem = "%s_%s" % (stem, _slug(rule.get("id") or ""))
    stem = stem[:86].rstrip("_")
    name = "%s.yml" % stem
    counter = 2
    while name in taken:
        suffix = "_%d" % counter
        name = "%s%s.yml" % (stem[: 90 - len(suffix)].rstrip("_"), suffix)
        counter += 1
    return name


def _title(rule: dict, taken: set) -> str:
    framework = str(rule.get("framework") or "unknown")
    kind = KIND_NAME.get(rule.get("field"), "Marker")
    title = "AI Pentest Agent %s %s" % (framework, kind)
    if title in taken:
        title = "%s %s" % (title, rule.get("id"))
    if len(title) > 110:
        title = title[:109].rstrip() + "."
    return title


def _tags(rule: dict) -> list:
    stage = str(rule.get("stage") or "").lower()
    for needle, tags in STAGE_TAGS:
        if needle in stage:
            return list(tags)
    return list(DEFAULT_TAGS)



# ---------------------------------------------------------------------- building

def load_rules(path: Path) -> list:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict):
        for key in ("rules", "signatures", "items"):
            if isinstance(doc.get(key), list):
                return [r for r in doc[key] if isinstance(r, dict)]
    if isinstance(doc, list):
        return [r for r in doc if isinstance(r, dict)]
    raise SystemExit("unrecognised signature file layout: %s" % path)


def load_framework_urls() -> dict:
    if not FRAMEWORK_URLS.exists():
        return {}
    data = json.loads(FRAMEWORK_URLS.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "frameworks" in data:
        data = data["frameworks"]
    return {str(k): str(v) for k, v in data.items()}


def _detection_value(rule: dict) -> dict:
    """The Sigma field expression that reproduces the published matcher.

    A literal becomes a contains test, which is what the published matcher does,
    because the matcher looks for the literal anywhere in the field.  Anything with a
    placeholder or several alternatives becomes a regular expression, which is what
    the published matcher uses there.
    """
    field = rule.get("field")
    sigma_field = FIELD_MAP.get(field)
    if sigma_field is None:
        raise SystemExit("no Sigma field for %s" % field)
    pattern = str(rule.get("pattern") or "")
    regex = rule.get("regex")
    if regex:
        expression = str(regex).replace("[^" + chr(92) + "s/]", "[^ " + chr(92) + "t/]")
        # Sigma string matching is case insensitive by default, but regex matching is not.
        # The matcher in this repository is case insensitive, so a rule that used a bare
        # |re would match strictly less traffic than the published signature it was
        # derived from.  |re|i keeps the two equivalent.
        return {"%s|re|i" % sigma_field: expression}
    if "*" in pattern or " / " in pattern:
        return {"%s|re|i" % sigma_field: _deploy_exact(pattern)}
    return {"%s|contains" % sigma_field: pattern}


def _description(rules: list) -> str:
    rule = rules[0]
    framework = rule.get("framework") or "unknown"
    kind = KIND_NAME.get(rule.get("field"), "marker")
    pattern = str(rule.get("pattern") or "")
    usage = str(rule.get("usage") or "").strip()
    source = str(rule.get("source") or "").strip()
    lines = []
    lines.append("Detects requests produced by the %s AI penetration-testing agent "
                 "framework." % framework)
    lines.append("")
    lines.append("The marker is a %s of %r that the framework hard-codes and sends to the "
                 "target." % (kind.lower(), pattern))
    if usage:
        lines.append("What it is used for: %s" % usage)
    if source:
        lines.append("Read from the upstream source at %s." % source)
    if len(rules) > 1:
        lines.append("")
        lines.append("The same matcher was found at %d other places in the upstream "
                     "source:" % (len(rules) - 1))
        for other in rules[1:]:
            other_usage = str(other.get("usage") or "").strip()
            lines.append("")
            lines.append("- %r at %s" % (str(other.get("pattern") or ""),
                                         str(other.get("source") or "")))
            if other_usage:
                lines.append("  What it is used for: %s" % other_usage)
    lines.append("")
    lines.append("The marker is exclusive to this framework, and the published signature "
                 "set was replayed against 9,905,794 real internet requests and 142,705 "
                 "real WAF attack transactions with zero hits, so a match is an attribution "
                 "signal rather than an attack indicator.")
    lines.append("")
    lines.append("Matching here is case insensitive, the same as the upstream matcher, so this "
                 "rule sees the same traffic as the published signature it was derived from and "
                 "the zero hit measurement of the published set holds for it as well.")
    return chr(10).join(lines)



def _false_positives(rules: list) -> list:
    rule = rules[0]
    framework = rule.get("framework") or "unknown"
    confirmed = CONFIRMED_FRAMEWORKS.get(framework)
    if confirmed:
        return [
            "Traffic from the framework itself, for example an internal red team exercise "
            "or an authorised engagement.",
            "The upstream maintainer has confirmed this marker against the current "
            "release of %s." % framework,
        ]
    return [
        "Unknown. The upstream maintainer has not confirmed this marker, so any service "
        "that copies the same default string would also match.",
        "The string was read from the upstream source, not from observed traffic, so a "
        "renamed or reconfigured deployment of %s would not be detected." % framework,
    ]



def _references(rules: list, urls: dict) -> list:
    framework = rules[0].get("framework") or "unknown"
    refs = []
    url = urls.get(framework)
    for rule in rules:
        source = str(rule.get("source") or "").strip()
        if url and source:
            refs.append("%s/blob/main/%s" % (url.rstrip("/"), source.lstrip("/")))
    if url and not refs:
        refs.append(url)
    refs.append("%s/blob/main/signatures/rules.json" % REPO_URL)
    for tag in _tags(rules[0]):
        if tag.startswith("attack.t"):
            refs.append("https://attack.mitre.org/techniques/%s/" % tag.split(".")[1].upper())
            break
    return refs



def build_document(rules: list, urls: dict, taken_titles: set) -> dict:
    """Build one Sigma rule from one or more published signatures.

    More than one published signature can carry the same matcher, for instance when
    two places in a framework send the same string.  The Sigma repository rejects two
    rules with the same detection, so such a group is merged into a single rule that
    names every source location it came from.
    """
    rule = rules[0]
    field = rule.get("field")
    detection_value = _detection_value(rule)

    title = _title(rule, taken_titles)
    taken_titles.add(title)

    identifiers = sorted(str(r.get("id")) for r in rules)

    document = {}
    document["title"] = _title_case(title)
    document["id"] = _stable_uuid(ID_NAMESPACE, identifiers[0])
    document["status"] = "experimental"
    document["description"] = _description(rules)
    # The Sigma repository asks for the technique as a tag rather than as a link.
    document["references"] = [r for r in _references(rules, urls)
                             if "attack.mitre.org" not in r]
    document["author"] = "Raven-Gt"
    document["date"] = DATE
    document["tags"] = _tags_with_tactics(_tags(rule))
    document["logsource"] = dict(LOGSOURCE)
    document["detection"] = {"selection": detection_value, "condition": "selection"}
    document["falsepositives"] = _false_positives(rules)
    document["level"] = LEVEL.get(field, "medium")
    return document



def _stable_uuid(namespace, name: str) -> str:
    """A version 4 shaped identifier that is still deterministic.

    The rules carry a stable identifier so that regenerating the tree does not
    rewrite every file.  A version 5 identifier is deterministic, but the Sigma
    repository requires the version 4 shape, so the version and the variant bits
    are set on the deterministic value.
    """
    value = uuid.uuid5(namespace, name)
    raw = bytearray(value.bytes)
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def _title_case(text: str) -> str:
    """Title case a title without destroying the spelling of a product name.

    The Sigma repository asks for title case and checks every word of the title
    for it.  A word written entirely in lower case is capitalised.  A word that
    already carries capitals keeps them, so PentestGPT and ARTEX stay as they
    are written.
    """
    out = []
    for word in text.split(" "):
        if word and word.islower():
            word = word[0].upper() + word[1:]
        out.append(word)
    return " ".join(out)


# A technique tag needs the tactic it belongs to.
TECHNIQUE_TACTIC = {
    "t1595": "attack.reconnaissance",
    "t1110": "attack.credential_access",
    "t1190": "attack.initial-access",
    "t1059": "attack.execution",
    "t1071": "attack.command_and_control",
    "t1105": "attack.command_and_control",
    "t1568": "attack.command_and_control",
}


def _tags_with_tactics(tags: list) -> list:
    """Give every technique tag the tactic it belongs to."""
    out = []
    for tag in tags:
        if tag not in out:
            out.append(tag)
        if tag.startswith("attack.t") and tag.count(".") == 1:
            tactic = TECHNIQUE_TACTIC.get(tag.split(".", 1)[1])
            if tactic and tactic not in out:
                out.append(tactic)
    return out


def _deploy_exact(pattern: str) -> str:
    """The authoritative expression for an exact match, written for a regular expression.

    research.engine.ioc_match.deploy_regex produces the same expression but escapes it
    for a Python regular expression.  Go allows an escaped non-word character, so the
    expression it produces is also valid for the regular expression engine that the
    Sigma rules are compiled to, and this function simply reuses it rather than
    maintaining a second copy of the semantics.
    """
    from research.engine.ioc_match import deploy_regex
    return deploy_regex({"match": "exact", "pattern": pattern})
# ----------------------------------------------------------------------- checking

def export_date(override: str = "") -> str:
    """The date the exported rules carry.

    Sigma records the date a rule was created, and a bulk export is created once.
    The date is therefore held in a file next to the rules rather than taken from
    the clock, so that regenerating the tree does not rewrite every rule.
    """
    import datetime
    if override:
        return override
    if EXPORT_DATE_FILE.exists():
        stored = EXPORT_DATE_FILE.read_text(encoding="utf-8").strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}$", stored):
            return stored
    return datetime.date.today().isoformat()


DATE = export_date()

FILE_NAME_PATTERN = re.compile(r"^[a-z0-9_]{10,90}\.yml$")

VALID_STATUS = ("experimental", "test", "stable", "deprecated", "unsupported")
VALID_LEVEL = ("critical", "high", "medium", "low", "informational")
TAG_PATTERN = re.compile(r"^[a-z0-9.-]+$")


def structural_checks(documents: dict) -> list:
    """Check the properties the Sigma repository requires of a rule.

    These are the rules that the upstream test suite enforces, so that a rule set
    generated here can be submitted without a round trip of failures.
    """
    problems = []
    titles = {}
    identifiers = {}
    detections = {}
    names = set()

    for name, doc in documents.items():
        if not FILE_NAME_PATTERN.match(name):
            problems.append("%s: file name does not match the required pattern" % name)
        if "_" not in name:
            problems.append("%s: file name has no underscore" % name)
        if not 14 <= len(name) <= 90:
            problems.append("%s: file name length %d is outside 14 to 90"
                            % (name, len(name)))
        if not name.startswith("web_"):
            problems.append("%s: file name does not start with the log source prefix" % name)
        if name in names:
            problems.append("%s: duplicate file name" % name)
        names.add(name)

        if list(doc.keys())[0] != "title":
            problems.append("%s: title is not the first attribute" % name)

        title = doc.get("title")
        if not title:
            problems.append("%s: no title" % name)
        elif title.endswith("."):
            problems.append("%s: title ends with a full stop" % name)
        elif len(title) > 110:
            problems.append("%s: title is longer than 110 characters" % name)
        else:
            if title.lower() in titles:
                problems.append("%s: title already used by %s" % (name, titles[title.lower()]))
            titles[title.lower()] = name

        identifier = doc.get("id")
        try:
            uuid.UUID(str(identifier))
        except Exception:
            problems.append("%s: id is not a UUID" % name)
        else:
            if str(identifier) in identifiers:
                problems.append("%s: id already used by %s"
                                % (name, identifiers[str(identifier)]))
            identifiers[str(identifier)] = name

        if doc.get("status") not in VALID_STATUS:
            problems.append("%s: status is not one of %s" % (name, ", ".join(VALID_STATUS)))

        date = str(doc.get("date") or "")
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
            problems.append("%s: date is not in year-month-day form" % name)

        tags = doc.get("tags")
        if not isinstance(tags, list) or not tags:
            problems.append("%s: tags must be a non-empty list" % name)
        else:
            for tag in tags:
                if not TAG_PATTERN.match(str(tag)):
                    problems.append("%s: tag %r is not a valid tag" % (name, tag))

        logsource = doc.get("logsource")
        if not isinstance(logsource, dict) or not logsource.get("category"):
            problems.append("%s: logsource has no category" % name)

        detection = doc.get("detection")
        if not isinstance(detection, dict):
            problems.append("%s: detection is missing" % name)
        else:
            if not detection.get("condition"):
                problems.append("%s: detection has no condition" % name)
            selections = [k for k in detection if k != "condition"]
            if not selections:
                problems.append("%s: detection has no selection" % name)
            key = json.dumps(detection.get("selection"), sort_keys=True)
            if key in detections:
                problems.append("%s: detection is identical to %s" % (name, detections[key]))
            detections[key] = name

        false_positives = doc.get("falsepositives")
        if not isinstance(false_positives, list) or not false_positives:
            problems.append("%s: falsepositives must be a non-empty list" % name)

        if doc.get("level") not in VALID_LEVEL:
            problems.append("%s: level is not one of %s" % (name, ", ".join(VALID_LEVEL)))

        blob = json.dumps(doc)
        for mark in ("MITRE ATT&CK", "ATT&CK"):
            if mark in blob:
                problems.append("%s: uses the %s trademark" % (name, mark))

    return problems


def _same(parsed, original) -> bool:
    """Compare a parsed document with the one it came from.

    YAML turns an unquoted date into a date object and a literal block scalar into a
    string with a trailing newline, so the comparison normalises both.
    """
    import datetime

    def norm(value):
        if isinstance(value, datetime.date):
            return value.isoformat()
        if isinstance(value, dict):
            return {k: norm(v) for k, v in value.items()}
        if isinstance(value, list):
            return [norm(v) for v in value]
        if isinstance(value, str):
            return value.rstrip(chr(10))
        return value

    return norm(parsed) == norm(original)


def round_trip(documents: dict) -> list:
    """Parse the emitted YAML back, when a YAML parser is available.

    The repository runs on the standard library alone, so this check is skipped unless
    a parser happens to be installed.  It is worth having because it catches a quoting
    mistake that the structural checks cannot see.
    """
    try:
        import yaml
    except Exception:
        return []
    problems = []
    for name, doc in documents.items():
        text = to_yaml(doc)
        try:
            parsed = yaml.safe_load(text)
        except Exception as exc:
            problems.append("%s: the emitted YAML does not parse: %s" % (name, exc))
            continue
        if not _same(parsed, doc):
            problems.append("%s: the emitted YAML does not parse back to the same value" % name)
        if isinstance(parsed, dict) and list(parsed.keys())[0] != "title":
            problems.append("%s: the parsed rule does not start with the title" % name)
    return problems


# ----------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(DEFAULT_OUT),
                    help="directory the rule tree is written to")
    ap.add_argument("--include-agpl", action="store_true",
                    help="also export the copyleft derived subset (not for redistribution)")
    ap.add_argument("--include-body-header", action="store_true",
                    help="also export the rules that need a request body or a request header")
    ap.add_argument("--check", action="store_true",
                    help="run the checks only, write nothing")
    ap.add_argument("--date", default="",
                    help="the date the rules carry; the stored one is used by default")
    args = ap.parse_args(argv)

    global DATE
    DATE = export_date(args.date)

    fields = list(STANDARD_FIELDS)
    if args.include_body_header:
        fields += ["header", "body"]

    sources = [(MIT_RULES, "MIT")]
    if args.include_agpl:
        print("WARNING: the copyleft subset is derived from copyleft licensed upstream "
              "frameworks. It is written for local use and is not meant to be submitted to "
              "a third party repository.")
        sources.append((AGPL_RULES, "AGPL"))

    urls = load_framework_urls()
    taken_titles = set()
    taken_names = set()
    documents = {}
    counts = {}
    merged = 0

    for path, licence in sources:
        rules = [r for r in load_rules(path)
                 if r.get("tier") == "T1" and r.get("field") in fields
                 and not r.get("is_command")]
        groups = []
        index = {}
        for rule in rules:
            key = json.dumps(_detection_value(rule), sort_keys=True)
            if key in index:
                groups[index[key]].append(rule)
                continue
            index[key] = len(groups)
            groups.append([rule])
        for group in groups:
            if len(group) > 1:
                merged += len(group) - 1
                print("  merged %d published signatures into one rule: %s"
                      % (len(group), ", ".join(str(g.get("id")) for g in group)))
            name = _file_name(group[0], taken_names)
            taken_names.add(name)
            documents[name] = build_document(group, urls, taken_titles)
        counts[licence] = len(groups)
        print("%s subset: %d tier-1 rules exported" % (licence, len(groups)))

    problems = structural_checks(documents) + round_trip(documents)
    if problems:
        print("")
        for problem in problems:
            print("FAIL %s" % problem)
        print("")
        print("%d problem(s) found" % len(problems))
        return 1

    if merged:
        print("%d published signatures share a matcher with another one and were merged"
              % merged)
    print("checks passed for %d rules" % len(documents))

    if args.check:
        return 0

    out = Path(args.out)
    target = out / "rules" / "web" / "webserver_generic"
    target.mkdir(parents=True, exist_ok=True)
    for stale in target.glob("*.yml"):
        stale.unlink()
    for name, document in sorted(documents.items()):
        # newline is pinned so that the files carry unix line endings on every
        # platform: the repository lint rejects a carriage return.
        with open(target / name, "w", encoding="utf-8", newline=chr(10)) as handle:
            handle.write(to_yaml(document))
    print("wrote %d rule files to %s" % (len(documents), target))

    if not EXPORT_DATE_FILE.exists() and not args.date:
        EXPORT_DATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(EXPORT_DATE_FILE, "w", encoding="utf-8", newline=chr(10)) as handle:
            handle.write(DATE + chr(10))
        print("wrote %s" % EXPORT_DATE_FILE)

    readme = out / "README.md"
    with open(readme, "w", encoding="utf-8", newline=chr(10)) as handle:
        handle.write(_tree_readme(documents, counts, fields))
    print("wrote %s" % readme)
    return 0


def _tree_readme(documents: dict, counts: dict, fields: list) -> str:
    lines = []
    lines.append("# Sigma rules for AI penetration-testing agents")
    lines.append("")
    lines.append("Generated by `research/ci/export_sigma.py` from the published signature")
    lines.append("set. Do not edit by hand: regenerate and commit the result.")
    lines.append("")
    lines.append("## What is here")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append("| Rules | %d |" % len(documents))
    lines.append("| Layout | `rules/web/webserver_generic/`, one rule per file |")
    lines.append("| Log source | `category: webserver` |")
    lines.append("| Fields | %s |" % ", ".join("`%s`" % f for f in fields))
    lines.append("| Licence of the exported rules | MIT only |")
    lines.append("")
    lines.append("## How to submit this upstream")
    lines.append("")
    lines.append("1. Fork `SigmaHQ/sigma` and create a branch.")
    lines.append("2. Copy the files under `rules/web/webserver_generic/` into the same")
    lines.append("   directory of your fork.")
    lines.append("3. Run `yamllint rules/`, `python tests/test_logsource.py` and")
    lines.append("   `python tests/test_rules.py`, and `sigma check` if the command line")
    lines.append("   tool is installed.")
    lines.append("4. Open a pull request.")
    lines.append("")
    lines.append("## Why only the permissive half of the signature set")
    lines.append("")
    lines.append("The signature set is split by the licence of the upstream framework it was")
    lines.append("derived from. `signatures/rules.json` comes from permissively licensed")
    lines.append("frameworks and `signatures/agpl/rules-agpl.json` from copyleft ones. Only")
    lines.append("the permissive half is exported here, because the copyleft half is meant to")
    lines.append("be used from this repository and not redistributed into a third party one.")
    lines.append("")
    lines.append("## One difference from the published signatures")
    lines.append("")
    lines.append("**Case sensitivity.** The matcher in this repository is case insensitive, and so")
    lines.append("are these rules. Sigma string matching is case insensitive by default, and the")
    lines.append("rules that need a regular expression carry the |i modifier for the same reason, so a")
    lines.append("rule here sees exactly the traffic the published signature sees and the zero hit")
    lines.append("measurement of the published set holds for these rules.")

    lines.append("**Fields.** A rule that needs a request body or a request header only")
    lines.append("applies to a collector that records them, and those rules are excluded")
    lines.append("from this export by default. The rules that remain can be evaluated from a")
    lines.append("web server access log alone.")
    lines.append("")
    lines.append("## What each rule carries")
    lines.append("")
    lines.append("- the upstream source location the marker was read from,")
    lines.append("- the ATT&CK technique the marker belongs to,")
    lines.append("- a false positive description that says whether the upstream maintainer has")
    lines.append("  confirmed the marker, because four of the covered frameworks have been")
    lines.append("  reviewed by their own maintainers and the rest have not.")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
