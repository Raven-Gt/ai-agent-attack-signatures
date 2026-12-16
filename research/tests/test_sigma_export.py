"""Unit tests for the Sigma exporter, research/ci/export_sigma.py.

Run them with: python -m pytest research/tests -q   (from the repository root)
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.ci import export_sigma as es  # noqa: E402
from research.engine import ioc_match  # noqa: E402


TREE = REPO_ROOT / "sigma" / "rules" / "web" / "webserver_generic"


def _documents():
    rules = [r for r in es.load_rules(es.MIT_RULES)
             if r.get("tier") == "T1" and r.get("field") in es.STANDARD_FIELDS
             and not r.get("is_command")]
    urls = es.load_framework_urls()
    titles = set()
    names = set()
    groups = []
    index = {}
    for rule in rules:
        key = json.dumps(es._detection_value(rule), sort_keys=True)
        if key in index:
            groups[index[key]].append(rule)
            continue
        index[key] = len(groups)
        groups.append([rule])
    documents = {}
    for group in groups:
        name = es._file_name(group[0], names)
        names.add(name)
        documents[name] = es.build_document(group, urls, titles)
    return documents


def test_the_tree_is_not_empty():
    documents = _documents()
    assert documents, "the exporter produced no rules"
    assert len(documents) >= 30


def test_every_committed_rule_is_current():
    """Regenerating the tree must produce exactly the committed files."""
    documents = _documents()
    committed = {p.name for p in TREE.glob("*.yml")}
    assert committed == set(documents), (
        "the committed Sigma tree differs from the export: %s"
        % sorted(committed ^ set(documents)))
    for name, document in documents.items():
        text = (TREE / name).read_text(encoding="utf-8")
        assert text == es.to_yaml(document), "%s is stale" % name


def test_the_rules_carry_the_required_attributes():
    for name, document in _documents().items():
        assert list(document.keys())[0] == "title", name
        assert document["status"] in ("experimental", "test", "stable"), name
        assert document["level"] in ("critical", "high", "medium", "low", "informational"), name
        assert document["logsource"]["category"] == "webserver", name
        assert document["detection"]["condition"] == "selection", name
        assert document["falsepositives"], name
        assert document["tags"], name
        assert document["references"], name
        assert "MITRE ATT&CK" not in str(document), name


def test_the_file_names_follow_the_sigma_convention():
    for name in _documents():
        assert re.match(r"^[a-z0-9_]{10,90}\.yml$", name), name
        assert "_" in name, name
        assert 14 <= len(name) <= 90, name
        assert name.startswith("web_"), name


def test_a_rule_identifier_is_stable():
    """The identifier must not change when the tree is regenerated."""
    first = _documents()
    second = _documents()
    assert {n: d["id"] for n, d in first.items()} == {n: d["id"] for n, d in second.items()}


def test_two_signatures_with_one_matcher_are_merged():
    """The published set carries a pair of signatures with the same matcher."""
    documents = _documents()
    redamon = [d for n, d in documents.items() if "redamon" in n]
    assert redamon, "no RedAmon rules were exported"
    selections = [json.dumps(d["detection"]["selection"], sort_keys=True)
                  for d in redamon]
    assert len(selections) == len(set(selections)), "a duplicate detection survived"
    merged = [d for d in redamon if "same matcher was found" in d["description"]]
    assert merged, "the duplicate pair was not merged"


def test_the_structural_checks_catch_a_broken_rule():
    broken = {
        "not_title_first.yml": {
            "id": "not-a-uuid",
            "title": "A title.",
            "status": "nonsense",
            "date": "yesterday",
            "tags": [],
            "logsource": {},
            "detection": {},
            "falsepositives": [],
            "level": "epic",
        }
    }
    problems = es.structural_checks(broken)
    assert problems, "a broken rule passed the checks"
    joined = " ".join(problems)
    assert "first attribute" in joined
    assert "not a UUID" in joined
    assert "title ends with a full stop" in joined


def test_the_sigma_expression_matches_the_published_matcher():
    """The point of the export: the rule fires on what the engine fires on.

    The exported expression is case sensitive while the published matcher is case
    insensitive, so the comparison is made on the case the upstream framework
    actually sends.
    """
    documents = _documents()
    published = es.load_rules(es.MIT_RULES)
    checked = 0
    for name, document in documents.items():
        selection = document["detection"]["selection"]
        field, expression = list(selection.items())[0]
        modifier = None
        if "|" in field:
            field, modifier = field.split("|", 1)
        sigma_field = field
        # The webserver category carries cs-uri-stem, not cs-uri; a maintainer of the
        # upstream repository runs a check that fails on the latter.
        assert sigma_field in ("cs-user-agent", "cs-uri-stem"), name

        for rule in published:
            if rule.get("tier") != "T1" or rule.get("field") not in es.STANDARD_FIELDS:
                continue
            if es._detection_value(rule) != selection:
                continue
            pattern = str(rule.get("pattern") or "")
            if not pattern or "*" in pattern or " / " in pattern:
                continue
            rx, _ = ioc_match.compile_rule(rule)
            if rx is None:
                continue
            engine_field = "ua" if sigma_field == "cs-user-agent" else "uri"
            sample = {"ua": pattern, "uri": pattern, "body": pattern, "hdr": pattern}
                if modifier.startswith("re"):
                    # Sigma regex matching is case sensitive unless the i modifier
                    # is present, and the matcher in this repository is case
                    # insensitive, so the two have to be compared the same way.
                    flags = re.I if "i" in modifier else 0
                    fired = re.search(expression, pattern, flags) is not None
                fired = re.search(expression, pattern) is not None
            else:
                    # Sigma string matching is case insensitive by default.
                    fired = expression.lower() in pattern.lower()
            assert fired, (name, pattern)
            assert rx.search(sample[engine_field]) is not None, (name, pattern)
            checked += 1
    assert checked >= 20, "only %d rules were compared" % checked
