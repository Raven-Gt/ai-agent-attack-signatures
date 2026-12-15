"""Unit tests for the deployment-side scanner, research/validation/scan_local_traffic.py.

Run them with: python -m pytest research/tests -q   (from the repository root)
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.validation import scan_local_traffic as slt  # noqa: E402


NGINX_LINE = ('203.0.113.7 - - [26/Nov/2026:04:39:54 +0000] "GET /api/v1/users HTTP/1.1" '
              '200 512 "-" "curl/8.23.0"')

ECS_LINE = {
    "@timestamp": "2026-11-26T04:39:54+00:00",
    "source": {"ip": "203.0.113.7"},
    "http": {"request": {"method": "GET",
                         "headers": {"user_agent": "curl/8.23.0", "host": "example.org"},
                         "body": {"content": ""}},
             "response": {"status_code": 200}},
    "url": {"original": "/api/v1/users"},
    "user_agent": {"original": "curl/8.23.0"},
}


def _records(lines, fmt, mapping=None):
    fh = io.StringIO("\n".join(lines))
    reader = slt.open_reader(fh, fmt, mapping or {})[1]
    return list(reader)


def test_nginx_adapter_parses_the_combined_format():
    recs = _records([NGINX_LINE], "nginx")
    assert len(recs) == 1
    r = recs[0]
    assert r["src"] == "203.0.113.7"
    assert r["uri"] == "/api/v1/users"
    assert r["ua"] == "curl/8.23.0"
    assert r["method"] == "GET"
    assert r["status"] == 200
    assert r["ts"] is not None


def test_ecs_adapter_reads_nested_fields():
    recs = _records([json.dumps(ECS_LINE)], "jsonl")
    assert len(recs) == 1
    r = recs[0]
    assert r["src"] == "203.0.113.7"
    assert r["uri"] == "/api/v1/users"
    assert r["ua"] == "curl/8.23.0"
    assert "user_agent: curl/8.23.0" in r["hdr"]


def test_format_detection():
    assert slt.detect_format([NGINX_LINE]) == "nginx"
    assert slt.detect_format([json.dumps(ECS_LINE)]) == "jsonl"


def test_denominators_are_reported_per_field():
    """A rule may only be evaluated if the input carries the field it matches on."""
    recs = _records([NGINX_LINE, NGINX_LINE], "nginx")
    prepared = slt.prepare(slt.load_rules())
    sig = slt.signature_pass(recs, prepared)
    assert sig["denominators"]["user_agent"] == 2
    assert sig["denominators"]["uri"] == 2
    assert sig["denominators"]["header"] == 0
    assert sig["denominators"]["body"] == 0
    assert sig["fields_missing"] == ["header", "body"]
    assert sig["rules_not_evaluated"] > 0
    assert sig["rules_evaluated"] + sig["rules_not_evaluated"] == sig["rules_selected"]
    assert "no header or body" in sig["not_evaluated_reason"]


def test_a_tier1_user_agent_is_detected():
    """A request carrying a tier-1 user agent must fire that rule."""
    rules = slt.load_rules()
    t1 = [r for r in rules
          if r.get("tier") == "T1" and r.get("field") == "user_agent"
          and r.get("match") == "exact" and "*" not in str(r.get("pattern") or "")
          and " / " not in str(r.get("pattern") or "")]
    assert t1, "the published set must contain tier-1 exact user agent rules"
    target = t1[0]
    literal = str(target["pattern"])
    line = NGINX_LINE.replace("curl/8.23.0", literal)
    recs = _records([line], "nginx")
    prepared = slt.prepare(slt.load_rules())
    sig = slt.signature_pass(recs, prepared)
    hit = [x for x in sig["per_rule"] if x["id"] == target["id"]]
    assert hit and hit[0]["hits"] == 1


def test_the_report_carries_no_raw_traffic():
    """The report must be publishable: no address, no path, no user agent, no body."""
    recs = _records([NGINX_LINE], "nginx")
    prepared = slt.prepare(slt.load_rules())
    sig = slt.signature_pass(recs, prepared)
    report = {"input": {"format": "nginx", "source": "a test", "records": len(recs)},
              "signature_pass": sig, "behaviour_pass": None,
              "verdict": slt.make_verdict(sig, None)}
    blob = json.dumps(report)
    for secret in ("203.0.113.7", "/api/v1/users", "curl/8.23.0", "example.org"):
        assert secret not in blob


def test_the_summary_is_pasteable_and_states_the_coverage_gap():
    recs = _records([NGINX_LINE], "nginx")
    prepared = slt.prepare(slt.load_rules())
    sig = slt.signature_pass(recs, prepared)
    report = {"input": {"format": "nginx", "source": "my own traffic", "records": len(recs)},
              "signature_pass": sig, "behaviour_pass": None,
              "verdict": slt.make_verdict(sig, None)}
    text = slt.summary_text(report)
    assert "my own traffic" in text
    assert "could evaluate" in text
    assert "Verdict:" in text


def test_verdict_reflects_what_was_found():
    clean = {"hits_total": 0, "worst_rule_rate": 0.0, "rules_evaluated": 60}
    assert slt.make_verdict(clean, None) == "DEPLOYABLE"
    noisy = {"hits_total": 4, "worst_rule_rate": 0.5, "rules_evaluated": 60}
    assert slt.make_verdict(noisy, None) == "REVIEW_BEFORE_DEPLOY"
    mild = {"hits_total": 1, "worst_rule_rate": 0.0001, "rules_evaluated": 60}
    assert slt.make_verdict(mild, None) == "DEPLOYABLE_WITH_MONITORING"
    nothing = {"hits_total": 0, "worst_rule_rate": 0.0, "rules_evaluated": 0}
    assert slt.make_verdict(nothing, None) == "INSUFFICIENT_EVIDENCE"
