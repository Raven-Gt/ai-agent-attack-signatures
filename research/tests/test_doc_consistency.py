# -*- coding: utf-8 -*-
"""CI guards preventing stale numeric contradictions in docs and verifying experiment artifacts."""

from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_docs_have_no_contradictory_stale_figures():
    doc_files = [ROOT / "README.md"] + sorted((ROOT / "docs").glob("*.md"))
    forbidden = [
        (r"2\.718%[^\n]*0\.17%", "stale 2.718% point estimate paired with 0.38% CI [0.17%, 0.82%]"),
        (r"4 of the 6[^\n]*33\.33%", "stale 4-of-6 numerator paired with 33.33% (should be 2 of 6)"),
        (r"150 body-field", "stale 150 body-field T1 count (current T1 body count is 25)"),
        (r"0\.05\^\(1/12\)\s*=\s*\*\*0\.807", "0.8074 is 0.05^(1/14), not 0.05^(1/12)"),
    ]
    for path in doc_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for pat, desc in forbidden:
            assert not re.search(pat, text), f"{path.name}: {desc}"


def test_q10_sigma_correlation_gap_artifact():
    p = ROOT / "data" / "aggregate" / "sigma_correlation_gap.json"
    assert p.exists(), "missing Q10 artifact sigma_correlation_gap.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    comps = data["comparisons"]
    assert set(comps.keys()) == {
        "retry_same_endpoint_after_failure",
        "deep_and_broad",
        "auth_endpoint_share",
    }
    # Verify exact platform query numbers match hunting_query_eval.py
    assert comps["retry_same_endpoint_after_failure"]["by_population"]["ai_agent"]["exact_selected"] == 13
    assert comps["deep_and_broad"]["by_population"]["tool_scanner"]["exact_selected"] == 1
    assert comps["auth_endpoint_share"]["by_population"]["tool_scanner"]["approx_selected"] == 31


def test_advanced_features_eval_artifact():
    p = ROOT / "data" / "aggregate" / "advanced_features_eval.json"
    assert p.exists(), "missing advanced_features_eval.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    pops = data["populations"]
    assert pops["ai_agent"]["v1_flagged"] == 16
    assert pops["ai_agent"]["v2_flagged"] >= pops["ai_agent"]["v1_flagged"]
    assert pops["crawler"]["v2_flagged"] == 0
