"""The deployment verdict has to rest on evidence.

A run that evaluated nothing has not measured anything, and a verdict that says
DEPLOYABLE for it tells a deployment that its traffic is safe to ship rules on.  This
is the finding vynazevedo reported on discussion 6, reproduced as a test.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.validation.scan_local_traffic import layer_verdicts, make_verdict


def test_no_evidence_is_not_a_clean_result():
    sig = {'rules_evaluated': 0, 'rules_selected': 66, 'hits_total': 0, 'worst_rule_rate': 0.0}
    beh = {'actors_scored': 0, 'flagged': 0, 'flag_rate': 0.0}
    assert make_verdict(sig, beh) == 'INSUFFICIENT_EVIDENCE'


def test_a_layer_that_measured_nothing_is_reported_separately():
    sig = {'rules_evaluated': 60, 'rules_selected': 66, 'hits_total': 0, 'worst_rule_rate': 0.0}
    beh = {'actors_scored': 0, 'flagged': 0, 'flag_rate': 0.0}
    layers = layer_verdicts(sig, beh)
    assert layers['signature'] == 'DEPLOYABLE'
    assert layers['behaviour'] == 'INSUFFICIENT_EVIDENCE'
    assert make_verdict(sig, beh) == 'INSUFFICIENT_EVIDENCE'


def test_a_clean_evaluated_run_is_still_deployable():
    sig = {'rules_evaluated': 60, 'rules_selected': 66, 'hits_total': 0, 'worst_rule_rate': 0.0}
    beh = {'actors_scored': 100, 'flagged': 0, 'flag_rate': 0.0}
    assert make_verdict(sig, beh) == 'DEPLOYABLE'


def test_a_flag_rate_above_one_percent_wants_a_review():
    sig = {'rules_evaluated': 60, 'rules_selected': 66, 'hits_total': 0, 'worst_rule_rate': 0.0}
    beh = {'actors_scored': 100, 'flagged': 2, 'flag_rate': 0.02}
    assert make_verdict(sig, beh) == 'REVIEW_BEFORE_DEPLOY'


def test_the_behavioural_layer_is_not_measured_by_a_signature_only_run():
    sig = {'rules_evaluated': 60, 'rules_selected': 66, 'hits_total': 0, 'worst_rule_rate': 0.0}
    assert layer_verdicts(sig, None)['behaviour'] == 'NOT_MEASURED'
    assert make_verdict(sig, None) == 'DEPLOYABLE'
