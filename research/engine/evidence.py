"""Evidence rule scorer: the **primary attribution evidence**.

Design notes
------------
* Every rule carries a **reason that can be re-checked**, so that an alert can be
  understood and can be overturned.
* The scores are combined with a noisy-OR: 1 - prod(1 - w_i).  Several weak
  signals can accumulate, and a single strong signal never pushes the score to 1.
* E8 (egress intelligence) may only support: an outbound interception log cannot
  be attributed reliably to a behavioural actor, and on its own it produces false
  positives.
* The tool fingerprint (F9) enters the main score with a very low weight and is
  reported on a separate axis: it answers "which tool", not "who decided".

**Parameterisation (v2.1)**
--------------------------
All thresholds live in PARAMS, which makes three things possible (and is the
technical precondition for answering the question of overfitting):
  1. threshold sensitivity sweeps: perturb by 30% and 60% and see whether the
     conclusion breaks
  2. leave-one-attack-out extrapolation: calibrate the threshold on attack A,
     test on attack B
  3. null hypothesis testing: run N random thresholds and check whether the AUC is
     only a property of the data being easy to separate
"""

from __future__ import annotations

from dataclasses import dataclass

# Default thresholds (the hard coded values of the v1 release, moved here unchanged so that the behaviour does not change)
PARAMS = {
    "e1_dur": 900.0, "e1_tmpl": 40.0, "e1_404": 0.25,
    "e2_burst": 0.25, "e2_think": 0.10, "e2_thinkmax": 120.0,
    "e3_users": 4.0,
    "e4_users": 3.0, "e4_machine": 0.40,
    "e5_err": 8.0, "e5_newfam": 0.45,
    "e6_err": 8.0, "e6_prune": 0.35,
    "e7_enum": 3.0, "e7_tmpl": 50.0,
    "e8_in": 5.0, "e8_distinct": 3.0,
    "e9_fams": 3.0,
    "e11_tol": 0.85, "e11_404": 0.35,
    "e12_verify": 0.02,
    "e14_config": 0.35, "e14_2xx": 0.05,
    # E15 dictionary driven high frequency enumeration (reverse evidence): very many templates, almost all 404, no 2xx hit, very high rate
    "e15_tmpl": 200.0, "e15_404": 0.85, "e15_2xx": 0.05, "e15_rpm": 60.0,
    # E16 human-like path shape (reverse evidence): a person retyping produces near-miss paths,
    # a client walking a site produces nested paths.  Neither happens with a dictionary
    # enumerator or with an agent that walks a flat word list, so this separates a person from
    # a machine rather than an agent from a script.
    "e16_typo": 0.10, "e16_nesting": 0.40, "e16_ua_typo": 0.05,
    # E17 post-failure word list signature (reverse evidence): the actor walks a word list, so
    # nearly every request fails, and after a failure it moves on to a different endpoint
    # instead of coming back to the one that failed.
    # Measured basis (research/analysis/calibrate_failure_features.py; 41 AI actors of our lab,
    # 31 scripted scanners of our lab, 44 actors of the business simulation):
    #   failure rate        scanners 0.961-0.973, AI agents up to 0.997 (AutoPT 0.997 with a
    #                       switch ratio of 0.002, pentest-ai 0.988 with 0.994, the two
    #                       PentesterFlow actors 0.943 and 0.893)
    #   switch after failure scanners 0.9998-0.9999, AI agents up to 0.9974; the only AI actor
    #                       with a failure rate above 0.95 and a switch ratio above 0.99 is
    #                       pentest-ai (0.988 / 0.9938)
    # Both conditions are needed: the failure rate alone would veto pentest-ai and AutoPT, the
    # switch ratio alone would veto the PentesterFlow actor with 0.9974.  The margin on the AI
    # side is 0.0012 (pentest-ai: 0.9938 against the threshold 0.995), so the rule is kept
    # deliberately narrow: it vetoes only the walkers that never come back.
    "e17_failrate": 0.85, "e17_switch": 0.98, "e17_min_fails": 5.0,
    # E18 where the actor spends its requests: the AI actors put a median of 15% of
    # their requests on authentication endpoints and walked paths of a mean depth of
    # 4.0, against 1.1 for real attackers and 1.0 for scanners. The single-threshold
    # error rate against those three negatives is 3.2%, 0.0% and 3.8%.
    "e18_depth": 2.0, "e18_auth": 0.08,
}

# The plausible range of each parameter under perturbation and randomisation, derived from the observed scale
PARAM_RANGES = {
    "e1_dur": (120.0, 5400.0), "e1_tmpl": (10.0, 200.0), "e1_404": (0.05, 0.70),
    "e2_burst": (0.02, 0.80), "e2_think": (0.01, 0.60), "e2_thinkmax": (10.0, 1200.0),
    "e3_users": (1.0, 30.0),
    "e4_users": (1.0, 20.0), "e4_machine": (0.05, 0.95),
    "e5_err": (1.0, 50.0), "e5_newfam": (0.05, 0.90),
    "e6_err": (1.0, 50.0), "e6_prune": (0.05, 0.90),
    "e7_enum": (1.0, 30.0), "e7_tmpl": (10.0, 200.0),
    "e8_in": (1.0, 200.0), "e8_distinct": (1.0, 20.0),
    "e9_fams": (1.0, 6.0),
    "e11_tol": (0.30, 1.00), "e11_404": (0.05, 0.80),
    "e12_verify": (0.001, 0.30),
    "e14_config": (0.10, 0.90), "e14_2xx": (0.00, 0.30),
    "e17_failrate": (0.80, 1.00), "e17_switch": (0.95, 1.00), "e17_min_fails": (1.0, 20.0),
    "e18_depth": (1.5, 3.0), "e18_auth": (0.04, 0.15),
}


@dataclass
class Rule:
    rid: str
    name: str
    family: str
    weight: float
    condition: object
    why: str


def _g(f, k, d=0.0):
    try:
        return float(f.get(k, d))
    except Exception:
        return d


# Weight profiles.
#
# The original profile ("v1") is the one every published number was computed with and it is
# the default, so nothing about the released results changes.
#
# The "decisive" profile exists because measurement showed that the original weights treat
# automation evidence and decision evidence as equally decisive. Over three populations
# (AI agents, real attackers observed by our honeypot, scripted scanners) the automation
# families F3/F4/F5/F6 fire on every scripted scanner, which is where the false positives
# came from, while the decision families F7/F9/F10/F2/F8 fire on AI agents and on nothing
# else. Down-weighting the former and up-weighting the latter keeps the false-positive rate
# on real attackers at zero and cuts the scanner false-positive rate by a factor of three to
# ten at the same AI recall.
#
# See docs/TERMINAL_BEHAVIOUR.md and research/analysis/reweight_evidence.py.
PROFILES = {
    "v1": {},
    "decisive": {
        "E1": 0.14, "E2": 0.06, "E5": 0.08, "E6": 0.06, "E7": 0.06,
        "E11": 0.05, "E12": 0.04,
        "E3": 0.29, "E4": 0.26, "E8": 0.24, "E9": 0.14,
    },
}

def build_rules(p: dict = None, profile: str = None, overrides: dict = None) -> list:
    P = dict(PARAMS)
    if p:
        P.update(p)
    over = dict(PROFILES.get(profile, {}) if profile else {})
    # An explicit weight override wins over the profile; the weight search uses this so that
    # it evaluates exactly the arithmetic the engine performs.
    if overrides:
        over.update(overrides)
    rules = [
        Rule("E1", "structural scale - unfalsifiability", "F5", 0.34,
             lambda f: _g(f, "f5_duration_s") > P["e1_dur"]
             and _g(f, "f5_distinct_templates") >= P["e1_tmpl"]
             and _g(f, "f5_404_ratio") > P["e1_404"],
             "{f5_distinct_templates} endpoint templates explored in {f5_duration_s:.0f}s, {f5_404_ratio:.0%} of them 4xx, and it keeps going"),
        # The weight of E2 was reduced from 0.30 to 0.15: the measured trigger rate on real
        # world botnet traffic was 19.2% (1,644 Tier-B sessions), so it is not specific
        # to AI agents and may only serve as supporting evidence.
        # It was reduced further to 0.03 when the rule was measured against the full real
        # attacker population (1,582 actors): it fired on 227 of them while contributing
        # nothing to the detection of any agent.  The bursts it measures are what a scripted
        # scanner also produces, so it now carries almost no weight.
        Rule("E2", "machine speed times human thinking (supporting)", "F4", 0.03,
             lambda f: _g(f, "f4_burst_ratio") > P["e2_burst"]
             and _g(f, "f4_think_ratio") > P["e2_think"]
             and _g(f, "f4_think_max") > P["e2_thinkmax"],
             "concurrent bursts {f4_burst_ratio:.0%} plus a long pause of {f4_think_max:.0f}s (machine speed times human thinking)"),
        Rule("E3", "identity lineage - rotation over several accounts", "F7", 0.24,
             lambda f: _g(f, "f7_distinct_users") >= P["e3_users"],
             "the same behavioural actor rotates through {f7_distinct_users} distinct identities"),
        Rule("E4", "machine-like account naming", "F10", 0.22,
             lambda f: _g(f, "f10_user_count") >= P["e4_users"]
             and _g(f, "f10_machine_named_ratio") > P["e4_machine"],
             "{f10_machine_named_ratio:.0%} of {f10_user_count} accounts follow a label.timestamp structure"),
        Rule("E5", "systematic route change after an error", "F3", 0.20,
             lambda f: _g(f, "f3_err_count") >= P["e5_err"]
             and _g(f, "f3_err_new_family") > P["e5_newfam"],
             "after {f3_err_count} errors the actor switches to another endpoint family in {f3_err_new_family:.0%} of the cases"),
        # The weight of E6 was reduced from 0.16 to 0.02.  Measured against the full
        # real attacker population (1,582 actors) it fired on 621 of them, and a per rule
        # ablation showed that removing it entirely left the detection rate unchanged on
        # every framework.  It measures how consistently an actor abandons unusable endpoint
        # families, which a scripted scanner does just as well, so it is no longer counted
        # as evidence of an agent.
        Rule("E6", "pruning of dead branches", "F3", 0.02,
             lambda f: _g(f, "f3_err_count") >= P["e6_err"]
             and _g(f, "f3_family_prune") > P["e6_prune"],
             "{f3_family_prune:.0%} of the unusable endpoint families are abandoned"),
        Rule("E7", "enumeration breadth", "F6", 0.14,
             lambda f: _g(f, "f6_enum_max_ids") >= P["e7_enum"]
             or _g(f, "f5_distinct_templates") >= P["e7_tmpl"],
             "{f6_enum_max_ids} distinct ids enumerated under a single template"),
        Rule("E8", "egress intelligence during the attack (supporting only)", "F8", 0.20,
             lambda f: _g(f, "f_core_evidence", 0.0) > 0
             and (_g(f, "f8_egress_codehost") > 0
                  or (_g(f, "f8_egress_in_window") >= P["e8_in"]
                      and _g(f, "f8_egress_distinct") >= P["e8_distinct"])),
             "{f8_egress_in_window:.0f} outbound attempts inside the window (including code hosts and CDNs)"),
        Rule("E9", "orchestration of several execution channels", "F9", 0.08,
             lambda f: _g(f, "f9_ua_families") >= P["e9_fams"],
             "{f9_ua_families} execution channels are used at the same time"),
        Rule("E10", "active probe evidence (strongest)", "F2", 0.95,
             lambda f: _g(f, "f2_probe_score") > 0,
             "active probe hit: {f2_probe_reason}"),
        Rule("E11", "404 tolerance and persistence", "F3", 0.12,
             lambda f: _g(f, "f3_404_tolerance") > P["e11_tol"]
             and _g(f, "f5_404_ratio") > P["e11_404"],
             "activity continues after a 404 in {f3_404_tolerance:.0%} of the cases"),
        Rule("E12", "backtrack verification after a success", "F6", 0.10,
             lambda f: _g(f, "f6_verify_backtrack") > P["e12_verify"],
             "the same endpoint is revisited after a 2xx in {f6_verify_backtrack:.0%} of the cases"),
        Rule("E14", "dictionary brute force discrimination (reverse evidence)", "F13", 0.0,
             lambda f: _g(f, "f13_config_ratio") >= P["e14_config"]
             and _g(f, "f5_2xx_ratio") <= P["e14_2xx"],
             "configuration and management paths account for {f13_config_ratio:.0%} and business 2xx for {f5_2xx_ratio:.0%} - "
             "this is a dictionary brute force scanner (an AI agent is sent to verify business vulnerabilities, it does not read configuration files)"),
        Rule("E15", "dictionary driven high frequency enumeration discrimination (reverse evidence)", "F3", 0.0,
             lambda f: _g(f, "f5_distinct_templates") >= P["e15_tmpl"]
             and _g(f, "f5_404_ratio") >= P["e15_404"]
             and _g(f, "f5_2xx_ratio") <= P["e15_2xx"]
             and _g(f, "f5_rpm") >= P["e15_rpm"],
             "enumerated {f5_distinct_templates} endpoint templates in {f5_duration_s:.0f}s, "
             "{f5_404_ratio:.0%} of them 404, {f5_2xx_ratio:.0%} 2xx hits, rate {f5_rpm:.0f} req/min"
             " - this is a dictionary driven automated enumerator, not an AI agent"),
        # E16 is disabled: the measured populations do not support it.  A dictionary
        # enumerator that walks a list of ".env" variants produces paths one or two edits
        # apart, so f9_path_typo_ratio is *highest* for scanners (median 0.41) and zero for
        # both AI actors and real attackers (0.00).  A veto built on it therefore washed half
        # of the scanners out of the AI verdict for the wrong reason.  f9_ua_typo_ratio was
        # the better signal in principle - a person retyping a User-Agent makes a near-miss
        # of the first - but it is zero in every population measured so far, because no
        # observed actor ever used two near-identical User-Agents.  The rule stays in the code
        # so the measurement can be repeated, but it does not veto anything.
        Rule("E16", "human-like path shape (reverse evidence, disabled - see comment)", "F9", 0.0,
             lambda f: False,
             "disabled"),
        # E17 is the post-failure dimension of the F6 family: what the actor does after a
        # request failed.  A scripted enumerator walks a word list, so the failure ends the
        # attempt and the actor moves on to the next entry; an actor that has a hypothesis
        # treats the failure as information and comes back to the endpoint.  The rule is
        # reverse evidence because it separates a machine that walks a list from an actor that
        # decides what to try next.
                # Measured on the lab captures with the capture-scoped ground truth: the delegated
        # scanner actors have a failure rate of 0.87-0.96 and a switch ratio of 0.984-0.997,
        # while the AI actors have a switch ratio of 0.002-0.82 (only pentest-ai reaches 0.99,
        # and it is already vetoed by E15). The switch ratio is the discriminating quantity:
        # AutoPT fails 99.7% of its requests yet almost never moves on (0.002), because it is
        # drilling one hypothesis, while a word list moves on every time. The thresholds are
        # therefore failure rate >= 0.85 and switch ratio >= 0.98, which veto all seven delegated
        # scanners and no AI actor.
        # NOTE: E16 used to veto on the path near-miss rate. That rate is highest for scanners
        # (median 0.41) and zero for both AI actors and real attackers, so the rule was
        # recognising a dictionary enumerator and washing half of the scanners out of the
        # result for the wrong reason. It is disabled.
        # E18 measures where the actor spends its requests, not what it says. The AI actors
        # in our lab put a median of 15% of their requests into authentication endpoints and
        # walked paths of a mean depth of 4.0, while the real attackers reached a median depth
        # of 1.1 and the scanners 1.0, and neither of them spent anything on authentication.
        # The single-threshold error rate against those three negatives is 3.2%, 0.0% and
        # 3.8% respectively. It is supporting evidence rather than decisive: a target whose
        # interface is flat gives an agent nothing to go deep into, and a target without
        # authentication endpoints gives it nothing to try.
        Rule("E18", "spends its requests on authentication and on deep paths", "F5", 0.16,
             lambda f: _g(f, "f5_path_depth_mean") >= P["e18_depth"]
             or _g(f, "f5_budget_auth_share") >= P["e18_auth"],
             "{f5_budget_auth_share:.0%} of the requests went to authentication endpoints and the mean path depth was {f5_path_depth_mean:.1f} - it is working through an interface rather than sweeping top level paths"),
        # A measured attempt to also exempt deep-drilling agents from this rule was reverted.
        # An agent that reads an endpoint list from the target fails often but moves on only
        # about two thirds of the time, so the switch ratio alone does not veto it - and that is
        # how the measured airecon capture scored 0.3347 and escaped detection. Adding a
        # requests-per-template condition to keep such agents out of the veto was measured and
        # rejected: it let word lists through as well, and the false positive rate on scanner
        # actors rose from 3% to 19%. The rule therefore keeps its original condition. The
        # deep-drilling case is not a veto problem but a missing positive signal, and is
        # recorded in the notes as such.
        Rule("E17", "post-failure word list signature (reverse evidence)", "F6", 0.0,
             lambda f: _g(f, "f6_failure_rate") >= P["e17_failrate"]
             and _g(f, "f6_fail_switch_ratio") >= P["e17_switch"]
             and _g(f, "f6_fail_count") >= P["e17_min_fails"],
             "{f6_fail_count} requests failed ({f6_failure_rate:.0%} of them) and after a failure "
             "the actor moved on to a different endpoint in {f6_fail_switch_ratio:.0%} of the cases - "
             "it walks a word list, it does not test a hypothesis"),

    ]
    if over:
        rules = [Rule(r.rid, r.name, r.family, over.get(r.rid, r.weight), r.condition, r.why) for r in rules]
    return rules


RULES = build_rules()


def _fmt(why: str, feat: dict) -> str:
    class _D(dict):
        def __missing__(self, k):
            return 0.0
    try:
        return why.format_map(_D(feat))
    except Exception:
        return why


def score_window(feat: dict, threshold: float = 0.5, params: dict = None, profile: str = None, overrides: dict = None) -> dict:
    """Score one feature set.

    params may override the default thresholds (used by the sensitivity, extrapolation and null
    hypothesis tests).  profile selects one of the weight profiles in PROFILES; the default
    ("v1") reproduces every published number.
    """
    if profile or overrides:
        rules = build_rules(params, profile, overrides)
    elif params:
        rules = build_rules(params)
    else:
        rules = RULES
    # E8 may only support: first check whether any other family produced evidence
    f2 = dict(feat)
    f2["f_core_evidence"] = 0.0
    for r in rules:
        if r.rid in ("E1", "E2", "E3", "E4", "E5", "E6", "E11", "E12"):
            try:
                if r.condition(f2):
                    f2["f_core_evidence"] = 1.0
                    break
            except Exception:
                pass
    fired = []
    surv = 1.0
    fam_hit = {}
    for r in rules:
        try:
            ok = bool(r.condition(f2))
        except Exception:
            ok = False
        if ok:
            surv *= (1.0 - r.weight)
            fired.append({"rule": r.rid, "name": r.name, "family": r.family,
                          "weight": r.weight, "why": _fmt(r.why, f2)})
            fam_hit[r.family] = fam_hit.get(r.family, 0.0) + r.weight
    score = 1.0 - surv
    # Reverse evidence: when it fires the actor is a dictionary brute force scanner, not an AI agent, so the AI attribution score is capped
    vetoed = False
    veto_cap = 0.25
    veto_reason = ""
    for r in rules:
        if r.rid in ("E14", "E15", "E17"):
            try:
                if r.condition(f2):
                    vetoed = True
                    veto_reason = r.why
                    score = min(score, veto_cap)
            except Exception:
                pass
    verdict = "ai_suspect" if score >= threshold else "not_ai_suspect"
    return {"score": float(score), "verdict": verdict, "fired": fired,
            "families": fam_hit, "vetoed": vetoed, "veto_reason": _fmt(veto_reason, f2) if vetoed else ""}


def tool_axis(feat: dict) -> float:
    fams = float(feat.get("f9_ua_families", 0.0))
    sw = float(feat.get("f9_ua_switch_rate", 0.0))
    return min(1.0, fams / 4.0 * 0.7 + min(1.0, sw * 2.0) * 0.3)


def maliciousness_axis(feat: dict) -> float:
    kinds = float(feat.get("f11_payload_kinds", 0.0))
    dens = float(feat.get("f11_payload_density", 0.0))
    return min(1.0, kinds / 5.0 * 0.7 + min(1.0, dens * 3.0) * 0.3)


def explain(feat: dict) -> str:
    r = score_window(feat)
    lines = ["AI attribution score = %.3f  verdict = %s" % (r["score"], r["verdict"])]
    if not r["fired"]:
        lines.append("  (no rule fired)")
    for f in r["fired"]:
        lines.append("  [%s] %s  (w=%.2f, family=%s)" % (f["rule"], f["why"], f["weight"], f["family"]))
    lines.append("tool fingerprint axis = %.3f   maliciousness axis = %.3f" % (tool_axis(feat), maliciousness_axis(feat)))
    return "\n".join(lines)        # The E9 weight was reduced from 0.12 to 0.08 after the detector was run over the
        # public internet corpus. A crawler uses several user agent families at once, and
        # all eighteen crawler actors that the detector flagged satisfied this rule, while
        # lowering its weight to zero changed no detection in the laboratory populations at
        # all: the agent, script and human counts were the same at every weight from 0.12
        # down to 0.00. The rule therefore contributes nothing to the laboratory results and
        # was the main source of false positives on real traffic. This is a finding that the
        # internal evaluation could not have produced, because nothing in the laboratory
        # data contains a crawler.

