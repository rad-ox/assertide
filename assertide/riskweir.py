"""Consumer semantics for Riskweir's sequential evidence profile (Free advisory & Enterprise)."""

import json
import math
import re

from .jcs import MAX_SAFE_INT, SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes


PROFILE = "riskweir.sequential@1"
PREDICATE = "statistical_threshold_crossed_for_scope"
FIELDS = frozenset("verdict positive_support family_id rule admissible_trials first_crossing_step "
                   "native_replayed checkpoint_verified ledger_head_anchored owner_decision action_authority".split())
R1_OPTIONAL_FIELDS = frozenset(
    "declared_population effective_population claim_restricted restriction_reasons "
    "missingness_sensitivity prefix_complete head_anchored custody advisory".split()
)
VERDICTS = frozenset({"soglia_superata", "prosegui", "incomparabile"})
POPULATIONS = frozenset({"all_attempted_units", "evaluable_responses_only"})
EFFECTIVE_POPULATIONS = POPULATIONS | frozenset({"evaluable_responses_only_sensitive_to_missingness"})
CUSTODY_MODES = frozenset({"none", "sshsig", "head-cas"})
MEDIA_TYPES = {"checkpoint": "application/json", "ledger": "application/x-ndjson",
               "policy": "application/json", "verdict": "application/json"}
_RULE_FIELDS = frozenset({"rule_id", "null_threshold", "alternative_q", "alpha", "threshold_e", "log_threshold"})
_SENSITIVITY_FIELDS = frozenset({
    "method", "unobservable_trials", "primary_verdict_m_null", "prudent_verdict_m_fail",
    "verdict_changed", "claim_limited", "declared_claim_scope", "effective_claim_scope",
})
_CUSTODY_CONTEXT_FIELDS = frozenset({
    "protocol", "registry_id", "cas_version", "prev_sequence", "prev_hash",
    "head_sequence", "head_hash", "updated_at", "updated_by", "history_digest", "record_digest",
})
_FLAGS = ("positive_support", "native_replayed", "checkpoint_verified", "ledger_head_anchored")


def _count(value):
    return type(value) is int and 0 <= value <= MAX_SAFE_INT


def _nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def _valid_missingness_sensitivity(value):
    if value is None:
        return True
    if not (isinstance(value, dict) and value.keys() == _SENSITIVITY_FIELDS):
        return False
    return (_nonempty_str(value["method"])
            and _count(value["unobservable_trials"])
            and isinstance(value["primary_verdict_m_null"], str) and value["primary_verdict_m_null"] in VERDICTS
            and isinstance(value["prudent_verdict_m_fail"], str) and value["prudent_verdict_m_fail"] in VERDICTS
            and type(value["verdict_changed"]) is bool
            and type(value["claim_limited"]) is bool
            and value["declared_claim_scope"] in POPULATIONS
            and isinstance(value["effective_claim_scope"], str)
            and value["effective_claim_scope"] in EFFECTIVE_POPULATIONS)


def _valid_custody_context(context, result):
    if "custody" not in context:
        return True
    custody = context["custody"]
    res_custody = result.get("custody")
    if custody == "none":
        return res_custody in (None, "none", "sshsig")
    if isinstance(custody, dict) and custody.keys() == _CUSTODY_CONTEXT_FIELDS:
        return (res_custody in (None, "head-cas")
                and all(_nonempty_str(custody[k]) for k in ("protocol", "registry_id", "updated_at", "updated_by"))
                and _count(custody["cas_version"]) and _count(custody["prev_sequence"]) and _count(custody["head_sequence"])
                and all(isinstance(custody[k], str) and re.fullmatch(SHA256_PATTERN, custody[k])
                        for k in ("head_hash", "history_digest", "record_digest"))
                and (custody["prev_hash"] is None
                     or (isinstance(custody["prev_hash"], str) and re.fullmatch(SHA256_PATTERN, custody["prev_hash"]))))
    return False


def valid_body(body):
    result, subject, context = body["result"], body["subject"], body["context"]
    native = {item["role"]: item for item in body["native"]}
    if not (FIELDS <= result.keys() <= FIELDS | R1_OPTIONAL_FIELDS
            and isinstance(result["verdict"], str) and result["verdict"] in VERDICTS
            and isinstance(result["family_id"], str) and result["family_id"].strip()
            and all(type(result[key]) is bool for key in _FLAGS)
            and result["owner_decision"] is None and result["action_authority"] == "none"
            and subject["scope"]["quantifier"] == "statistical"
            and re.fullmatch(SHA256_PATTERN, subject["snapshot"])
            and not body["deps"]
            and len(native) == len(body["native"]) and {"policy", "verdict"} <= native.keys() <= MEDIA_TYPES.keys()
            and all(item["media_type"] == MEDIA_TYPES[role] for role, item in native.items())
            and result["native_replayed"] == ("ledger" in native)
            and context["execution"] == (native["ledger"]["digest"] if "ledger" in native else None)
            and _valid_custody_context(context, result)
            and (not result["checkpoint_verified"] or result["native_replayed"] and "checkpoint" in native)
            and (not result["ledger_head_anchored"] or result["checkpoint_verified"])
            and _count(result["admissible_trials"])):
        return False
    # Validate optional R1 scope and Free advisory metadata when present.
    if "head_anchored" in result:
        if type(result["head_anchored"]) is not bool or result["head_anchored"] != result["ledger_head_anchored"]:
            return False
    if "declared_population" in result:
        if result["declared_population"] not in POPULATIONS:
            return False
    if "effective_population" in result:
        eff = result["effective_population"]
        if result["verdict"] == "incomparabile":
            if eff is not None:
                return False
        elif not (isinstance(eff, str) and eff in EFFECTIVE_POPULATIONS):
            return False
    if "claim_restricted" in result and type(result["claim_restricted"]) is not bool:
        return False
    if "restriction_reasons" in result:
        rr = result["restriction_reasons"]
        if not (isinstance(rr, list) and all(_nonempty_str(item) for item in rr)):
            return False
        if "claim_restricted" in result and result["claim_restricted"] != bool(rr):
            return False
    if "missingness_sensitivity" in result and not _valid_missingness_sensitivity(result["missingness_sensitivity"]):
        return False
    if "prefix_complete" in result and type(result["prefix_complete"]) is not bool:
        return False
    if "custody" in result and result["custody"] not in CUSTODY_MODES:
        return False
    if "advisory" in result:
        if type(result["advisory"]) is not bool:
            return False
        if "custody" in result and result["advisory"] != (result["custody"] == "none"):
            return False

    crossing, step = result["verdict"] == "soglia_superata", result["first_crossing_step"]
    scope_blocks_support = (
        result.get("declared_population") == "all_attempted_units"
        and (
            result.get("effective_population", "all_attempted_units") != "all_attempted_units"
            or result.get("prefix_complete") is False
        )
    )
    expected_support = crossing and result["ledger_head_anchored"] and not scope_blocks_support
    rule = result["rule"]
    return (result["positive_support"] == expected_support
            and (_count(step) and 0 < step <= result["admissible_trials"] if crossing else step is None)
            and isinstance(rule, dict) and rule.keys() == _RULE_FIELDS
            and rule["rule_id"] == "bernoulli_lr_v1"
            and all(type(rule[key]) in (int, float) and math.isfinite(rule[key])
                    for key in _RULE_FIELDS - {"rule_id"})
            and 0 < rule["alternative_q"] < rule["null_threshold"] < 1
            and 0 < rule["alpha"] < 1 and rule["threshold_e"] > 1 and rule["log_threshold"] > 0)


def _expected_r1_scope(verdict_doc, policy_doc, verdict_label, head_anchored):
    pol_obs = policy_doc.get("observation_policy")
    pol_declared = (
        pol_obs["claim_scope"]
        if isinstance(pol_obs, dict) and pol_obs.get("claim_scope") in POPULATIONS
        else "evaluable_responses_only"
    )
    obs = verdict_doc.get("observation")
    if isinstance(obs, dict) and obs.get("claim_scope") in POPULATIONS:
        declared = obs["claim_scope"]
        if declared != pol_declared:
            return None
    else:
        declared = pol_declared

    sens = verdict_doc.get("sensitivity")
    if verdict_label == "incomparabile":
        missingness = None
        effective = None
    elif isinstance(sens, dict):
        missingness = {
            "method": str(sens["method"]),
            "unobservable_trials": int(sens["unobservable_trials"]),
            "primary_verdict_m_null": str(sens["primary_verdict_m_null"]),
            "prudent_verdict_m_fail": str(sens["prudent_verdict_m_fail"]),
            "verdict_changed": bool(sens["verdict_changed"]),
            "claim_limited": bool(sens["claim_limited"]),
            "declared_claim_scope": str(sens["declared_claim_scope"]),
            "effective_claim_scope": str(sens["effective_claim_scope"]),
        }
        effective = str(sens["effective_claim_scope"])
    else:
        missingness = None
        effective = declared

    asgn = verdict_doc.get("assignment")
    if verdict_label == "incomparabile":
        prefix_complete = False
    elif isinstance(asgn, dict):
        prefix_complete = (
            int(asgn.get("queued_out_of_order_trials", 0)) == 0
            and len(asgn.get("expired_missing_units") or []) == 0
        )
    else:
        prefix_complete = True

    reasons = []
    if verdict_label == "incomparabile":
        reasons.append("verdict_incomparabile")
    if missingness is not None and missingness["verdict_changed"]:
        reasons.append("missingness_sensitivity_verdict_flip")
    if (verdict_label != "incomparabile"
            and declared == "all_attempted_units"
            and effective != "all_attempted_units"):
        reasons.append("claim_scope_limited_by_missingness")
    if verdict_label != "incomparabile" and not prefix_complete:
        reasons.append("assignment_prefix_incomplete")
    if not head_anchored:
        reasons.append("ledger_head_not_anchored")

    return {
        "declared_population": declared,
        "effective_population": effective,
        "claim_restricted": bool(reasons),
        "restriction_reasons": reasons,
        "missingness_sensitivity": missingness,
        "prefix_complete": prefix_complete,
        "head_anchored": head_anchored,
    }


def native_problem(body, artifacts):
    """Verify the signed projection and scope pins, not the producer's statistical replay."""
    try:
        policy, verdict = (load_strict_json(artifacts[role]) for role in ("policy", "verdict"))
        projected = body["result"]
        family, digest = projected["family_id"], body["context"]["policy"]
        head = body["subject"]["snapshot"]
        ledger, checkpoint = verdict["ledger"], verdict["checkpoint"]
        # Riskweir's native policy digest is sorted compact JSON, not the carrier's JCS.
        policy_bytes = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                  allow_nan=False).encode("utf-8")
        if not (policy["schema_version"] == "riskweir.policy/1"
                and verdict["schema_version"] == "riskweir.verdict/1"
                and verdict["disposition"] == "ephemeral"
                and policy["family_id"] == verdict["family_id"] == family
                and policy["family_registry_ref"] == verdict["family_registry_ref"]
                and isinstance(policy["lineage_pin"], dict) and policy["lineage_pin"]
                and sha256_bytes(policy_bytes) == verdict["policy_digest"] == digest
                and jcs_bytes(verdict["rule"]) == jcs_bytes(projected["rule"])
                and all(jcs_bytes(pinned) == jcs_bytes(projected["rule"][key]) for key, pinned in (
                    ("rule_id", policy["e_process_rule"]["rule_id"]),
                    ("alternative_q", policy["e_process_rule"]["alternative_q"]),
                    ("alpha", policy["alpha"]), ("null_threshold", policy["null_threshold"])))
                and all(verdict[key] == projected[key] for key in ("verdict", "owner_decision", "action_authority"))
                and ledger["head_hash"] == head and _count(ledger["head_sequence"])
                and _count(ledger["admissible_trials"]) and ledger["admissible_trials"] == projected["admissible_trials"]
                and jcs_bytes(verdict["stopping"]["first_crossing_step"]) == jcs_bytes(projected["first_crossing_step"])
                and (ledger["chain_valid"] is True or projected["verdict"] != "soglia_superata")
                and all(note in body["limitations"] for note in verdict["limitations"])):
            return "riskweir_native_projection_mismatch"
        anchored = projected["native_replayed"] and "checkpoint" in artifacts and checkpoint["verified"] is True
        head_anchored = False
        if "checkpoint" in artifacts:
            cp = load_strict_json(artifacts["checkpoint"])
            if not (cp["schema_version"] == "riskweir.checkpoint/1" and _count(cp["sequence"])
                    and checkpoint["provided"] is True
                    and cp["sequence"] == checkpoint["anchored_sequence"] and cp["entry_hash"] == checkpoint["anchored_hash"]
                    and (not (anchored or not projected["native_replayed"])
                         or cp["family_id"] == family and cp["policy_digest"] == digest)):
                return "riskweir_checkpoint_mismatch"
            head_anchored = anchored and cp["sequence"] == ledger["head_sequence"] and cp["entry_hash"] == head
        elif projected["native_replayed"] and checkpoint["provided"] is True:
            return "riskweir_checkpoint_mismatch"
        if anchored != projected["checkpoint_verified"] or head_anchored != projected["ledger_head_anchored"]:
            return "riskweir_checkpoint_mismatch"
        r1_present = projected.keys() & (R1_OPTIONAL_FIELDS - {"custody", "advisory"})
        if r1_present:
            expected_r1 = _expected_r1_scope(verdict, policy, projected["verdict"], head_anchored)
            if expected_r1 is None:
                return "riskweir_native_projection_mismatch"
            for key in r1_present:
                if jcs_bytes(projected[key]) != jcs_bytes(expected_r1[key]):
                    return "riskweir_native_projection_mismatch"
    except (ValueError, KeyError, TypeError, RecursionError):
        return "riskweir_native_projection_mismatch"
    return None


def scope_summary(body):
    """Extract structured R1 scope metadata with backward-compatible defaults."""
    result = body["result"]
    return {
        "declared_population": result.get("declared_population"),
        "effective_population": result.get("effective_population"),
        "claim_restricted": result.get("claim_restricted"),
        "restriction_reasons": list(result.get("restriction_reasons") or ()),
        "missingness_sensitivity": result.get("missingness_sensitivity"),
        "prefix_complete": result.get("prefix_complete"),
        "head_anchored": result.get("head_anchored", result["ledger_head_anchored"]),
        "custody": result.get("custody"),
        "advisory": result.get("advisory"),
    }


def sequential_obligation(body):
    # The native policy digest commits to the registered lineage and the decision family.
    return "riskweir.sequential:" + sha256_bytes(jcs_bytes([body["result"]["family_id"], body["context"]["policy"]]))


def vote(body, *, requested_population=None):
    result = body["result"]
    obligation = sequential_obligation(body)
    verdict = result["verdict"]
    if verdict == "incomparabile":
        return obligation, "riskweir_incomparable"
    if verdict == "prosegui":
        return obligation, "riskweir_continue"
    if not result["ledger_head_anchored"] or result.get("head_anchored") is False:
        return obligation, "riskweir_unanchored_crossing"
    if result.get("prefix_complete") is False:
        return obligation, "riskweir_prefix_incomplete"
    declared = result.get("declared_population")
    effective = result.get("effective_population")
    restricted = result.get("claim_restricted") is True
    target = requested_population or declared
    if target == "all_attempted_units":
        if (declared != "all_attempted_units"
                or effective != "all_attempted_units"
                or restricted
                or not result["positive_support"]):
            return obligation, "riskweir_claim_restricted"
        return obligation, "supports"
    if target == "evaluable_responses_only":
        if (effective in EFFECTIVE_POPULATIONS
                or (declared is None and result["positive_support"])):
            return obligation, "supports"
        return obligation, "riskweir_claim_restricted"
    return obligation, "supports" if result["positive_support"] else "riskweir_unanchored_crossing"

