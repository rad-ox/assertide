"""Consumer semantics for Riskweir Enterprise's sequential evidence profile."""

import json
import math
import re

from .jcs import MAX_SAFE_INT, SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes


PROFILE = "riskweir.sequential@1"
PREDICATE = "statistical_threshold_crossed_for_scope"
FIELDS = frozenset("verdict positive_support family_id rule admissible_trials first_crossing_step "
                   "native_replayed checkpoint_verified ledger_head_anchored owner_decision action_authority".split())
VERDICTS = frozenset({"soglia_superata", "prosegui", "incomparabile"})
MEDIA_TYPES = {"checkpoint": "application/json", "ledger": "application/x-ndjson",
               "policy": "application/json", "verdict": "application/json"}
_RULE_FIELDS = frozenset({"rule_id", "null_threshold", "alternative_q", "alpha", "threshold_e", "log_threshold"})
_FLAGS = ("positive_support", "native_replayed", "checkpoint_verified", "ledger_head_anchored")


def _count(value):
    return type(value) is int and 0 <= value <= MAX_SAFE_INT


def valid_body(body):
    result, subject, context = body["result"], body["subject"], body["context"]
    native = {item["role"]: item for item in body["native"]}
    if not (result.keys() == FIELDS and isinstance(result["verdict"], str) and result["verdict"] in VERDICTS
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
            and (not result["checkpoint_verified"] or result["native_replayed"] and "checkpoint" in native)
            and (not result["ledger_head_anchored"] or result["checkpoint_verified"])
            and _count(result["admissible_trials"])):
        return False
    crossing, step = result["verdict"] == "soglia_superata", result["first_crossing_step"]
    rule = result["rule"]
    return (result["positive_support"] == (crossing and result["ledger_head_anchored"])
            and (_count(step) and 0 < step <= result["admissible_trials"] if crossing else step is None)
            and isinstance(rule, dict) and rule.keys() == _RULE_FIELDS
            and rule["rule_id"] == "bernoulli_lr_v1"
            and all(type(rule[key]) in (int, float) and math.isfinite(rule[key])
                    for key in _RULE_FIELDS - {"rule_id"})
            and 0 < rule["alternative_q"] < rule["null_threshold"] < 1
            and 0 < rule["alpha"] < 1 and rule["threshold_e"] > 1 and rule["log_threshold"] > 0)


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
    except (ValueError, KeyError, TypeError, RecursionError):
        return "riskweir_native_projection_mismatch"
    return None


def sequential_obligation(body):
    # The native policy digest commits to the registered lineage and the decision family.
    return "riskweir.sequential:" + sha256_bytes(jcs_bytes([body["result"]["family_id"], body["context"]["policy"]]))


def vote(body):
    result = body["result"]
    state = {"incomparabile": "riskweir_incomparable", "prosegui": "riskweir_continue",
             "soglia_superata": "supports" if result["positive_support"] else "riskweir_unanchored_crossing"}
    return sequential_obligation(body), state[result["verdict"]]
