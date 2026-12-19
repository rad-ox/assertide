"""Optional consumer reader for Tarebeam advisory evidence/1 (tarebeam.eval@1).

Strictly separates trace integrity (RFC 8785 JCS digest & replay) from
oracle/label reliability (oracle_mode, judge_disagreements) and bounds claims
to observed (runner, model) pairs without ever promoting advisory exports to
signed Enterprise proofs.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .jcs import JCSError, MAX_SAFE_INT, jcs_bytes, load_strict_json


SCHEMA = "evidence/1"
PROFILE = "tarebeam.eval@1"
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_RECEIPT_SCHEMAS = frozenset({"tarebeam.compare/4", "tarebeam.matrix/1"})
_SCOPES = frozenset({"three_arm", "two_arm_edit", "two_arm_new_skill", "multi_tier_matrix"})
_ORACLE_MODES = frozenset({"executable", "judge", "mixed"})
_ORACLE_PROVENANCE = frozenset({"trace_observed", "caller_declared", "unverified"})
_CLAIM_CEILINGS = frozenset({
    "executable_oracle_verified",
    "executable_oracle_declared",
    "mixed_oracle_with_judge_disagreements",
    "mixed_oracle_advisory",
    "judge_dependent_with_disagreements",
    "judge_dependent_advisory",
    "oracle_unverified",
})
_TOP_KEYS = frozenset({
    "schema", "profile", "engine_version", "canonicalization", "advisory",
    "owner_decision", "action_authority", "source", "claim_scope",
    "trace_integrity", "label_reliability", "diagnostics", "claim_limits",
    "envelope_sha256",
})
_SOURCE_KEYS = frozenset({
    "receipt_schema", "receipt_sha256", "policy_name", "policy_sha256",
    "scope", "verdict", "change_profile", "exit_code",
})
_CLAIM_SCOPE_KEYS = frozenset({
    "runners", "models", "runner_model_pairs", "coexistence_scope",
    "workload_sha256", "stable_skill_payload_sha256", "candidate_skill_payload_sha256",
    "task_count", "negative_case_count", "trial_mode",
    "bounded_to_observed_runners_and_models", "cannot_generalize_to_untested_runners",
})
_TRACE_INTEGRITY_KEYS = frozenset({
    "receipt_digest_valid", "input_digests_valid", "analysis_replayed",
    "experiment_identity_status", "experiment_identity_verified",
    "capture_completeness", "provenance_status", "inputs", "proves_label_validity",
})
_LABEL_RELIABILITY_KEYS = frozenset({
    "oracle_mode", "oracle_provenance", "oracle_mode_counts",
    "executable_oracle_coverage", "judge_disagreements",
    "trace_integrity_does_not_establish_label_reliability",
    "advisory_claim_ceiling",
})
_JUDGE_DISAGREEMENT_KEYS = frozenset({
    "observed_runs", "disagreement_count", "disagreement_rate", "witness_ids",
})


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _nullable_str(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= MAX_SAFE_INT


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _strings(value: Any, *, min_len: int = 0) -> bool:
    return isinstance(value, list) and len(value) >= min_len and all(_text(item) for item in value)


def validate_tarebeam_evidence(raw_or_doc: bytes | dict[str, Any]) -> tuple[bool, dict[str, Any] | None, list[str]]:
    """Validate a tarebeam.eval@1 advisory envelope and its RFC 8785 JCS digest."""
    if isinstance(raw_or_doc, bytes):
        try:
            doc = load_strict_json(raw_or_doc)
        except (JCSError, UnicodeDecodeError, ValueError):
            return False, None, ["tarebeam_invalid_json"]
    else:
        doc = raw_or_doc

    if not isinstance(doc, dict) or doc.keys() != _TOP_KEYS:
        return False, None, ["tarebeam_invalid_envelope"]

    if doc["schema"] != SCHEMA or doc["profile"] != PROFILE:
        return False, None, ["tarebeam_unsupported_profile"]
    if doc["canonicalization"] != "rfc8785-jcs" or not _text(doc["engine_version"]):
        return False, None, ["tarebeam_invalid_canonicalization"]
    if doc["advisory"] is not True or doc["owner_decision"] is not None or doc["action_authority"] != "none":
        return False, None, ["tarebeam_authority_violation"]

    fingerprint = doc["envelope_sha256"]
    if not _hex64(fingerprint):
        return False, None, ["tarebeam_digest_mismatch"]
    payload = {key: value for key, value in doc.items() if key != "envelope_sha256"}
    try:
        computed = hashlib.sha256(jcs_bytes(payload)).hexdigest()
    except JCSError:
        return False, None, ["tarebeam_invalid_json"]
    if computed != fingerprint:
        return False, None, ["tarebeam_digest_mismatch"]

    errors: list[str] = []

    src = doc["source"]
    if not (isinstance(src, dict) and src.keys() == _SOURCE_KEYS
            and src["receipt_schema"] in _RECEIPT_SCHEMAS
            and _hex64(src["receipt_sha256"])
            and _nullable_str(src["policy_name"])
            and (src["policy_sha256"] is None or _hex64(src["policy_sha256"]))
            and src["scope"] in _SCOPES
            and _text(src["verdict"])
            and _nullable_str(src["change_profile"])
            and src["exit_code"] in (0, 1, 2)):
        errors.append("tarebeam_invalid_source")

    cs = doc["claim_scope"]
    if not (isinstance(cs, dict) and cs.keys() == _CLAIM_SCOPE_KEYS
            and _strings(cs["runners"], min_len=1)
            and _strings(cs["models"], min_len=1)
            and isinstance(cs["runner_model_pairs"], list) and len(cs["runner_model_pairs"]) >= 1
            and all(isinstance(p, dict) and p.keys() == {"runner", "model"}
                    and _text(p["runner"]) and _text(p["model"])
                    for p in cs["runner_model_pairs"])
            and (cs["coexistence_scope"] in (None, "isolated", "full_catalog"))
            and all(_nullable_str(cs[k]) for k in (
                "workload_sha256", "stable_skill_payload_sha256", "candidate_skill_payload_sha256"))
            and _count(cs["task_count"]) and cs["task_count"] >= 1
            and (cs["negative_case_count"] is None or _count(cs["negative_case_count"]))
            and cs["trial_mode"] in (None, "single_trial", "multi_trial")):
        errors.append("tarebeam_invalid_claim_scope")
    else:
        if (cs["bounded_to_observed_runners_and_models"] is not True
                or cs["cannot_generalize_to_untested_runners"] is not True):
            errors.append("tarebeam_scope_unbounded")
        pair_runners = {p["runner"] for p in cs["runner_model_pairs"]}
        pair_models = {p["model"] for p in cs["runner_model_pairs"]}
        if not (pair_runners <= set(cs["runners"]) and pair_models <= set(cs["models"])):
            errors.append("tarebeam_invalid_claim_scope")

    ti = doc["trace_integrity"]
    if not (isinstance(ti, dict) and ti.keys() == _TRACE_INTEGRITY_KEYS
            and ti["receipt_digest_valid"] is True
            and ti["input_digests_valid"] in (None, True, False)
            and type(ti["analysis_replayed"]) is bool
            and ti["experiment_identity_status"] in ("verified", "unverified", "mismatch")
            and type(ti["experiment_identity_verified"]) is bool
            and ti["capture_completeness"] in ("complete", "partial", "unknown")
            and ti["provenance_status"] == "unverified"
            and isinstance(ti["inputs"], list) and len(ti["inputs"]) >= 2
            and all(isinstance(item, dict) for item in ti["inputs"])):
        errors.append("tarebeam_invalid_trace_integrity")
    elif ti["proves_label_validity"] is not False:
        errors.append("tarebeam_trace_label_conflation")

    lr = doc["label_reliability"]
    if not (isinstance(lr, dict) and lr.keys() == _LABEL_RELIABILITY_KEYS
            and (lr["oracle_mode"] is None or lr["oracle_mode"] in _ORACLE_MODES)
            and lr["oracle_provenance"] in _ORACLE_PROVENANCE
            and lr["advisory_claim_ceiling"] in _CLAIM_CEILINGS):
        errors.append("tarebeam_invalid_label_reliability")
    else:
        if lr["trace_integrity_does_not_establish_label_reliability"] is not True:
            errors.append("tarebeam_trace_label_conflation")
        jd = lr["judge_disagreements"]
        if not (isinstance(jd, dict) and jd.keys() == _JUDGE_DISAGREEMENT_KEYS
                and (jd["observed_runs"] is None or _count(jd["observed_runs"]))
                and (jd["disagreement_count"] is None or _count(jd["disagreement_count"]))
                and (jd["disagreement_rate"] is None
                     or (type(jd["disagreement_rate"]) in (int, float)
                         and 0 <= jd["disagreement_rate"] <= 1))
                and _strings(jd["witness_ids"])):
            errors.append("tarebeam_invalid_label_reliability")
        elif (lr["oracle_mode"] == "executable"
              and jd["disagreement_count"] is not None and jd["disagreement_count"] > 0):
            errors.append("tarebeam_executable_judge_conflict")

    if not isinstance(doc["diagnostics"], dict) or not _strings(doc["claim_limits"], min_len=1):
        errors.append("tarebeam_invalid_envelope")

    if errors:
        return False, None, list(dict.fromkeys(errors))
    return True, doc, []


def evaluate_tarebeam_claim(
    doc: dict[str, Any],
    *,
    target_runner: str | None = None,
    target_model: str | None = None,
    require_executable_oracle: bool = False,
) -> dict[str, Any]:
    """Evaluate bounded advisory claim coverage for (runner, model) without conflating trace & label validity."""
    cs = doc["claim_scope"]
    ti = doc["trace_integrity"]
    lr = doc["label_reliability"]
    pairs = [(p["runner"], p["model"]) for p in cs["runner_model_pairs"]]
    pair_set = set(pairs)

    reasons: list[str] = ["tarebeam_advisory_only", "trace_integrity_does_not_establish_label_reliability"]
    scope_in_bounds = True
    if target_runner is not None and target_model is not None:
        if (target_runner, target_model) not in pair_set:
            scope_in_bounds = False
            reasons.append("tarebeam_untested_runner_or_model")
    elif target_runner is not None:
        if target_runner not in set(cs["runners"]):
            scope_in_bounds = False
            reasons.append("tarebeam_untested_runner")
    elif target_model is not None:
        if target_model not in set(cs["models"]):
            scope_in_bounds = False
            reasons.append("tarebeam_untested_model")

    oracle_mode = lr["oracle_mode"]
    disagreements = lr["judge_disagreements"]["disagreement_count"]
    executable_satisfied = oracle_mode == "executable" and (disagreements in (None, 0))
    if require_executable_oracle and not executable_satisfied:
        reasons.append("tarebeam_oracle_not_executable")
    if disagreements is not None and disagreements > 0:
        reasons.append("tarebeam_judge_disagreements_present")
    if ti["experiment_identity_status"] == "mismatch":
        reasons.append("tarebeam_experiment_identity_mismatch")

    return {
        "profile": PROFILE,
        "envelope_sha256": doc["envelope_sha256"],
        "advisory": True,
        "classification": "advisory",
        "owner_decision": None,
        "action_authority": "none",
        "source_verdict": doc["source"]["verdict"],
        "claim_scope": {
            "runners": list(cs["runners"]),
            "models": list(cs["models"]),
            "runner_model_pairs": [{"runner": r, "model": m} for r, m in pairs],
            "target_runner": target_runner,
            "target_model": target_model,
            "in_scope": scope_in_bounds,
            "bounded_to_observed_runners_and_models": True,
            "cannot_generalize_to_untested_runners": True,
        },
        "trace_integrity": {
            "receipt_digest_valid": ti["receipt_digest_valid"],
            "input_digests_valid": ti["input_digests_valid"],
            "analysis_replayed": ti["analysis_replayed"],
            "experiment_identity_status": ti["experiment_identity_status"],
            "capture_completeness": ti["capture_completeness"],
            "provenance_status": ti["provenance_status"],
            "proves_label_validity": False,
        },
        "label_reliability": {
            "oracle_mode": oracle_mode,
            "oracle_provenance": lr["oracle_provenance"],
            "judge_disagreements": dict(lr["judge_disagreements"]),
            "advisory_claim_ceiling": lr["advisory_claim_ceiling"],
            "executable_oracle_satisfied": executable_satisfied,
            "trace_integrity_does_not_establish_label_reliability": True,
        },
        "reasons": list(dict.fromkeys(reasons)),
        "claim_limits": list(doc["claim_limits"]),
    }
