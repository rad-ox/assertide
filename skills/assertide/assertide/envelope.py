"""Structural validation for evidence/1, independent of consumer policy."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .intentweld import PROFILE as INTENTWELD_PROFILE, valid_body as _valid_intentweld_body
from .jcs import JCSError, MAX_SAFE_INT, SHA256_PATTERN, evidence_id
from .keelpin import PROFILES as KEELPIN_PROFILES, valid_body as _valid_keelpin_body
from .riskweir import PROFILE as RISKWEIR_PROFILE, valid_body as _valid_riskweir_body


SCHEMA_ID = "evidence/1"
QUANTIFIER_RANK = {"single": 0, "tested_cases": 1, "bounded": 2, "statistical": 3, "universal": 4}
_QUANTIFIER_COVERAGE = {
    "universal": frozenset({"single", "tested_cases", "bounded", "statistical", "universal"}),
    "bounded": frozenset({"single", "tested_cases", "bounded"}),
    "tested_cases": frozenset({"single", "tested_cases"}),
    "single": frozenset({"single"}),
    "statistical": frozenset({"statistical"}),
}
ALLOWED_RELS = frozenset({"derived_from", "supports", "qualifies", "contradicts", "revokes", "supersedes"})
COUNTERGREEN_V1_PROFILE = "countergreen.replay@1"
COUNTERGREEN_V2_PROFILE = "countergreen.replay@2"
COUNTERGREEN_PROFILES = frozenset({COUNTERGREEN_V1_PROFILE, COUNTERGREEN_V2_PROFILE})
CHALLENGE_PROFILE = "drift.challenge@1"
TOMBSTONE_PROFILE = "drift.tombstone@1"
SHIFT_PROFILE = "applicability.shift@1"
SARIF_PROFILE = "ci.sarif@1"
GH_ACTIONS_PROFILE = "ci.gh_actions@1"
GH_ATTESTATION_PROFILE = "ci.gh_attestation@1"
BOM_COHERENCE_PROFILE = "ci.bom_coherence@1"
TEST_RUN_V2_PROFILE = "ci.test_run@2"
EXECUTION_PLAN_PROFILE = "ci.execution_plan@1"
SHIFT_COVERAGE_LIMITATION = "covered_share is population monitoring coverage, not probability of correctness"
EXECUTIVE_PROFILES = frozenset({
    "ci.test_run@1", TEST_RUN_V2_PROFILE, "ci.fix_check@1", "drift.gate@1", SHIFT_PROFILE, SARIF_PROFILE,
    GH_ACTIONS_PROFILE, GH_ATTESTATION_PROFILE, BOM_COHERENCE_PROFILE,
})
KNOWN_PROFILES = EXECUTIVE_PROFILES | frozenset({
    "ci.obligation@1", EXECUTION_PLAN_PROFILE, "evidence.change@1", "claim.verdict@1",
    CHALLENGE_PROFILE, TOMBSTONE_PROFILE, RISKWEIR_PROFILE, INTENTWELD_PROFILE,
}) | COUNTERGREEN_PROFILES | KEELPIN_PROFILES
CLAIM_KINDS = frozenset({"observed", "reported", "inferred", "assumed", "hypothesis", "normative", "predictive", "unknown"})
VERDICT_STATUSES = frozenset({"established", "supported", "partial", "unresolved", "contested", "refuted"})
VERDICT_VALIDITIES = frozenset({"current", "stale"})

_FIELDS = frozenset("schema profile issuer subject context observed_at valid_until origins deps native result assumptions limitations".split())
_SHA256 = re.compile(SHA256_PATTERN)
_EXECUTION = re.compile(rf"(?:dr2x:)?{SHA256_PATTERN}")
_GIT_SNAPSHOT = rf"git:(?:sha1:[0-9a-f]{{40}}|{SHA256_PATTERN})"
_SNAPSHOT = re.compile(rf"{_GIT_SNAPSHOT}|{SHA256_PATTERN}")
_GIT = re.compile(_GIT_SNAPSHOT)
_HEX_GIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_GH_REPO = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
_GH_TAG_REF = re.compile(
    r"refs/tags/(?!.*(?:\.\.|@\{))(?!.*\.$)"
    r"(?:(?!\.)(?![^/]*\.lock(?:/|$))[^/\x00-\x20\x7f~^:?*\[\\]+/)*"
    r"(?!\.)(?![^/]*\.lock$)[^/\x00-\x20\x7f~^:?*\[\\]+"
)
_SHA1_OID = re.compile(r"[0-9a-fA-F]{40}")
_GH_WORKFLOW_URI = re.compile(r"https://[A-Za-z0-9.-]+/[^/\s]+/[^/\s]+/.+@\S+")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def is_test_or_drift_obligation(obligation: Any) -> bool:
    return isinstance(obligation, str) and (
        obligation in {"suite_tests", "drift", "drift_gate"}
        or obligation.startswith(("dr2r:", "dr2b:", "drift."))
    )
_CHANGE_RELS = {"challenge": ("contradicts",), "revoke": ("revokes",),
                "supersede": ("supersedes", "supports")}
_CHECK_OUTCOMES = {"pass", "fail", "inconclusive"}
_BUILD_OPTIONAL = frozenset({"build_profile", "build_digest"})
_DRIFT_REQUIRED = frozenset({"gate", "proof", "behavior", "assurance", "requirement"})
_DRIFT_OPTIONAL = frozenset({"scope_restricted", "unverified_surface", "waivers", "warnings"})
_DR2B = re.compile(rf"dr2b:{SHA256_PATTERN}")
_BOUNDED_QUANTIFIERS = _QUANTIFIER_COVERAGE["bounded"]
_CG_COMPLETION = frozenset({"completed", "partial", "failed", "safely_aborted"})
_CG_REPLAY = frozenset({
    "baseline_stable", "variant_survives", "candidate_passes", "candidate_assert_fails", "inconclusive",
})
_CG_SEMANTIC = frozenset({
    "gap_witness", "defect_witness", "behavioral_divergence", "unresolved_policy",
    "variant_already_caught", "candidate_non_discriminating", "invalid_oracle", "inconclusive",
})
_CG_HEAD_RESULT = frozenset({"pass", "defect_observed", "inconclusive", "not_run"})
_CG_BASE_RELATION = frozenset({
    "pass_on_base", "same_check_and_signature", "different_check_or_signature",
    "inventory_diverged", "symbol_absent_on_base", "base_runtime_error", "not_run",
})
_CG_POSITIVE_CONTROL = frozenset({"passed", "failed", "not_provided"})
_CHALLENGE_DIGESTS = frozenset({
    "commit_id", "reveal_id", "generator_digest", "challenge_digest", "ledger_head",
})
_CHALLENGE_TEXT = frozenset({"beacon_id", "generator_id", "generator_version"})
_CHALLENGE_COUNTS = frozenset({"committed_at_round", "attempts", "failed_attempts"})
_CHALLENGE_FIELDS = _CHALLENGE_DIGESTS | _CHALLENGE_TEXT | _CHALLENGE_COUNTS | {
    "behavior", "round", "binding_verified", "status",
}
_CHALLENGE_STATUSES = frozenset({
    "passed", "failed", "aborted", "beacon_unavailable", "round_future", "round_consumed",
    "replay_detected", "ledger_fork", "generator_drift", "authority_not_independent", "reveal_invalid", "commit_invalid",
})
_TOMBSTONE_FLAGS = frozenset({"authority_external", "rollback_protected"})
_TOMBSTONE_TIMES = frozenset({"checked_at", "observed_window_start", "observed_window_end"})
_TOMBSTONE_POSITIVE_COUNTS = frozenset({"constraints_checked", "inventory_epoch", "list_epoch", "min_list_epoch"})
_TOMBSTONE_VIOLATIONS = frozenset({"must_cease_by_violations", "must_not_reappear_violations"})
_TOMBSTONE_FIELDS = _TOMBSTONE_FLAGS | _TOMBSTONE_TIMES | _TOMBSTONE_POSITIVE_COUNTS | _TOMBSTONE_VIOLATIONS | {
    "environment", "list_head", "target_snapshot", "status",
}
_TOMBSTONE_STATUSES = frozenset({
    "compliant", "advisory_no_external_authority", "must_cease_by_violated", "must_not_reappear_violated",
    "list_epoch_stale", "list_fork_or_tampered", "snapshot_mismatch", "inventory_stale", "inventory_missing",
    "receipt_reused",
})


@dataclass(frozen=True)
class EnvelopeCheckResult:
    valid_envelope: bool
    known_profile: bool
    receipt_id: str | None
    errors: tuple[str, ...]
    error_codes: tuple[str, ...]
    advisory_only: bool


def quantifier_covers(available: str, wanted: str) -> bool:
    return wanted in _QUANTIFIER_COVERAGE.get(available, ())


def quantifier_narrower_or_equal(narrow: str, wide: str) -> bool:
    return quantifier_covers(wide, narrow)


def _closed(value: Any, keys: set[str] | frozenset[str]) -> bool:
    return isinstance(value, dict) and value.keys() == keys


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(_text(item) for item in value)


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def valid_release_tag_proof(value: Any) -> bool:
    return (_closed(value, {"repo", "ref", "observed_oid", "peeled_commit"})
            and _matches(_GH_REPO, value["repo"]) and _matches(_GH_TAG_REF, value["ref"])
            and all(_matches(_SHA1_OID, value[field]) for field in ("observed_oid", "peeled_commit")))


def _member(value: Any, choices: set[str] | frozenset[str] | dict[str, Any]) -> bool:
    return isinstance(value, str) and value in choices


def _ordered(values: list[Any]) -> bool:
    return all(a < b for a, b in zip(values, values[1:]))


def validate_utc(value: Any) -> datetime | None:
    if _matches(_UTC, value):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    return None


def validate_subject(subject: Any) -> list[str]:
    if not _closed(subject, {"id", "snapshot", "scope"}):
        return ["subject must contain exactly id, snapshot and scope"]
    errors = []
    if not _text(subject["id"]):
        errors.append("subject.id must be a non-empty string")
    if not _matches(_SNAPSHOT, subject["snapshot"]):
        errors.append("subject.snapshot must be a Git or SHA-256 digest")
    scope = subject["scope"]
    if not _closed(scope, {"domain", "environment", "quantifier"}):
        errors.append("subject.scope must contain exactly domain, environment and quantifier")
    elif (not _text(scope["domain"]) or not _text(scope["environment"])
          or not _member(scope["quantifier"], QUANTIFIER_RANK)):
        errors.append("subject.scope requires non-empty domain and environment and a known quantifier")
    return errors


def _valid_deps(deps: Any) -> bool:
    return (isinstance(deps, list)
            and all(_closed(dep, {"rel", "ref"}) and _member(dep["rel"], ALLOWED_RELS)
                    and _matches(_SHA256, dep["ref"]) for dep in deps)
            and _ordered([(dep["rel"], dep["ref"]) for dep in deps]))


def _valid_native(native: Any) -> bool:
    return (isinstance(native, list)
            and all(_closed(item, {"role", "media_type", "digest"}) and _text(item["role"])
                    and _text(item["media_type"]) and _matches(_SHA256, item["digest"]) for item in native)
            and _ordered([(item["role"], item["digest"]) for item in native]))


def _integer(value: Any) -> bool:
    # Do not let two different typed counts share one binary64 receipt identity.
    return type(value) is int and abs(value) <= MAX_SAFE_INT


def _count(value: Any) -> bool:
    return _integer(value) and value >= 0


def _valid_build_meta(result: dict[str, Any]) -> bool:
    return (("build_profile" not in result or _text(result["build_profile"]))
            and ("build_digest" not in result or _matches(_SHA256, result["build_digest"])))


def _build_result(result: dict[str, Any], required: set[str], optional: frozenset[str] = _BUILD_OPTIONAL) -> bool:
    return required <= result.keys() <= required | optional and _valid_build_meta(result)


def _json_artifacts(body: dict[str, Any], roles: set[str], required_roles: set[str]) -> bool:
    native = body["native"]
    return (roles == required_roles and len(native) == len(required_roles)
            and all(item["media_type"] == "application/json" for item in native))


def _valid_release_tag_binding(body: dict[str, Any], roles: set[str]) -> bool:
    result = body["result"]
    if "release_tag_proof" not in result:
        return "gh_release_tag_proof" not in roles
    proof = result["release_tag_proof"]
    return ({"gh_release", "gh_release_tag_proof"} <= roles and valid_release_tag_proof(proof)
            and (body["subject"]["snapshot"] == "git:sha1:" + proof["peeled_commit"].lower()
                 or result["outcome"] == "stale_revision"))


def _valid_result(body: dict[str, Any], roles: set[str]) -> bool:
    profile, result = body["profile"], body["result"]
    execution = body["context"]["execution"]
    if profile in KEELPIN_PROFILES:
        return _valid_keelpin_body(body)
    if profile == RISKWEIR_PROFILE:
        return _valid_riskweir_body(body)
    if profile == INTENTWELD_PROFILE:
        return _valid_intentweld_body(body)
    if (profile in {COUNTERGREEN_V1_PROFILE, CHALLENGE_PROFILE, TOMBSTONE_PROFILE}
            and execution is not None and not _matches(_SHA256, execution)):
        return False
    if profile == COUNTERGREEN_V2_PROFILE and not _matches(_SHA256, execution):
        return False
    if profile == "ci.test_run@1":
        return (_build_result(result, {"obligation", "exit_code", "collected", "passed", "failed", "outcome"},
                              _BUILD_OPTIONAL | {"case_ids"})
                and _text(result["obligation"]) and _integer(result["exit_code"])
                and all(_count(result[key]) for key in ("collected", "passed", "failed"))
                and _member(result["outcome"], {"pass", "fail", "empty", "partial"})
                and ("case_ids" not in result or (_strings(result["case_ids"]) and _ordered(result["case_ids"]))))
    if profile == TEST_RUN_V2_PROFILE:
        req = {
            "obligation", "exit_code", "collected", "executed", "passed", "failed",
            "skipped", "flaky", "unknown", "outcome",
            "collected_case_ids", "passed_case_ids", "skipped_case_ids", "failed_case_ids", "attempts",
        }
        if not _build_result(result, req, _BUILD_OPTIONAL | {"plan_digest", "execution_identity", "oracle_id"}):
            return False
        if "plan_digest" in result and not _matches(_SHA256, result["plan_digest"]):
            return False
        if "oracle_id" in result and not _text(result["oracle_id"]):
            return False
        if "execution_identity" in result:
            eid = result["execution_identity"]
            if not (_closed(eid, {"provider", "repository", "workflow_ref", "run_id", "attempt", "group"})
                    and all(_text(eid[k]) for k in ("provider", "repository", "workflow_ref", "run_id", "group"))
                    and _count(eid["attempt"]) and eid["attempt"] >= 1):
                return False
        count_keys = ("collected", "executed", "passed", "failed", "skipped", "flaky", "unknown")
        if not (_text(result["obligation"]) and _integer(result["exit_code"])
                and all(_count(result[k]) for k in count_keys)
                and _member(result["outcome"], {"pass", "fail", "empty", "partial"})):
            return False
        collected, executed = result["collected"], result["executed"]
        passed, failed = result["passed"], result["failed"]
        skipped, flaky, unknown = result["skipped"], result["flaky"], result["unknown"]
        if not (passed + failed + skipped + flaky + unknown == collected
                and passed + failed + flaky <= executed <= collected - skipped):
            return False
        id_keys = ("collected_case_ids", "passed_case_ids", "skipped_case_ids", "failed_case_ids")
        if not all(_strings(result[k]) and _ordered(result[k]) for k in id_keys):
            return False
        c_set = set(result["collected_case_ids"])
        p_set, s_set, f_set = (set(result[k]) for k in id_keys[1:])
        if not (len(p_set) <= passed and len(s_set) <= skipped and len(f_set) <= failed
                and p_set <= c_set and s_set <= c_set and f_set <= c_set
                and p_set.isdisjoint(s_set) and p_set.isdisjoint(f_set) and s_set.isdisjoint(f_set)):
            return False
        attempts = result["attempts"]
        if not isinstance(attempts, list):
            return False
        seen_attempts: list[tuple[bool, str, str, int]] = []
        for item in attempts:
            if not (_closed(item, {"classname", "name", "index", "outcome"})
                    and (item["classname"] is None or _text(item["classname"]))
                    and _text(item["name"])
                    and _count(item["index"]) and item["index"] >= 1
                    and _member(item["outcome"], {"passed", "failed", "skipped", "flaky", "unknown"})):
                return False
            seen_attempts.append((item["classname"] is not None, item["classname"] or "",
                                  item["name"], item["index"]))
        if not _ordered(seen_attempts):
            return False
        expected_outcome = ("fail" if (result["exit_code"] != 0 or failed > 0)
                            else "empty" if collected == 0
                            else "partial" if (skipped > 0 or flaky > 0 or unknown > 0)
                            else "pass")
        return result["outcome"] == expected_outcome
    if profile == EXECUTION_PLAN_PROFILE:
        req = {"plan_id", "obligation", "expected_groups", "expected_cases", "authorized_exclusions", "anchor_ref"}
        if not (_build_result(result, req)
                and _text(result["plan_id"]) and _text(result["obligation"])
                and _strings(result["expected_groups"]) and _ordered(result["expected_groups"])
                and _strings(result["expected_cases"]) and _ordered(result["expected_cases"])
                and (result["expected_groups"] or result["expected_cases"])
                and (result["anchor_ref"] is None or _text(result["anchor_ref"]))
                and "plan" in roles):
            return False
        exclusions = result["authorized_exclusions"]
        if not isinstance(exclusions, list):
            return False
        seen_ex: list[str] = []
        for item in exclusions:
            if not (_closed(item, {"case_id", "reason"}) and _text(item["case_id"]) and _text(item["reason"])):
                return False
            seen_ex.append(item["case_id"])
        return _ordered(seen_ex)
    if profile == "ci.fix_check@1":
        return (_build_result(result, {"obligation", "outcome", "cases_verified"})
                and _text(result["obligation"]) and _member(result["outcome"], _CHECK_OUTCOMES)
                and _count(result["cases_verified"]))
    if profile == "ci.obligation@1":
        return (bool(roles) and _build_result(result, {"obligation", "outcome"}) and _text(result["obligation"])
                and _member(result["outcome"], _CHECK_OUTCOMES))
    if profile == SARIF_PROFILE:
        return (_build_result(result, {"obligation", "tool", "revision_id", "errors", "warnings",
                                       "notes", "runs_checked", "outcome"})
                and _text(result["obligation"]) and _text(result["tool"])
                and (result["revision_id"] is None or _text(result["revision_id"]))
                and all(_count(result[key]) for key in ("errors", "warnings", "notes", "runs_checked"))
                and result["runs_checked"] >= 1 and _member(result["outcome"], {"pass", "fail", "stale_revision"})
                and "sarif" in roles)
    if profile == GH_ACTIONS_PROFILE:
        counts = {"jobs_total", "jobs_passed", "jobs_failed", "jobs_skipped", "jobs_cancelled"}
        return (_build_result(result, counts | {"obligation", "workflow_run_id", "head_sha", "skipped_jobs",
                                                "failed_jobs", "release_immutable", "outcome"},
                              _BUILD_OPTIONAL | {"release_tag_proof"})
                and _text(result["obligation"]) and _text(result["workflow_run_id"])
                and _matches(_GIT, result["head_sha"]) and all(_count(result[key]) for key in counts)
                and all(_strings(result[key]) and _ordered(result[key]) for key in ("skipped_jobs", "failed_jobs"))
                and (result["release_immutable"] is None or type(result["release_immutable"]) is bool)
                and _member(result["outcome"], {"pass", "fail", "partial", "stale_revision"})
                and "gh_run" in roles and _valid_release_tag_binding(body, roles))
    if profile == GH_ATTESTATION_PROFILE:
        required_fields = {
            "obligation", "artifact_name", "artifact_digest", "source_repo", "source_commit",
            "signer_workflow", "signer_digest", "predicate_type", "oidc_issuer",
            "verified_timestamps", "verification_source", "outcome",
        }
        if not _build_result(result, required_fields):
            return False
        artifact_bound = any(
            item["role"].startswith("artifact:") and item["digest"] == result["artifact_digest"]
            for item in body["native"]
        )
        return (_text(result["obligation"]) and not is_test_or_drift_obligation(result["obligation"])
                and _text(result["artifact_name"]) and _matches(_SHA256, result["artifact_digest"])
                and _matches(_GH_REPO, result["source_repo"]) and _matches(_GIT, result["source_commit"])
                and _matches(_GH_WORKFLOW_URI, result["signer_workflow"])
                and _matches(_HEX_GIT, result["signer_digest"])
                and _text(result["predicate_type"]) and _text(result["oidc_issuer"])
                and _count(result["verified_timestamps"])
                and (result["outcome"] != "pass" or result["verified_timestamps"] >= 1)
                and _member(result["verification_source"], {"gh_cli_verified", "trusted_step_output"})
                and _member(result["outcome"], {"pass", "fail", "stale_revision"})
                and "gh_attestation" in roles and artifact_bound)
    if profile == BOM_COHERENCE_PROFILE:
        required_fields = {
            "obligation", "repo", "tag", "bom_commit", "artifact_name",
            "artifact_digest", "checksums_verified", "outcome",
        }
        if not _build_result(result, required_fields):
            return False
        artifact_bound = any(
            item["role"].startswith("artifact:") and item["digest"] == result["artifact_digest"]
            for item in body["native"]
        )
        checksums_ok = (
            (result["checksums_verified"] is None and "checksums" not in roles)
            or (type(result["checksums_verified"]) is bool and "checksums" in roles)
        )
        return (_text(result["obligation"]) and not is_test_or_drift_obligation(result["obligation"])
                and result["obligation"] != "build_provenance"
                and _matches(_GH_REPO, result["repo"])
                and (result["tag"] is None or _text(result["tag"]))
                and (result["bom_commit"] is None or _matches(_GIT, result["bom_commit"]))
                and _text(result["artifact_name"]) and _matches(_SHA256, result["artifact_digest"])
                and checksums_ok
                and _member(result["outcome"], {"pass", "fail", "stale_revision"})
                and "bom" in roles and artifact_bound)
    if profile == "evidence.change@1":
        deps = body["deps"]
        return (_closed(result, {"event"}) and _member(result["event"], _CHANGE_RELS)
                and "notice" in roles
                and tuple(dep["rel"] for dep in deps) == _CHANGE_RELS[result["event"]]
                and len({dep["ref"] for dep in deps}) == len(deps))
    if profile == "claim.verdict@1":
        return (_closed(result, {"claim", "predicate", "kind", "status", "validity", "open"})
                and _matches(_SHA256, result["claim"]) and _text(result["predicate"])
                and _member(result["kind"], CLAIM_KINDS) and _member(result["status"], VERDICT_STATUSES)
                and _member(result["validity"], VERDICT_VALIDITIES)
                and _strings(result["open"]) and _ordered(result["open"])
                and any(item["role"] == "claim" and item["digest"] == result["claim"]
                        for item in body["native"]))
    if profile == "drift.gate@1":
        if not (isinstance(result, dict) and _DRIFT_REQUIRED <= result.keys() <= _DRIFT_REQUIRED | _DRIFT_OPTIONAL):
            return False
        req = result["requirement"]
        req_ok = isinstance(req, str) and ((req.startswith("dr2r:") and len(req) > 5) or _matches(_DR2B, req))
        opt_ok = (("scope_restricted" not in result or type(result["scope_restricted"]) is bool)
                  and all(_strings(result[key]) for key in ("unverified_surface", "waivers", "warnings") if key in result))
        return (_member(result["gate"], {"green", "not_green"})
                and _member(result["proof"], {"missing", "red", "bound", "verified", "killed"})
                and isinstance(result["behavior"], str) and result["behavior"].startswith("dr2b:") and len(result["behavior"]) > 5
                and isinstance(result["assurance"], str) and result["assurance"].startswith("dr2a:") and len(result["assurance"]) > 5
                and req_ok and opt_ok and "verdict" in roles)
    if profile == COUNTERGREEN_V1_PROFILE:
        return (_closed(result, {"base", "replay_status", "semantic_status", "completion_state"})
                and _matches(_GIT, result["base"])
                and body["subject"]["snapshot"].startswith(result["base"].rsplit(":", 1)[0] + ":")
                and body["subject"]["scope"]["quantifier"] in _BOUNDED_QUANTIFIERS
                and _member(result["replay_status"], _CG_REPLAY)
                and _member(result["semantic_status"], _CG_SEMANTIC)
                and _member(result["completion_state"], _CG_COMPLETION)
                and _json_artifacts(body, roles, {"record", "receipt"}))
    if profile == COUNTERGREEN_V2_PROFILE:
        return (_closed(result, {"base", "replay_status", "semantic_status", "head_result",
                                 "base_relation", "positive_control", "completion_state"})
                and _matches(_GIT, result["base"])
                and body["subject"]["snapshot"].startswith(result["base"].rsplit(":", 1)[0] + ":")
                and body["subject"]["scope"]["quantifier"] in _BOUNDED_QUANTIFIERS
                and _member(result["replay_status"], _CG_REPLAY)
                and _member(result["semantic_status"], _CG_SEMANTIC)
                and _member(result["head_result"], _CG_HEAD_RESULT)
                and _member(result["base_relation"], _CG_BASE_RELATION)
                and _member(result["positive_control"], _CG_POSITIVE_CONTROL)
                and _member(result["completion_state"], _CG_COMPLETION)
                and _json_artifacts(body, roles, {"witness"}))
    if profile == CHALLENGE_PROFILE:
        return (_closed(result, _CHALLENGE_FIELDS)
                and _matches(_DR2B, result["behavior"])
                and all(_matches(_SHA256, result[key]) for key in _CHALLENGE_DIGESTS)
                and all(_text(result[key]) for key in _CHALLENGE_TEXT)
                and _count(result["round"]) and result["round"] >= 1
                and all(_count(result[key]) for key in _CHALLENGE_COUNTS)
                and type(result["binding_verified"]) is bool
                and _member(result["status"], _CHALLENGE_STATUSES)
                and _json_artifacts(body, roles, {"challenge", "commit", "ledger"}))
    if profile == TOMBSTONE_PROFILE:
        return (_closed(result, _TOMBSTONE_FIELDS)
                and all(type(result[key]) is bool for key in _TOMBSTONE_FLAGS)
                and all(validate_utc(result[key]) is not None for key in _TOMBSTONE_TIMES)
                and all(_count(result[key]) and result[key] >= 1 for key in _TOMBSTONE_POSITIVE_COUNTS)
                and all(_count(result[key]) for key in _TOMBSTONE_VIOLATIONS)
                and _text(result["environment"]) and _matches(_SHA256, result["list_head"])
                and _matches(_SNAPSHOT, result["target_snapshot"])
                and _member(result["status"], _TOMBSTONE_STATUSES)
                and body["subject"]["scope"]["quantifier"] in _BOUNDED_QUANTIFIERS
                and _json_artifacts(body, roles, {"inventory", "list", "verdict"}))
    if profile == SHIFT_PROFILE:
        if not _closed(result, {"population", "epoch", "metric", "observed_shift", "covered_share", "status"}):
            return False
        shift, covered = result["observed_shift"], result["covered_share"]
        return (all(_text(result[key]) for key in ("population", "epoch", "metric"))
                and (type(shift) is float or _integer(shift)) and math.isfinite(shift) and shift >= 0
                and (covered is None or type(covered) in (int, float)
                     and math.isfinite(covered) and 0 <= covered <= 1)
                and _member(result["status"], {"measured", "inconclusive"}) and "audit" in roles)
    return False


def validate_envelope(body: Any, *, declared_id: str | None = None) -> EnvelopeCheckResult:
    if not _closed(body, _FIELDS):
        return EnvelopeCheckResult(False, False, None, ("expected exactly the evidence/1 fields",),
                                   ("invalid_envelope",), False)
    profile = body["profile"]
    known = _member(profile, KNOWN_PROFILES)
    issues: list[tuple[str, str]] = []
    computed_id = None

    def reject(code: str, message: str) -> None:
        issues.append((code, message))

    if body["schema"] != SCHEMA_ID or not _text(profile) or not _text(body["issuer"]):
        reject("invalid_envelope", "expected evidence/1 schema and non-empty profile and issuer")
    for message in validate_subject(body["subject"]):
        reject("invalid_subject", message)
    context = body["context"]
    context_keys_ok = (
        isinstance(context, dict)
        and (context.keys() == {"policy", "execution"}
             or (profile == RISKWEIR_PROFILE and context.keys() == {"policy", "execution", "custody"}))
    )
    if (not context_keys_ok or not _matches(_SHA256, context["policy"])
            or (context["execution"] is not None and not _matches(_EXECUTION, context["execution"]))):
        reject("invalid_context", "expected context.policy digest and null or a valid execution digest")
    observed, until = validate_utc(body["observed_at"]), body["valid_until"]
    if observed is None or (until is not None and ((end := validate_utc(until)) is None or end <= observed)):
        reject("invalid_timestamp", "expected UTC observation and a null or later UTC expiry")
    if not _strings(body["origins"]) or not _ordered(body["origins"]):
        reject("invalid_origins", "origins must be sorted distinct non-empty strings")
    if not _valid_deps(body["deps"]):
        reject("invalid_dependencies", "deps must be valid and strictly sorted by (rel, ref)")
    if not _valid_native(body["native"]):
        reject("invalid_native", "native must be valid and strictly sorted by (role, digest)")
    if not all(_strings(body[key]) for key in ("assumptions", "limitations")) or not isinstance(body["result"], dict):
        reject("invalid_envelope", "expected string lists for assumptions and limitations, and a result object")
    if not issues:
        try:
            computed_id = evidence_id(body)
        except JCSError as exc:
            reject("invalid_canonical_json", str(exc))
        else:
            if declared_id is not None and declared_id != computed_id:
                reject("receipt_digest_mismatch", "declared ID does not match the canonical body")
            if known:
                roles = {item["role"] for item in body["native"]}
                if profile in EXECUTIVE_PROFILES and (context["execution"] is None or not roles):
                    reject("invalid_execution", "execution profiles require an execution digest and native artifacts")
                if not _valid_result(body, roles):
                    reject("invalid_profile_result", f"result or required bindings are invalid for {profile}")
    if not issues and not known:
        return EnvelopeCheckResult(True, False, computed_id, ("profile is not registered",), ("unknown_profile",), True)
    return EnvelopeCheckResult(not issues, known, computed_id, tuple(message for _, message in issues),
                               tuple(dict.fromkeys(code for code, _ in issues)), False)
