"""Consumer semantics for Keelpin's evidence/1 compatibility profile."""

import re
from collections import Counter

from .jcs import MAX_SAFE_INT, SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes
from . import keelpin_v2


PROFILE = "keelpin.compat@1"
PREDICATE = "dependency_compatible_for_scope"
PROFILE_V2 = keelpin_v2.PROFILE
PREDICATE_V2 = keelpin_v2.PREDICATE
PROFILES = frozenset({PROFILE, PROFILE_V2})
DOMAIN = "dependency_compatibility"
STATUSES = ("preservato", "modificato", "non verificato")
COMPLETIONS = ("completed", "partial", "failed", "safely_aborted")
FIELDS = set("mode dependency ecosystem package_manager overall_status completion_state counts "
             "verified_cells unverified_cells removable_on_tested_matrix owner_decision action_authority "
             "material_limits".split())
UNRESOLVED = ("baseline_not_demonstrated", "unattributable_consumer_change")


def _text(value):
    return isinstance(value, str) and bool(value)


def _strings(value):
    return isinstance(value, list) and all(map(_text, value))


def _digest(value):
    return isinstance(value, str) and re.fullmatch(SHA256_PATTERN, value) is not None


def _coordinate(mode, row):
    if mode == "compare":
        versions = [row[key].get("version") if isinstance(row.get(key), dict) else None
                    for key in ("base", "candidate")]
    else:
        versions = [row.get("version"), row.get("workaround_id")]
    return [row.get("environment"), row.get("property_id"), *versions]


def _valid_cell(mode, row, statuses, require_versions):
    if not (isinstance(row, dict) and row.get("status") in statuses and _text(row.get("reason"))):
        return False
    environment, prop, *versions = _coordinate(mode, row)
    return (_text(environment) and _text(prop)
            and all(_text(v) or (not require_versions and v is None) for v in versions))


def _counts(rows):
    seen = Counter(row["status"] for row in rows)
    return {key: seen[key] for key in STATUSES}


def _overall(counts):
    return ("modificato" if counts["modificato"] else
            "non verificato" if counts["non verificato"] else "preservato")


def valid_body(body):
    if body.get("profile") == PROFILE_V2:
        return keelpin_v2.valid_body(body)
    result, scope = body["result"], body["subject"]["scope"]
    roles = {item["role"]: item for item in body["native"]}
    if not (result.keys() == FIELDS and result["mode"] in ("compare", "delete-check")
            and all(_text(result[key]) for key in ("dependency", "ecosystem", "package_manager"))
            and result["completion_state"] in COMPLETIONS
            and result["owner_decision"] is None and result["action_authority"] == "none"
            and _strings(result["material_limits"])
            and scope["domain"] == DOMAIN and scope["quantifier"] == "tested_cases"
            and _digest(body["context"]["execution"])
            and len(body["native"]) == 2 and roles.keys() == {"lock", "report"}
            and all(item["media_type"] == "application/json" for item in roles.values())
            and roles["lock"]["digest"] == body["context"]["policy"]):
        return False
    verified, unverified = result["verified_cells"], result["unverified_cells"]
    if not all(isinstance(group, list) and all(
        _valid_cell(result["mode"], row, statuses, result["mode"] == "delete-check" or (
            group is verified and result["completion_state"] == "completed")) for row in group
    ) for group, statuses in ((verified, STATUSES[:2]), (unverified, STATUSES[2:]))):
        return False
    rows = verified + unverified
    counts = result["counts"]
    if not (rows and isinstance(counts, dict) and counts == _counts(rows)
            and all(type(n) is int and n <= MAX_SAFE_INT for n in counts.values())
            and result["overall_status"] == _overall(counts)):
        return False
    removable = result["removable_on_tested_matrix"]
    return (removable is None if result["mode"] == "compare"
            else removable is (result["overall_status"] == "preservato"))


def native_problem(body, artifacts):
    """Compare the receipt to the exact digest-checked native JSON bytes."""
    if body.get("profile") == PROFILE_V2:
        return keelpin_v2.native_problem(body, artifacts)
    try:
        report, lock = (load_strict_json(artifacts[role]) for role in ("report", "lock"))
        result = body["result"]
        mode = result["mode"]
        scope, consumer = report["scope"], report["consumer"]
        snapshot = consumer["candidate_snapshot" if mode == "compare" else "snapshot"]
        if isinstance(snapshot, str) and re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", snapshot):
            snapshot = f"git:sha{1 if len(snapshot) == 40 else 256}:{snapshot.lower()}"
        if snapshot != body["subject"]["snapshot"]:
            return "keelpin_native_snapshot_mismatch"
        matrix, environments = report["matrix"], scope["environments"]
        execution = report["execution_manifest"]
        if not (report["mode"] == mode and report["schema"] == f"keelpin.{mode}/1"
                and lock["schema"] == "keelpin.lock/1"
                and report["owner_decision"] is None and report["action_authority"] == "none"
                and consumer["lock_sha256"] == body["context"]["policy"]
                and scope["quantifier"] == "tested_cases" and _strings(environments) and environments
                and body["subject"]["scope"]["environment"] == ", ".join(sorted(set(environments)))
                and isinstance(execution, dict) and execution
                and sha256_bytes(jcs_bytes(execution)) == body["context"]["execution"]
                and all(scope[key] == result[key] == pinned for key, pinned in (
                    ("dependency", lock["dependency"]["name"]), ("ecosystem", lock["ecosystem"]),
                    ("package_manager", lock["package_manager"])))
                and report["completion_state"] == result["completion_state"]
                and isinstance(matrix, list) and matrix
                and all(row["environment"] in environments for row in matrix)
                and jcs_bytes([row for row in matrix if row["status"] != STATUSES[2]])
                == jcs_bytes(result["verified_cells"])
                and jcs_bytes([row for row in matrix if row["status"] == STATUSES[2]])
                == jcs_bytes(result["unverified_cells"])
                and jcs_bytes(report["summary"]["counts"]) == jcs_bytes(result["counts"])
                and type(report["summary"]["total_cells"]) is int and report["summary"]["total_cells"] == len(matrix)
                and report["summary"]["overall_status"] == result["overall_status"]
                and (mode != "delete-check" or report["summary"]["removable_on_tested_matrix"]
                     is result["removable_on_tested_matrix"])
                and report["limitations"] == body["limitations"]
                and report.get("material_limits", report["limitations"]) == result["material_limits"]):
            return "keelpin_native_projection_mismatch"
        if result["completion_state"] == "completed" and result["verified_cells"]:
            if mode == "compare":
                versions = [scope["base_version"], scope["candidate_version"]]
                matched = all(_coordinate(mode, row)[2:] == versions for row in result["verified_cells"])
            else:
                versions = scope["supported_versions"]
                matched = all(row["version"] in versions and row["workaround_id"] in scope["workarounds"]
                              for row in result["verified_cells"])
            pinned = {item["version"] for item in lock["pinned_versions"]}
            if not (matched and _strings(versions) and set(versions) <= pinned):
                return "keelpin_native_versions_mismatch"
            verifier = report["verifier"]
            if not (verifier["checked"] is True and verifier["ok"] is True and verifier["errors"] == []):
                return "keelpin_native_verifier_unconfirmed"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "keelpin_native_projection_mismatch"
    return None


def matrix_obligation(body):
    """Name the entire locked matrix, independent of its observed outcomes."""
    if body.get("profile") == PROFILE_V2:
        return keelpin_v2.vote(body)[0]
    result = body["result"]
    coordinates = sorted({
        jcs_bytes(_coordinate(result["mode"], row)).decode("utf-8")
        for row in result["verified_cells"] + result["unverified_cells"]
    })
    identity = [result["mode"], body["context"]["policy"], coordinates]
    return "keelpin.compat:" + sha256_bytes(jcs_bytes(identity))


def vote(body):
    if body.get("profile") == PROFILE_V2:
        return keelpin_v2.vote(body)
    result = body["result"]
    obligation = matrix_obligation(body)
    if result["completion_state"] != "completed":
        return obligation, "keelpin_incomplete"
    rows = result["verified_cells"] + result["unverified_cells"]
    for reason in UNRESOLVED:
        if any(row["reason"] == reason for row in rows):
            return obligation, reason
    return obligation, {"preservato": "supports", "modificato": "keelpin_behavior_modified",
                        "non verificato": "keelpin_not_verified"}[result["overall_status"]]
