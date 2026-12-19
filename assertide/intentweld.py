"""Consumer semantics for Intentweld's disambiguation evidence profile (Free advisory)."""

from __future__ import annotations

import re
from typing import Any

from .jcs import SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes


PROFILE = "intentweld.disambiguation@1"
FIELDS = frozenset({"verdict", "coverage", "custody", "advisory", "owner_decision", "action_authority"})
VERDICTS = frozenset({
    "conflict_detected",
    "decision_required",
    "insufficient_authority",
    "inconclusive",
    "no_material_ambiguity",
})
COVERAGES = frozenset({"open", "closed"})
CUSTODY_MODES = frozenset({"none"})
REQUIRED_ROLES = frozenset({"assessment", "execution", "intake"})
_SHA256 = re.compile(SHA256_PATTERN)


def valid_body(body: dict[str, Any]) -> bool:
    result, subject, context = body["result"], body["subject"], body["context"]
    native = {item["role"]: item for item in body["native"]}
    if not (
        isinstance(result, dict)
        and result.keys() == FIELDS
        and isinstance(result["verdict"], str) and result["verdict"] in VERDICTS
        and isinstance(result["coverage"], str) and result["coverage"] in COVERAGES
        and (result["verdict"] != "no_material_ambiguity" or result["coverage"] == "closed")
        and result["custody"] in CUSTODY_MODES
        and result["advisory"] is True
        and result["owner_decision"] is None
        and result["action_authority"] == "none"
    ):
        return False
    scope = subject["scope"]
    if not (
        scope["domain"] == "disambiguation"
        and scope["quantifier"] == "single"
        and _SHA256.fullmatch(subject["snapshot"]) is not None
        and _SHA256.fullmatch(subject["id"]) is not None
    ):
        return False
    if not (
        len(native) == len(body["native"])
        and native.keys() == REQUIRED_ROLES
        and all(item["media_type"] == "application/json" for item in native.values())
    ):
        return False
    if not (
        isinstance(context["execution"], str)
        and _SHA256.fullmatch(context["execution"]) is not None
        and context["execution"] == native["execution"]["digest"]
        and subject["snapshot"] == native["intake"]["digest"]
    ):
        return False
    return True


def native_problem(body: dict[str, Any], artifacts: dict[str, bytes]) -> str | None:
    """Verify attached native assessment/intake/execution bytes match the carrier bindings."""
    try:
        native = {item["role"]: item["digest"] for item in body["native"]}
        for role in REQUIRED_ROLES:
            if role in artifacts:
                doc = load_strict_json(artifacts[role])
                if sha256_bytes(jcs_bytes(doc)) != native[role]:
                    return "intentweld_native_digest_mismatch"
        if "assessment" in artifacts:
            doc = load_strict_json(artifacts["assessment"])
            if (
                doc.get("schema") != "intentweld.assessment/1"
                or doc.get("owner_decision") is not None
                or doc.get("action_authority") != "none"
                or doc.get("assessment_id") != body["subject"]["id"]
                or doc.get("verdict") != body["result"]["verdict"]
                or doc.get("coverage") != body["result"]["coverage"]
            ):
                return "intentweld_native_projection_mismatch"
    except (ValueError, KeyError, TypeError, RecursionError):
        return "intentweld_native_projection_mismatch"
    return None
