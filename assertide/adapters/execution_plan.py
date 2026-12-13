"""Ingest a pre-execution test plan (`ci.execution_plan@1`) without granting proof."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..envelope import EXECUTION_PLAN_PROFILE
from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _native_base_dir, _native_path, _read_regular_bytes,
    bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)


def _normalize_plan(raw: bytes, obligation: str | None) -> tuple[dict, list[str]]:
    plan = _json_object(raw, "execution plan")
    plan_id = plan.get("plan_id")
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise AdapterError("execution plan requires a non-empty string plan_id")
    plan_ob = plan.get("obligation")
    if plan_ob is not None and (not isinstance(plan_ob, str) or not plan_ob.strip()):
        raise AdapterError("execution plan obligation must be a non-empty string")
    if obligation is None:
        obligation = plan_ob or "suite_tests"
    elif plan_ob and plan_ob != obligation:
        raise AdapterError("obligation_mismatch: plan obligation differs from requested obligation")

    raw_groups = plan.get("expected_groups", [])
    raw_cases = plan.get("expected_cases", [])
    if (not isinstance(raw_groups, list) or not all(isinstance(g, str) and g.strip() for g in raw_groups)
            or not isinstance(raw_cases, list) or not all(isinstance(c, str) and c.strip() for c in raw_cases)):
        raise AdapterError("execution plan expected_groups and expected_cases must be lists of non-empty strings")
    expected_groups = sorted(set(raw_groups))
    expected_cases = sorted(set(raw_cases))
    if not expected_groups and not expected_cases:
        raise AdapterError("execution plan must declare at least one expected group or expected case")

    raw_exclusions = plan.get("authorized_exclusions", [])
    if not isinstance(raw_exclusions, list):
        raise AdapterError("execution plan authorized_exclusions must be a list of {case_id, reason} objects")
    by_case: dict[str, str] = {}
    for item in raw_exclusions:
        if (not isinstance(item, dict) or set(item.keys()) != {"case_id", "reason"}
                or not isinstance(item["case_id"], str) or not item["case_id"].strip()
                or not isinstance(item["reason"], str) or not item["reason"].strip()):
            raise AdapterError("authorized_exclusions items require exact non-empty case_id and reason")
        cid = item["case_id"]
        if cid in by_case:
            raise AdapterError(f"duplicate authorized exclusion for case_id: {cid}")
        by_case[cid] = item["reason"]
    authorized_exclusions = [{"case_id": cid, "reason": by_case[cid]} for cid in sorted(by_case)]

    anchor_ref = plan.get("anchor_ref")
    if anchor_ref is not None and (not isinstance(anchor_ref, str) or not anchor_ref.strip()):
        raise AdapterError("execution plan anchor_ref must be a non-empty string or null")
    limitations = []
    if anchor_ref is None:
        limitations.append("plan_anteriority_unanchored")
    return {
        "plan_id": plan_id,
        "obligation": obligation,
        "expected_groups": expected_groups,
        "expected_cases": expected_cases,
        "authorized_exclusions": authorized_exclusions,
        "anchor_ref": anchor_ref,
    }, limitations


def ingest_execution_plan(
    plan_path: Path, *, subject_id: str, snapshot: str, domain: str, environment: str,
    quantifier: str, issuer: str, origins: list[str], policy_digest: str, observed_at: str,
    obligation: str | None = None, valid_until: str | None = None,
    build_profile: str | None = None, build_digest: str | None = None,
    artifact_files: Mapping[str, Path] | None = None,
    signature_path: Path | None = None, principal: str | None = None, runner_attested: bool = False,
    trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("execution_plan", disabled)
    raw = _read_regular_bytes(plan_path)
    raw_digest = sha256_bytes(raw)
    result, limitations = _normalize_plan(raw, obligation)
    artifacts_dir = _native_base_dir(plan_path, *(artifact_files or {}).values())
    result_extras, extra_native, extra_paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, artifact_files, base_dir=artifacts_dir,
    )
    result.update(result_extras)
    native = [*extra_native, {"role": "plan", "media_type": "application/json", "digest": raw_digest}]
    paths = {**extra_paths, "plan": _native_path(plan_path, artifacts_dir)}
    exec_digest = sha256_bytes(jcs_bytes({
        "snapshot": snapshot, "inputs": {item["role"]: item["digest"] for item in native}, **manifest_extras,
    }))
    body = _evidence_body(
        profile=EXECUTION_PLAN_PROFILE, result=result, subject_id=subject_id, snapshot=snapshot,
        domain=domain, environment=environment, quantifier=quantifier, issuer=issuer, origins=origins,
        policy_digest=policy_digest, execution=exec_digest, observed_at=observed_at, valid_until=valid_until,
        native=native, limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths=paths, artifacts_dir=artifacts_dir, signature_path=signature_path,
        principal=principal, runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    return {
        "adapter": "execution_plan", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons,
        "native_digests": {item["role"]: item["digest"] for item in native},
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": exec_digest, "action_authority": "none",
    }
