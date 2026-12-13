"""Wrap a population monitoring audit without deciding applicability."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from pathlib import Path

from ..envelope import SHIFT_COVERAGE_LIMITATION, SHIFT_PROFILE
from ..jcs import MAX_SAFE_INT, SHA256_PATTERN, jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _read_regular_bytes, build_carrier,
    require_adapter_enabled, signing_payloads_for,
)


def ingest_shift_audit(
    audit_path: Path, *, subject_id: str, snapshot: str, domain: str, environment: str,
    quantifier: str, issuer: str, origins: list[str], policy_digest: str, observed_at: str,
    execution_digest: str | None = None, valid_until: str | None = None,
    target_refs: list[str] | None = None, signature_path: Path | None = None,
    principal: str | None = None, runner_attested: bool = False, trust: TrustPolicy | None = None,
    disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("shift", disabled)
    raw = _read_regular_bytes(audit_path)
    raw_digest = sha256_bytes(raw)
    audit = _json_object(raw, "shift audit")
    result = {key: audit.get(key) for key in ("population", "epoch", "metric", "observed_shift", "covered_share")}
    result["status"] = audit.get("status", "measured")
    for field in ("population", "epoch", "metric"):
        if not isinstance(result[field], str) or not result[field]:
            raise AdapterError(f"shift audit {field} must be a non-empty string")
    if result["status"] not in ("measured", "inconclusive"):
        raise AdapterError("shift audit status must be measured or inconclusive")
    shift = result["observed_shift"]
    if not (type(shift) is int and 0 <= shift <= MAX_SAFE_INT
            or type(shift) is float and math.isfinite(shift) and shift >= 0):
        raise AdapterError("shift audit observed_shift must be a finite nonnegative number (integers must be safe)")
    share = result["covered_share"]
    if share is not None and not (type(share) in (int, float) and 0 <= share <= 1):
        raise AdapterError("shift audit covered_share must be null or a finite fraction 0..1, not a percentage")
    monitor = audit.get("monitor")
    if "monitor" in audit and not isinstance(monitor, str):
        raise AdapterError("shift audit monitor must be a string")
    assumptions, limitations = audit.get("assumptions", []), audit.get("limitations", [])
    for field, notes in (("assumptions", assumptions), ("limitations", limitations)):
        if not isinstance(notes, list) or not all(isinstance(note, str) and note for note in notes):
            raise AdapterError(f"shift audit {field} must be a list of non-empty strings")
    limitations = [SHIFT_COVERAGE_LIMITATION, *limitations]
    if result["status"] == "inconclusive":
        limitations.append("inconclusive shift audit does not establish applicability")
    refs = [] if target_refs is None else target_refs
    if not isinstance(refs, list) or not all(
        isinstance(ref, str) and re.fullmatch(SHA256_PATTERN, ref) for ref in refs
    ):
        raise AdapterError("shift audit target_refs must be evidence receipt IDs")
    execution = execution_digest or sha256_bytes(jcs_bytes({
        "audit_digest": raw_digest, "epoch": result["epoch"], "metric": result["metric"],
        "monitor": monitor, "population": result["population"], "snapshot": snapshot,
    }))
    body = _evidence_body(
        profile=SHIFT_PROFILE, result=result, subject_id=subject_id, snapshot=snapshot, domain=domain,
        environment=environment, quantifier=quantifier, issuer=issuer, origins=origins,
        policy_digest=policy_digest, execution=execution, observed_at=observed_at, valid_until=valid_until,
        native=[{"role": "audit", "media_type": "application/json", "digest": raw_digest}],
        assumptions=assumptions, limitations=limitations,
        deps=[{"rel": "qualifies", "ref": ref} for ref in sorted(set(refs))],
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths={"audit": audit_path.name}, artifacts_dir=audit_path.parent,
        signature_path=signature_path, principal=principal, runner_attested=runner_attested, trust=trust,
        sigs_dir=sigs_dir,
    )
    return {
        "adapter": "shift", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons, "native_digests": {"audit": raw_digest},
        "signing_payloads": signing_payloads_for([carrier]),
        "preserved": result, "action_authority": "none",
    }
