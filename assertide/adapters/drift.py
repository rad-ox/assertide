"""Translate DRIFT gate verdicts without promoting individual proof states."""

from __future__ import annotations

import re
from collections.abc import Iterable
from contextlib import nullcontext
from io import BytesIO
from pathlib import Path

from .. import trust as trust_module
from ..envelope import validate_envelope
from ..jcs import JCSError, SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _note, _read_regular_bytes, _worst_classification,
    build_carrier, require_adapter_enabled, signing_payloads_for,
)

_SURFACE_FIELDS = ("waived_cases", "deferred_cases", "reviewed_cases")
_PROOF_STATES = ("missing", "red", "bound", "verified", "killed")


def _named_objects(value: object, key: str, label: str) -> list[dict]:
    if not isinstance(value, list) or not all(
        isinstance(item, dict) and isinstance(item.get(key), str) and item[key] for item in value
    ):
        raise AdapterError(f"{label} must be a list of objects with non-empty {key}")
    return value


def _assurance_digest(contract: dict, card: dict) -> str:
    assurance = contract.get("assurance_digest")
    if isinstance(assurance, str) and assurance.startswith("dr2a:sha256:"):
        if not re.fullmatch(rf"dr2a:{SHA256_PATTERN}", assurance):
            raise AdapterError("DRIFT assurance_digest must be a full dr2a digest")
        return assurance
    material = card if isinstance(contract.get("assurance_card"), dict) else {
        "approval": contract.get("approval"), "config": contract.get("config"), "contract": contract["contract"],
    }
    return "dr2a:" + sha256_bytes(jcs_bytes(material))


def _mentions_case(value: object, case: str) -> bool:
    if isinstance(value, dict):
        return case in value or value.get("case") == case
    if isinstance(value, list):
        return any(item == case or isinstance(item, dict) and item.get("case") == case for item in value)
    return value == case


def _case_limitations(
    contract: dict, case: dict, surface: dict, proof: str, gate_report: dict, *, waived: bool,
) -> list[str]:
    notes = [_note(key, contract[key]) for key in ("approval", "config", "exempt") if key in contract]
    if gate_report is not contract and "reasons" in gate_report:
        notes.append(_note("gate.reasons", gate_report["reasons"]))
    if surface:
        notes.append(_note("unverified_surface", surface))
    for data, prefix in ((contract, ""), (case, "case.")):
        notes.extend(_note(prefix + key, data[key]) for key in ("reasons", "proof_protocol") if key in data)
        for field, key in (("differential_f2p", "status"), ("selection_economy", "proof_key_verified")):
            metadata = data.get(field)
            if isinstance(metadata, dict) and key in metadata:
                notes.append(_note(f"{prefix}{field}.{key}", metadata[key]))
    if waived:
        notes.append(_note("waived_or_unverified_surface", case["case"]))
    if proof == "bound":
        notes.append("bound_not_verified: bound proof level does not establish verified")
    return notes


def ingest_drift_gate(
    verdict_path: Path, *, subject_id: str, snapshot: str, domain: str, environment: str,
    quantifier: str, issuer: str, origins: list[str], policy_digest: str, observed_at: str,
    execution_digest: str | None = None, contract_name: str | None = None, case_name: str | None = None,
    valid_until: str | None = None, signature_path: Path | None = None, principal: str | None = None,
    runner_attested: bool = False, trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None,
    sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("drift", disabled)
    raw = _read_regular_bytes(verdict_path)
    raw_digest = sha256_bytes(raw)
    report = _json_object(raw, "DRIFT gate")
    contracts = _named_objects(report.get("contracts", [report]), "contract", "DRIFT contracts")
    if execution_digest is not None and not re.fullmatch(rf"(?:dr2x:)?{SHA256_PATTERN}", execution_digest):
        raise AdapterError("invalid DRIFT execution digest")
    matched_items = []
    for contract in contracts:
        name = contract["contract"]
        if contract_name is not None and name != contract_name:
            continue
        matching = [case for case in _named_objects(contract.get("results"), "case", f"DRIFT {name} results")
                    if case_name is None or case["case"] == case_name]
        if matching:
            matched_items.append((contract, matching))
    if not matched_items:
        raise AdapterError("no matching DRIFT contracts or cases")
    if signature_path is not None and sum(len(cases) for _, cases in matched_items) > 1:
        raise AdapterError(
            "single --sig cannot sign multiple DRIFT cases; use --sigs-dir or narrow with --contract/--case-name"
        )

    carriers, reasons = [], []
    classification = "admissible"
    preserved = {key: [] for key in ("contracts", "approval", "config", "waived_cases", "deferred_cases", "exempt")}
    cache_cls = getattr(trust_module, "VerificationCache", None)
    with (cache_cls() if cache_cls is not None else nullcontext()) as cache:
        for contract, matching in matched_items:
            name = contract["contract"]
            behavior = contract.get("digest")
            if not isinstance(behavior, str) or not re.fullmatch(rf"dr2b:{SHA256_PATTERN}", behavior):
                raise AdapterError(f"DRIFT {name} requires a full dr2b digest")
            card = contract.get("assurance_card")
            card = card if isinstance(card, dict) else {}
            surface = card.get("unverified_surface")
            surface = surface if isinstance(surface, dict) else {}
            assurance = _assurance_digest(contract, card)
            execution = execution_digest if execution_digest is not None else "dr2x:" + sha256_bytes(jcs_bytes({
                "contract": name, "digest": behavior, "events": contract.get("events", 0),
                "snapshot": snapshot, "verdict_digest": raw_digest,
            }))
            preserved["contracts"].append(name)
            for key in ("approval", "config"):
                if key in contract:
                    preserved[key].append(contract[key])
            for key, source in (("exempt", contract), ("waived_cases", surface), ("deferred_cases", surface)):
                if key in source:
                    value = source[key]
                    preserved[key].extend(value if isinstance(value, list) else [value])
            for case in matching:
                proof = case.get("state")
                if proof not in _PROOF_STATES:
                    raise AdapterError(f"unknown DRIFT proof state for {name}/{case['case']}")
                requirement = case.get("requirement") or f"dr2r:{name}/{case['case']}"
                if not isinstance(requirement, str) or not requirement.startswith("dr2r:"):
                    raise AdapterError(f"invalid DRIFT requirement for {name}/{case['case']}")
                waived = (_mentions_case(contract.get("exempt"), case["case"])
                          or any(_mentions_case(surface.get(key), case["case"]) for key in _SURFACE_FIELDS))
                conflict = waived and proof in {"verified", "killed"}
                if conflict:
                    proof = "bound"
                limitations = _case_limitations(contract, case, surface, proof, report, waived=waived)
                if conflict:
                    limitations.append("waived_case_conflict: case is waived/exempt and cannot establish verified proof")
                result = {
                    "gate": "green" if contract.get("ok") is True else "not_green", "proof": proof,
                    "behavior": behavior, "assurance": assurance, "requirement": requirement,
                }
                body = _evidence_body(
                    profile="drift.gate@1", result=result, subject_id=subject_id, snapshot=snapshot, domain=domain,
                    environment=environment, quantifier=quantifier, issuer=issuer, origins=origins,
                    policy_digest=policy_digest, execution=execution, observed_at=observed_at, valid_until=valid_until,
                    native=[{"role": "verdict", "media_type": "application/json", "digest": raw_digest}],
                    limitations=limitations,
                )
                carrier, checked, findings = build_carrier(
                    body, artifact_paths={"verdict": verdict_path.name}, artifacts_dir=verdict_path.parent,
                    signature_path=signature_path, principal=principal, runner_attested=runner_attested, trust=trust,
                    sigs_dir=sigs_dir, cache=cache,
                )
                carriers.append(carrier)
                classification = _worst_classification(classification, checked)
                reasons.extend(findings)
    return {
        "adapter": "drift", "mode": "shadow_read_only", "classification": classification,
        "receipts": carriers, "reasons": list(dict.fromkeys(reasons)), "native_digests": {"verdict": raw_digest},
        "preserved": preserved, "action_authority": "none", "signing_payloads": signing_payloads_for(carriers),
    }


def ingest_drift_evidence_jsonl(jsonl_path: Path, *, disabled: Iterable[str] | None = None) -> dict:
    """Import bare evidence envelopes without adding origins or attestation."""
    require_adapter_enabled("drift", disabled)
    carriers, reasons = [], []
    classification = "advisory"
    with BytesIO(_read_regular_bytes(jsonl_path)) as lines:
        for number, line in enumerate(lines, 1):
            if not line.strip(b" \t\r\n"):
                continue
            try:
                body = load_strict_json(line)
                checked = validate_envelope(body)
                if not checked.valid_envelope:
                    raise AdapterError("; ".join(checked.errors))
            except (JCSError, AdapterError) as exc:
                carriers.clear()
                reasons = [f"line {number}: {exc}"]
                classification = "quarantined"
                break
            carriers.append({
                "id": checked.receipt_id, "body": body, "artifact_paths": {}, "principal": None,
                "signature_b64": None, "runner_attested": False,
            })
            reasons.append("unsigned_advisory")
            if not body["origins"]:
                reasons.append("empty_origins")
            if body["native"]:
                reasons.append("native_artifacts_unbound")
    return {
        "adapter": "drift_evidence", "mode": "shadow_read_only", "classification": classification,
        "receipts": carriers, "reasons": list(dict.fromkeys(reasons)),
        "signing_payloads": signing_payloads_for(carriers), "action_authority": "none",
    }
