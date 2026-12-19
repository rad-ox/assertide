"""Import a Riskweir carrier (Free advisory or Enterprise) without acquiring issuer trust."""

from . import AdapterError, _native_base_dir, _native_path, _read_regular_bytes, build_carrier, require_adapter_enabled, signing_payloads_for
from ..envelope import validate_envelope
from ..jcs import jcs_bytes, load_strict_json
from ..riskweir import PROFILE, native_problem, scope_summary, sequential_obligation
from ..trust import MAX_SIGNATURE_BYTES, verify_artifacts


def ingest_riskweir_evidence(path, *, verdict=None, policy=None, ledger=None, checkpoint=None,
                             signature=None, principal=None, disabled=None):
    require_adapter_enabled("riskweir_evidence", disabled)
    if principal is not None and signature is None:
        raise AdapterError("--principal requires --sig")
    if signature is not None and signature.stat().st_size > MAX_SIGNATURE_BYTES:
        raise AdapterError("signature_too_large")
    files = {role: item for role, item in (("verdict", verdict), ("policy", policy), ("ledger", ledger),
                                          ("checkpoint", checkpoint)) if item is not None}
    try:
        raw = _read_regular_bytes(path)
        document = load_strict_json(raw)
        if not (isinstance(document, dict) and document.keys() == {"id", "body"}
                and isinstance(document["id"], str) and jcs_bytes(document) == raw):
            raise AdapterError("expected a canonical Riskweir evidence carrier")
        body = document["body"]
        checked = validate_envelope(body, declared_id=document["id"])
        if not checked.valid_envelope:
            raise AdapterError("; ".join(checked.errors))
        if body["profile"] != PROFILE:
            raise AdapterError(f"expected {PROFILE}")
        if files or signature is not None:
            if files.keys() != {item["role"] for item in body["native"]}:
                raise AdapterError("supply exactly the native artifacts declared by the carrier")
        root = _native_base_dir(*files.values()) if files else None
        paths = {role: _native_path(item, root) for role, item in files.items()}
        if paths:
            contents = {}
            intact, reasons = verify_artifacts(body["native"], paths, root, _contents=contents)
            if not intact:
                raise AdapterError("; ".join(reasons))
            if problem := native_problem(body, contents):
                raise AdapterError(problem)
        carrier, _, reasons = build_carrier(
            body, artifact_paths=paths, artifacts_dir=root, signature_path=signature, principal=principal,
            runner_attested=False, trust=None,
        )
    except ValueError as exc:
        return _result([], {}, {}, [str(exc)], "quarantined")
    if not paths:
        reasons.append("native_artifacts_unbound")
    if body["result"].get("advisory") is True and "producer_advisory_only" not in reasons:
        reasons.append("producer_advisory_only")
    return _result(
        [carrier],
        {carrier["id"]: sequential_obligation(body)},
        {carrier["id"]: scope_summary(body)},
        reasons,
        "advisory",
    )


def _result(carriers, obligations, scopes, reasons, classification):
    return {
        "adapter": "riskweir_evidence", "mode": "shadow_read_only", "classification": classification,
        "receipts": carriers, "reasons": reasons, "sequential_obligations": obligations,
        "scope_summaries": scopes,
        "signing_payloads": signing_payloads_for(carriers), "owner_decision": None, "action_authority": "none",
    }
