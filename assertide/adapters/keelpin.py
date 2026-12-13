"""Import Keelpin exports without asserting issuer trust or runner attestation."""

from . import AdapterError, _native_base_dir, _read_regular_bytes, build_carrier, require_adapter_enabled, signing_payloads_for
from ..envelope import validate_envelope
from ..jcs import load_strict_json
from ..keelpin import PROFILE, matrix_obligation
from ..trust import MAX_SIGNATURE_BYTES


def ingest_keelpin_evidence(path, *, report=None, lock=None, signature=None, principal=None, disabled=None):
    require_adapter_enabled("keelpin_evidence", disabled)
    if (report is None) != (lock is None):
        raise AdapterError("--report and --lock must be supplied together")
    if principal is not None and signature is None:
        raise AdapterError("--principal requires --sig")
    raw = _read_regular_bytes(path)
    records = ([(number, row) for number, row in enumerate(raw.split(b"\n"), 1) if row.strip()]
               if path.suffix.lower() == ".jsonl" else [(1, raw)])
    if (report is not None or signature is not None) and len(records) != 1:
        raise AdapterError("explicit native bindings or signature require exactly one receipt")
    if signature is not None and signature.stat().st_size > MAX_SIGNATURE_BYTES:
        raise AdapterError("signature_too_large")
    root = _native_base_dir(report, lock) if report is not None else None
    paths = {role: item.resolve().relative_to(root).as_posix()
             for role, item in (("report", report), ("lock", lock)) if item is not None}
    carriers, obligations = [], {}
    reasons = ["unverified_without_trust_policy" if signature is not None else "unsigned_advisory"]
    if not paths:
        reasons.append("native_artifacts_unbound")
    for number, row in records:
        try:
            document = load_strict_json(row)
            wrapped = isinstance(document, dict) and document.keys() == {"id", "body"}
            body = document["body"] if wrapped else document
            declared = document["id"] if wrapped else None
            if wrapped and not isinstance(declared, str):
                raise AdapterError("invalid declared receipt ID")
            checked = validate_envelope(body, declared_id=declared)
            if not checked.valid_envelope:
                raise AdapterError("; ".join(checked.errors))
            if body["profile"] != PROFILE:
                raise AdapterError(f"expected {PROFILE}")
            carrier, _, _ = build_carrier(
                body, artifact_paths=paths, artifacts_dir=root, signature_path=signature, principal=principal,
                runner_attested=False, trust=None,
            )
        except ValueError as exc:
            return _result([], {}, [f"record {number}: {exc}"], "quarantined")
        carriers.append(carrier)
        obligations[carrier["id"]] = matrix_obligation(body)
    if not carriers:
        return _result([], {}, ["no_keelpin_receipts"], "quarantined")
    return _result(carriers, obligations, reasons, "advisory")


def _result(carriers, obligations, reasons, classification):
    return {
        "adapter": "keelpin_evidence", "mode": "shadow_read_only", "classification": classification,
        "receipts": carriers, "reasons": reasons, "matrix_obligations": obligations,
        "signing_payloads": signing_payloads_for(carriers), "action_authority": "none",
    }
