"""Assertide's standalone evidence/1 verification primitives."""

from __future__ import annotations

__version__ = "0.3.0"

_EXPORTS = {
    "EnvelopeCheckResult": ".envelope", "validate_envelope": ".envelope",
    "validate_subject": ".envelope", "validate_utc": ".envelope",
    "JCSError": ".jcs", "evidence_id": ".jcs", "format_es_number": ".jcs",
    "format_es_string": ".jcs", "jcs_bytes": ".jcs", "jcs_dumps": ".jcs",
    "load_strict_json": ".jcs", "sha256_bytes": ".jcs", "signing_payload": ".jcs",
    "IssuerTrust": ".trust", "ReceiptVerification": ".trust", "TrustConfig": ".trust",
    "TrustPolicy": ".trust", "TrustPolicyError": ".trust", "check_slice0_manifest": ".trust",
    "find_ssh_keygen": ".trust", "load_trust_config": ".trust", "load_trust_policy": ".trust",
    "verify_artifacts": ".trust", "verify_receipt": ".trust",
    "verify_receipt_authenticity": ".trust", "verify_sshsig": ".trust",
    "SSHSigHeader": ".trust", "parse_sshsig_header": ".trust", "VerificationCache": ".trust",
    "ImpactReport": ".graph", "Ledger": ".graph", "LedgerIntegrityError": ".graph",
    "ReverseIndex": ".graph", "evaluate_claim": ".graph", "replay_from_ledger": ".graph",
    "build_handoff_report": ".graph", "verify_ledger": ".graph",
    "AdmittedDossier": ".graph", "admit_dossier": ".graph", "judge_dossier": ".graph",
    "compute_stability_horizon": ".graph",
    "IndependencePacking": ".epistemic", "EventLabelling": ".epistemic", "LoadBearingCore": ".epistemic",
    "pack_independent_supports": ".epistemic", "grounded_event_labelling": ".epistemic",
    "undominated_scope_alternatives": ".epistemic", "compute_load_bearing_core": ".epistemic",
    "check_verdict_certificate": ".epistemic",
    "AdapterError": ".adapters", "AdapterDisabledError": ".adapters",
    "ingest_git_ci": ".adapters", "ingest_drift_gate": ".adapters",
    "ingest_drift_evidence_jsonl": ".adapters.drift",
    "ingest_keelpin_evidence": ".adapters.keelpin",
    "ingest_riskweir_evidence": ".adapters.riskweir",
    "ingest_tarebeam_evidence": ".adapters.tarebeam",
    "validate_tarebeam_evidence": ".tarebeam",
    "evaluate_tarebeam_claim": ".tarebeam",
    "ingest_countergreen_replay": ".adapters",
    "ingest_shift_audit": ".adapters.shift",
    "ingest_sarif": ".adapters.sarif",
    "ingest_gh_actions": ".adapters.gh_actions",
    "ingest_gh_attestation": ".adapters.gh_attestation",
}

__all__ = ["__version__", *sorted(_EXPORTS)]


def __getattr__(name: str):
    if module_name := _EXPORTS.get(name):
        from importlib import import_module
        value = getattr(import_module(module_name, __name__), name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(globals().keys() | _EXPORTS.keys())
