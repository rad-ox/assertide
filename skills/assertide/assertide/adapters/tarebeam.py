"""Optional advisory reader adapter for Tarebeam evidence/1 (tarebeam.eval@1)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from . import _read_regular_bytes, require_adapter_enabled
from ..tarebeam import PROFILE, evaluate_tarebeam_claim, validate_tarebeam_evidence


def ingest_tarebeam_evidence(
    path: Path,
    *,
    target_runner: str | None = None,
    target_model: str | None = None,
    require_executable_oracle: bool = False,
    disabled: Iterable[str] | None = None,
) -> dict:
    """Import and verify a tarebeam.eval@1 advisory envelope without promoting it to signed proof."""
    require_adapter_enabled("tarebeam_evidence", disabled)
    try:
        raw = _read_regular_bytes(Path(path))
    except ValueError as exc:
        return _quarantined([str(exc)])

    valid, doc, errors = validate_tarebeam_evidence(raw)
    if not valid or doc is None:
        return _quarantined(errors)

    summary = evaluate_tarebeam_claim(
        doc,
        target_runner=target_runner,
        target_model=target_model,
        require_executable_oracle=require_executable_oracle,
    )
    return {
        "adapter": "tarebeam_evidence",
        "mode": "shadow_read_only",
        "classification": "advisory",
        "profile": PROFILE,
        "advisory": True,
        "receipts": [],
        "envelope_sha256": summary["envelope_sha256"],
        "source_verdict": summary["source_verdict"],
        "claim_scope": summary["claim_scope"],
        "trace_integrity": summary["trace_integrity"],
        "label_reliability": summary["label_reliability"],
        "claim_limits": summary["claim_limits"],
        "reasons": summary["reasons"],
        "owner_decision": None,
        "action_authority": "none",
    }


def _quarantined(reasons: list[str]) -> dict:
    return {
        "adapter": "tarebeam_evidence",
        "mode": "shadow_read_only",
        "classification": "quarantined",
        "profile": PROFILE,
        "advisory": True,
        "receipts": [],
        "reasons": reasons,
        "owner_decision": None,
        "action_authority": "none",
    }
