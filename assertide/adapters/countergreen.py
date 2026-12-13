"""Ingest a Countergreen replay pair without interpreting it as proof on HEAD."""

from __future__ import annotations

import re
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

from ..jcs import SHA256_PATTERN, jcs_bytes, jcs_dumps, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _note, _read_regular_bytes, _worst_classification,
    build_carrier, require_adapter_enabled, signing_payloads_for,
)


def _git_revision(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    for algorithm, length in (("sha1", 40), ("sha256", 64)):
        prefix = f"git:{algorithm}:"
        if re.fullmatch(rf"(?:{prefix})?[0-9a-f]{{{length}}}", value):
            return prefix + value.removeprefix(prefix)
    return None


def _run_verifier(
    command: list[str], inputs: dict[str, tuple[str, bytes]],
) -> tuple[bool, list[str]]:
    if (not isinstance(command, list) or not command or not command[0]
            or not all(isinstance(arg, str) and "\x00" not in arg for arg in command)):
        raise AdapterError("verifier_cmd must contain an executable and valid arguments")
    try:
        with tempfile.TemporaryDirectory() as work:
            args = list(command)
            for role, (basename, data) in inputs.items():
                # Separate directories keep identical basenames from colliding.
                directory = Path(work) / role
                directory.mkdir()
                path = directory / basename
                path.write_bytes(data)
                args.extend((f"--{role}", str(path)))
            args.append("--json")
            process = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    except subprocess.TimeoutExpired:
        return False, ["native_verifier_timeout"]
    except (OSError, ValueError):
        return False, ["native_verifier_unavailable"]
    try:
        report = _json_object(process.stdout, "Countergreen verifier")
    except AdapterError:
        return False, ["invalid_native_verifier_output"]
    errors = report.get("errors", [])
    if not isinstance(errors, list):
        return False, ["invalid_native_verifier_output"]
    if process.returncode == 0 and report.get("ok") is True:
        return True, []
    return False, [error if isinstance(error, str) and error else jcs_dumps(error) for error in errors]


def _replay_notes(receipt: dict) -> tuple[list[str], list[str]]:
    assumptions = ["owner_decision: null"]
    limitations = []
    for key in ("oracle", "attribution", "sandbox"):
        if key in receipt:
            assumptions.append(_note(key, receipt[key]))
    oracle = receipt.get("oracle")
    if isinstance(oracle, dict) and oracle.get("quote_verified") is True:
        limitations.append("quote_verified does not establish applicability")
    if receipt.get("semantic_status") == "gap_witness":
        limitations.append("gap_witness does not prove a defect on HEAD")
    if receipt.get("completion_state") != "completed":
        limitations.append("incomplete replay does not establish semantics or policy")
    return assumptions, limitations


def ingest_countergreen_replay(
    record_path: Path, receipt_path: Path, *, subject_id: str, snapshot: str, domain: str,
    environment: str, quantifier: str, issuer: str, origins: list[str], policy_digest: str,
    observed_at: str, execution_digest: str | None = None, valid_until: str | None = None,
    blob_path: Path | None = None, verifier_cmd: list[str] | None = None, target_refs: list[str] | None = None,
    signature_path: Path | None = None, principal: str | None = None, runner_attested: bool = False,
    trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("countergreen", disabled)
    record_bytes = _read_regular_bytes(record_path)
    receipt_bytes = _read_regular_bytes(receipt_path)
    record_digest, receipt_digest = sha256_bytes(record_bytes), sha256_bytes(receipt_bytes)
    record = _json_object(record_bytes, "Countergreen record")
    receipt = _json_object(receipt_bytes, "Countergreen receipt")
    for native, kind in ((record, "record"), (receipt, "receipt")):
        if native.get("schema") != f"countergreen.{kind}/1":
            raise AdapterError(f"expected countergreen.{kind}/1")
        if "owner_decision" not in native or native["owner_decision"] is not None:
            raise AdapterError(f"owner_decision_not_null: Countergreen {kind}")
    if record.get("record_kind") != "witness_replay":
        raise AdapterError("expected countergreen witness_replay record")

    revs = record.get("revs", {})
    if not isinstance(revs, dict):
        raise AdapterError("countergreen record revs must be an object")
    if revs.get("base") is None:
        raise AdapterError("countergreen record missing revs.base")
    if (base := _git_revision(revs["base"])) is None:
        raise AdapterError("countergreen record has invalid revs.base")

    native_checks = []
    assumptions, limitations = _replay_notes(receipt)
    if receipt.get("record_sha256") != record_digest.removeprefix("sha256:"):
        native_checks.append(("quarantined", "record_sha256_mismatch"))
    if revs.get("head") is None:
        native_checks.append(("advisory", "missing_replay_head_binding"))
        limitations.append("missing_replay_head_binding")
    elif _git_revision(revs["head"]) != snapshot:
        native_checks.append(("quarantined", "replay_head_snapshot_mismatch"))
    native_pin = receipt.get("policy_sha256")
    if native_pin is None:
        native_checks.append(("advisory", "missing_native_policy_pin"))
        limitations.append("missing_native_policy_pin")
    elif not isinstance(native_pin, str) or not re.fullmatch(r"[0-9a-f]{64}", native_pin):
        native_checks.append(("quarantined", "invalid_native_policy_pin"))

    refs = [] if target_refs is None else target_refs
    if not all(isinstance(ref, str) and re.fullmatch(SHA256_PATTERN, ref) for ref in refs):
        raise AdapterError("Countergreen target_refs must be evidence receipt IDs")
    verifier_ok = None
    oracle = receipt.get("oracle")
    cites_blob = isinstance(oracle, dict) and any(
        oracle.get(key) is not None for key in ("blob_rev", "blob_path", "blob_sha256")
    )
    if verifier_cmd is None:
        native_checks.append(("advisory", "native_verifier_not_run"))
        limitations.append("native_verifier_not_run")
    elif cites_blob and blob_path is None:
        verifier_ok = False
        limitations.append("missing_cited_oracle_blob")
        native_checks.append(("quarantined", "missing_cited_oracle_blob"))
    else:
        inputs = {"record": (record_path.name, record_bytes), "receipt": (receipt_path.name, receipt_bytes)}
        if blob_path is not None:
            inputs["blob"] = (blob_path.name, _read_regular_bytes(blob_path))
        verifier_ok, errors = _run_verifier(verifier_cmd, inputs)
        if verifier_ok:
            limitations.append("native_verifier_ok: true")
        else:
            limitations.append("native_verifier_failed")
            native_checks.append(("quarantined", "native_verifier_failed"))
            native_checks.extend(("quarantined", error) for error in errors)
    execution = execution_digest if execution_digest is not None else sha256_bytes(jcs_bytes({
        "base": base, "snapshot": snapshot, "record_digest": record_digest, "receipt_digest": receipt_digest,
        "native_verifier_checked": verifier_cmd is not None, "native_verifier_ok": verifier_ok,
        "native_policy_sha256": native_pin,
    }))
    body = _evidence_body(
        profile="countergreen.replay@1", result={"base": base, **{
            key: receipt.get(key) for key in ("replay_status", "semantic_status", "completion_state")
        }}, subject_id=subject_id, snapshot=snapshot, domain=domain, environment=environment,
        quantifier=quantifier, issuer=issuer, origins=origins, policy_digest=policy_digest,
        execution=execution, observed_at=observed_at, valid_until=valid_until,
        native=[
            {"role": "receipt", "media_type": "application/json", "digest": receipt_digest},
            {"role": "record", "media_type": "application/json", "digest": record_digest},
        ], assumptions=assumptions, limitations=limitations,
        deps=[{"rel": "contradicts", "ref": ref} for ref in sorted(set(refs))],
    )
    artifacts_dir = record_path.parent if record_path.parent == receipt_path.parent else None
    carrier, classification, reasons = build_carrier(
        body, artifact_paths={"receipt": receipt_path.name, "record": record_path.name},
        artifacts_dir=artifacts_dir, signature_path=signature_path, principal=principal,
        runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    if artifacts_dir is None or verifier_cmd is not None:
        # The kernel can only resolve a single root; check both named files
        # here and also reject changes while an external verifier was running.
        for path, digest in ((record_path, record_digest), (receipt_path, receipt_digest)):
            try:
                intact = sha256_bytes(_read_regular_bytes(path)) == digest
            except AdapterError:
                intact = False
            if not intact:
                native_checks.append(("quarantined", "artifact_digest_mismatch"))
    for checked, reason in native_checks:
        classification = _worst_classification(classification, checked)
        reasons.append(reason)
    if classification != "admissible":
        # Never let a direct caller promote an advisory/quarantined carrier
        # (e.g., native verifier skipped/failed or missing policy pin).
        carrier["signature_b64"] = None
        carrier["runner_attested"] = False
    return {
        "adapter": "countergreen", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": list(dict.fromkeys(reasons)),
        "signing_payloads": signing_payloads_for([carrier]),
        "verifier_checked": verifier_cmd is not None, "verifier_ok": verifier_ok,
        "native_digests": {"record": record_digest, "receipt": receipt_digest},
        "preserved": {
            "owner_decision": None, "oracle": receipt.get("oracle"), "attribution": receipt.get("attribution"),
            "sandbox": receipt.get("sandbox"), "native_policy_sha256": native_pin,
        },
        "action_authority": "none",
    }
