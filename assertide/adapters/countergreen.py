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
    for key in ("oracle", "attribution", "attribution_evidence", "sandbox"):
        if key in receipt:
            assumptions.append(_note(key, receipt[key]))
    oracle = receipt.get("oracle")
    if isinstance(oracle, dict) and oracle.get("quote_verified") is True:
        limitations.append("quote_verified does not establish applicability")
    if receipt.get("semantic_status") == "gap_witness":
        limitations.append("gap_witness does not prove a defect on HEAD")
    if receipt.get("completion_state") != "completed":
        limitations.append("incomplete replay does not establish semantics or policy")
    attr_ev = receipt.get("attribution_evidence")
    if isinstance(attr_ev, dict) and attr_ev.get("base_matches_property") is False:
        limitations.append("base_property_mismatch: base failed on a different property; attribution remains unknown")
    return assumptions, limitations


_RECEIPT_SCHEMA = "countergreen.receipt/2"
_ATTRIBUTION_EVIDENCE_KEYS = frozenset({
    "expect_failure", "base_matches_property", "head_failed_test_ids", "base_failed_test_ids",
})


def _validate_receipt_v2_fields(receipt: dict) -> dict:
    if receipt.get("rules_version") != "2":
        raise AdapterError("countergreen.receipt/2 requires rules_version '2'")
    attr_ev = receipt.get("attribution_evidence")
    if not isinstance(attr_ev, dict) or attr_ev.keys() != _ATTRIBUTION_EVIDENCE_KEYS:
        raise AdapterError("countergreen.receipt/2 requires valid attribution_evidence")
    expect_failure = attr_ev["expect_failure"]
    base_matches = attr_ev["base_matches_property"]
    head_failed = attr_ev["head_failed_test_ids"]
    base_failed = attr_ev["base_failed_test_ids"]
    if not (
        (expect_failure is None or isinstance(expect_failure, str))
        and (base_matches is None or type(base_matches) is bool)
        and isinstance(head_failed, list) and all(isinstance(item, str) for item in head_failed)
        and isinstance(base_failed, list) and all(isinstance(item, str) for item in base_failed)
    ):
        raise AdapterError("countergreen.receipt/2 requires valid attribution_evidence")
    return attr_ev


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
    if record.get("schema") != "countergreen.record/1":
        raise AdapterError("expected countergreen.record/1")
    if "owner_decision" not in record or record["owner_decision"] is not None:
        raise AdapterError("owner_decision_not_null: Countergreen record")
    if receipt.get("schema") != _RECEIPT_SCHEMA:
        raise AdapterError("expected countergreen.receipt/2")
    if "owner_decision" not in receipt or receipt["owner_decision"] is not None:
        raise AdapterError("owner_decision_not_null: Countergreen receipt")
    attr_ev = _validate_receipt_v2_fields(receipt)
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
    preserved = {
        "owner_decision": None, "oracle": receipt.get("oracle"), "attribution": receipt.get("attribution"),
        "attribution_evidence": attr_ev, "sandbox": receipt.get("sandbox"), "native_policy_sha256": native_pin,
        "receipt_schema": _RECEIPT_SCHEMA, "rules_version": receipt["rules_version"],
    }
    return {
        "adapter": "countergreen", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": list(dict.fromkeys(reasons)),
        "signing_payloads": signing_payloads_for([carrier]),
        "verifier_checked": verifier_cmd is not None, "verifier_ok": verifier_ok,
        "native_digests": {"record": record_digest, "receipt": receipt_digest},
        "preserved": preserved,
        "action_authority": "none",
    }


_WITNESS_SCHEMA = "countergreen.witness/2"


def _run_witness_verifier(
    command: list[str], witness_name: str, witness_bytes: bytes,
    blob: tuple[str, bytes] | None = None, bundle_files: dict[str, bytes] | None = None,
) -> tuple[bool, list[str]]:
    if (not isinstance(command, list) or not command or not command[0]
            or not all(isinstance(arg, str) and "\x00" not in arg for arg in command)):
        raise AdapterError("verifier_cmd must contain an executable and valid arguments")
    try:
        with tempfile.TemporaryDirectory() as work:
            args = list(command)
            if bundle_files is not None:
                bundle = Path(work) / "bundle"
                bundle.mkdir()
                (bundle / "witness.json").write_bytes(witness_bytes)
                for rel, data in bundle_files.items():
                    dest = bundle / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                args.extend(("--dir", str(bundle)))
            else:
                wdir = Path(work) / "witness"
                wdir.mkdir()
                wpath = wdir / witness_name
                wpath.write_bytes(witness_bytes)
                args.append(str(wpath))
            if blob is not None:
                bdir = Path(work) / "blob"
                bdir.mkdir()
                bpath = bdir / blob[0]
                bpath.write_bytes(blob[1])
                args.extend(("--blob", str(bpath)))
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


def _safe_bundle_rel(rel: object) -> bool:
    return (isinstance(rel, str) and bool(rel)
            and all(p and p not in (".", "..") and "\\" not in p and "\x00" not in p for p in rel.split("/")))


def _witness_notes(witness: dict) -> tuple[list[str], list[str]]:
    assumptions = ["owner_decision: null"]
    limitations = []
    oracle = witness.get("oracle")
    conc = witness.get("conclusion") or {}
    for key, val in (("oracle", oracle), ("attribution", conc.get("attribution")),
                     ("base_relation", conc.get("base_relation")),
                     ("positive_control", conc.get("positive_control")),
                     ("sandbox", conc.get("sandbox"))):
        if val is not None:
            assumptions.append(_note(key, val))
    if isinstance(oracle, dict) and oracle.get("quote_verified") is True:
        limitations.append("quote_verified does not establish applicability")
    if conc.get("semantic_status") == "gap_witness":
        limitations.append("gap_witness does not prove a defect on HEAD")
    if conc.get("completion_state") != "completed":
        limitations.append("incomplete replay does not establish semantics or policy")
    if conc.get("base_relation") == "different_check_or_signature":
        limitations.append("base_property_mismatch: base failed on a different property; attribution remains unknown")
    return assumptions, limitations


def ingest_countergreen_witness(
    witness_path: Path, *, subject_id: str, snapshot: str, domain: str,
    environment: str, quantifier: str, issuer: str, origins: list[str], policy_digest: str,
    observed_at: str, execution_digest: str | None = None, valid_until: str | None = None,
    blob_path: Path | None = None, bundle_dir: Path | None = None,
    verifier_cmd: list[str] | None = None, target_refs: list[str] | None = None,
    signature_path: Path | None = None, principal: str | None = None, runner_attested: bool = False,
    trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    """Ingest a native countergreen.witness/2 document (or CAS bundle) as countergreen.replay@2."""
    require_adapter_enabled("countergreen", disabled)
    if bundle_dir is not None:
        witness_path = bundle_dir / "witness.json"
    witness_bytes = _read_regular_bytes(witness_path)
    witness_digest = sha256_bytes(witness_bytes)
    witness = _json_object(witness_bytes, "Countergreen witness")
    if witness.get("schema") != _WITNESS_SCHEMA:
        raise AdapterError("expected countergreen.witness/2")
    if witness.get("rules_version") != "2":
        raise AdapterError("countergreen.witness/2 requires rules_version '2'")
    if "owner_decision" not in witness or witness["owner_decision"] is not None:
        raise AdapterError("owner_decision_not_null: Countergreen witness")

    subj = witness.get("subject")
    pol = witness.get("policy")
    conc = witness.get("conclusion")
    if not (isinstance(subj, dict) and isinstance(pol, dict) and isinstance(conc, dict)):
        raise AdapterError("countergreen.witness/2 missing subject, policy, or conclusion")
    if subj.get("base_rev") is None:
        raise AdapterError("countergreen witness missing subject.base_rev")
    if (base := _git_revision(subj["base_rev"])) is None:
        raise AdapterError("countergreen witness has invalid subject.base_rev")

    native_checks = []
    assumptions, limitations = _witness_notes(witness)
    if subj.get("head_rev") is None:
        native_checks.append(("advisory", "missing_replay_head_binding"))
        limitations.append("missing_replay_head_binding")
    elif _git_revision(subj["head_rev"]) != snapshot:
        native_checks.append(("quarantined", "replay_head_snapshot_mismatch"))
    native_pin = pol.get("policy_sha256")
    if native_pin is None:
        native_checks.append(("advisory", "missing_native_policy_pin"))
        limitations.append("missing_native_policy_pin")
    elif not isinstance(native_pin, str) or not re.fullmatch(r"[0-9a-f]{64}", native_pin):
        native_checks.append(("quarantined", "invalid_native_policy_pin"))

    refs = [] if target_refs is None else target_refs
    if not all(isinstance(ref, str) and re.fullmatch(SHA256_PATTERN, ref) for ref in refs):
        raise AdapterError("Countergreen target_refs must be evidence receipt IDs")

    bundle_files = None
    has_bundle_blob = False
    if bundle_dir is not None:
        bundle_files = {}
        for att in witness.get("attachments") or []:
            if isinstance(att, dict) and _safe_bundle_rel(att.get("rel_path")):
                rel = att["rel_path"]
                bundle_files[rel] = _read_regular_bytes(bundle_dir / rel)
                if att.get("role") == "oracle_blob":
                    has_bundle_blob = True

    verifier_ok = None
    oracle = witness.get("oracle")
    cites_blob = isinstance(oracle, dict) and any(
        oracle.get(key) is not None for key in ("blob_rev", "blob_path", "blob_sha256")
    )
    if verifier_cmd is None:
        native_checks.append(("advisory", "native_verifier_not_run"))
        limitations.append("native_verifier_not_run")
    elif cites_blob and blob_path is None and not has_bundle_blob:
        verifier_ok = False
        limitations.append("missing_cited_oracle_blob")
        native_checks.append(("quarantined", "missing_cited_oracle_blob"))
    else:
        blob_arg = (blob_path.name, _read_regular_bytes(blob_path)) if blob_path is not None else None
        verifier_ok, errors = _run_witness_verifier(
            verifier_cmd, witness_path.name, witness_bytes, blob=blob_arg, bundle_files=bundle_files,
        )
        if verifier_ok:
            limitations.append("native_verifier_ok: true")
        else:
            limitations.append("native_verifier_failed")
            native_checks.append(("quarantined", "native_verifier_failed"))
            native_checks.extend(("quarantined", error) for error in errors)

    # Univocal context.execution: SHA-256 of canonical experimental manifest (aligned with export_evidence.py).
    canonical_manifest = {
        "base_rev": subj["base_rev"],
        "head_rev": subj.get("head_rev"),
        "issuer": issuer,
        "observed_at": observed_at,
        "origins": sorted(set(origins), key=lambda s: s.encode("utf-16-be")),
        "policy_sha256": native_pin if isinstance(native_pin, str) else policy_digest.removeprefix("sha256:"),
        "scope": {"domain": domain, "environment": environment, "quantifier": quantifier},
        "subject_id": subject_id,
        "valid_until": valid_until,
        "witness_sha256": witness_digest.removeprefix("sha256:"),
    }
    execution = execution_digest if execution_digest is not None else sha256_bytes(jcs_bytes(canonical_manifest))
    body = _evidence_body(
        profile="countergreen.replay@2",
        result={
            "base": base,
            "replay_status": conc.get("replay_status"),
            "semantic_status": conc.get("semantic_status"),
            "head_result": conc.get("head_result"),
            "base_relation": conc.get("base_relation"),
            "positive_control": conc.get("positive_control"),
            "completion_state": conc.get("completion_state"),
        },
        subject_id=subject_id, snapshot=snapshot, domain=domain, environment=environment,
        quantifier=quantifier, issuer=issuer, origins=origins, policy_digest=policy_digest,
        execution=execution, observed_at=observed_at, valid_until=valid_until,
        native=[{"role": "witness", "media_type": "application/json", "digest": witness_digest}],
        assumptions=assumptions, limitations=limitations,
        deps=[{"rel": "contradicts", "ref": ref} for ref in sorted(set(refs))],
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths={"witness": witness_path.name},
        artifacts_dir=witness_path.parent, signature_path=signature_path, principal=principal,
        runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    if verifier_cmd is not None:
        try:
            intact = sha256_bytes(_read_regular_bytes(witness_path)) == witness_digest
        except AdapterError:
            intact = False
        if not intact:
            native_checks.append(("quarantined", "artifact_digest_mismatch"))
    for checked, reason in native_checks:
        classification = _worst_classification(classification, checked)
        reasons.append(reason)
    if classification != "admissible":
        carrier["signature_b64"] = None
        carrier["runner_attested"] = False
    preserved = {
        "owner_decision": None,
        "oracle": oracle,
        "attribution": conc.get("attribution"),
        "base_relation": conc.get("base_relation"),
        "positive_control": conc.get("positive_control"),
        "head_result": conc.get("head_result"),
        "sandbox": conc.get("sandbox"),
        "native_policy_sha256": native_pin,
        "semantic_fingerprint": witness.get("semantic_fingerprint"),
        "witness_schema": _WITNESS_SCHEMA,
        "rules_version": witness["rules_version"],
    }
    return {
        "adapter": "countergreen", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": list(dict.fromkeys(reasons)),
        "signing_payloads": signing_payloads_for([carrier]),
        "verifier_checked": verifier_cmd is not None, "verifier_ok": verifier_ok,
        "native_digests": {"witness": witness_digest},
        "preserved": preserved,
        "action_authority": "none",
    }
