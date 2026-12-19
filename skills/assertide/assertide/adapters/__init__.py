"""Optional, read-only ingestion of native evidence."""

from __future__ import annotations

import base64
import hashlib
import inspect
import os
import re
import stat
import unicodedata
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..envelope import SCHEMA_ID, validate_envelope
from ..epistemic import profile_positive_quantifiers
from ..jcs import JCSError, SHA256_PATTERN, evidence_id, jcs_bytes, jcs_dumps, load_strict_json, sha256_bytes
from ..trust import TrustPolicy, _artifact_parts, _open_directory, find_ssh_keygen, verify_receipt

ADAPTER_NAMES = ("git_ci", "execution_plan", "drift", "countergreen", "shift", "sarif", "gh_actions",
                 "gh_attestation", "keelpin_evidence", "riskweir_evidence", "tarebeam_evidence")
MAX_NATIVE_BYTES = 64 * 1024 * 1024
_NATIVE_READ_FLAGS = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_BINARY", 0))
__all__ = [
    "ADAPTER_NAMES", "AdapterError", "AdapterDisabledError", "normalize_adapter_name",
    "is_adapter_disabled", "require_adapter_enabled", "build_carrier", "signing_payloads_for",
    "ingest_git_ci", "ingest_execution_plan", "ingest_drift_gate", "ingest_drift_evidence_jsonl",
    "ingest_keelpin_evidence", "ingest_countergreen_replay", "ingest_shift_audit", "ingest_sarif",
    "ingest_gh_actions", "ingest_gh_attestation", "ingest_riskweir_evidence", "ingest_tarebeam_evidence",
    "bind_build_artifacts",
]


class AdapterError(ValueError):
    pass


class AdapterDisabledError(AdapterError):
    pass


def normalize_adapter_name(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def is_adapter_disabled(name: str, disabled: Iterable[str] | None = None) -> bool:
    name = normalize_adapter_name(name)
    if not name:
        return False
    configured = os.environ.get("ASSERTIDE_DISABLE_ADAPTERS", "").split(",")
    return (any(normalize_adapter_name(item) == name for item in configured)
            or any(normalize_adapter_name(item) == name for item in (() if disabled is None else disabled)))


def require_adapter_enabled(name: str, disabled: Iterable[str] | None = None) -> None:
    if is_adapter_disabled(name, disabled):
        raise AdapterDisabledError(f"adapter_disabled: {name} adapter is disabled")


def _check_regular_fd(fd: int, path: Path) -> None:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise AdapterError(f"not a regular file: {path}")
    if info.st_size > MAX_NATIVE_BYTES:
        raise AdapterError("native_input_too_large")


def _read_regular_fd(fd: int, path: Path) -> bytes:
    _check_regular_fd(fd, path)
    with os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(MAX_NATIVE_BYTES + 1)
    if len(data) > MAX_NATIVE_BYTES:
        raise AdapterError("native_input_too_large")
    return data


def _read_regular_bytes(path: Path) -> bytes:
    try:
        # Inspect the opened file, not just its path, and never block on a FIFO.
        fd = os.open(path, _NATIVE_READ_FLAGS)
        try:
            return _read_regular_fd(fd, path)
        finally:
            os.close(fd)
    except OSError as exc:
        raise AdapterError(f"cannot read {path}: {exc}") from exc


def _hash_regular_file(path: Path) -> str:
    try:
        fd = os.open(path, _NATIVE_READ_FLAGS)
        try:
            _check_regular_fd(fd, path)
            digest = hashlib.sha256()
            total = 0
            while chunk := os.read(fd, 256 * 1024):
                total += len(chunk)
                if total > MAX_NATIVE_BYTES:
                    raise AdapterError("native_input_too_large")
                digest.update(chunk)
            return "sha256:" + digest.hexdigest()
        finally:
            os.close(fd)
    except OSError as exc:
        raise AdapterError(f"cannot read {path}: {exc}") from exc


def _native_base_dir(input_path: Path, *additional_paths: Path) -> Path:
    try:
        return Path(os.path.commonpath([path.resolve().parent for path in (input_path, *additional_paths)]))
    except (OSError, RuntimeError, ValueError) as exc:
        raise AdapterError("cannot determine a common native artifact directory") from exc


def _native_path(path: Path, base_dir: Path | None) -> str:
    relative = Path(path.name)
    if base_dir is not None:
        try:
            resolved, root = path.resolve(), base_dir.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise AdapterError(f"cannot resolve artifact path: {path}") from exc
        if resolved != root and resolved.is_relative_to(root):
            relative = resolved.relative_to(root)
    name = relative.as_posix()
    if relative.parts and relative.parts[0] == "artifacts":
        # The verifier strips one conventional store prefix.
        name = f"artifacts/{name}"
    try:
        _artifact_parts(name)
    except ValueError as exc:
        raise AdapterError(f"unsafe relative artifact path: {path}") from exc
    return name


def bind_build_artifacts(
    build_profile: str | None, build_digest: str | None, artifact_files: Mapping[str, Path] | None,
    *, base_dir: Path | None,
) -> tuple[dict[str, str], list[dict], dict[str, str], dict]:
    if build_profile is not None and (not isinstance(build_profile, str) or not build_profile):
        raise AdapterError("build_profile must be a non-empty string")
    if build_digest is not None and (not isinstance(build_digest, str) or not re.fullmatch(SHA256_PATTERN, build_digest)):
        raise AdapterError("build_digest must be a SHA-256 digest")
    files = artifact_files or {}
    if not all(isinstance(name, str) and name and not any(
        char.isspace() or unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in name
    ) for name in files):
        raise AdapterError("artifact names must be non-empty strings without whitespace or control characters")
    artifact_digests, extra_native, extra_paths = {}, [], {}
    for name, path in sorted(files.items()):
        role = f"artifact:{name}"
        digest = _hash_regular_file(path)
        artifact_digests[name] = digest
        extra_native.append({"role": role, "media_type": "application/octet-stream", "digest": digest})
        extra_paths[role] = _native_path(path, base_dir)
    if build_digest is None and (build_profile is not None or artifact_digests):
        build_digest = sha256_bytes(jcs_bytes({"artifacts": artifact_digests, "build_profile": build_profile}))
    result_extras = {}
    if build_profile is not None:
        result_extras["build_profile"] = build_profile
    if build_digest is not None:
        result_extras["build_digest"] = build_digest
    manifest_extras = dict(result_extras)
    if artifact_digests:
        manifest_extras["artifacts"] = artifact_digests
    return result_extras, extra_native, extra_paths, manifest_extras


def _signature_for(rid: str, sigs_dir: Path) -> bytes | None:
    root = sigs_dir.absolute()
    if ".." in root.parts:
        raise AdapterError("invalid signature directory")
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
        raise AdapterError("safe signature lookup unavailable")
    # rid is a canonical SHA-256 ID, generated by build_carrier, not a supplied path.
    try:
        # Allow OS aliases in ancestors, but never follow the final directory or signature.
        root = root.parent.resolve(strict=True) / root.name
        root_fd = _open_directory(root.parts)
        try:
            for name in (rid.removeprefix("sha256:") + ".sig", rid + ".sig"):
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
                except FileNotFoundError:
                    continue
                try:
                    return _read_regular_fd(fd, root / name)
                finally:
                    os.close(fd)
        finally:
            os.close(root_fd)
    except (OSError, RuntimeError) as exc:
        raise AdapterError(f"cannot read signatures in {sigs_dir}: {exc}") from exc
    return None


def _json_object(raw: bytes, label: str) -> dict:
    try:
        value = load_strict_json(raw)
    except JCSError as exc:
        raise AdapterError(f"{label}: {exc}") from exc
    if not isinstance(value, dict):
        raise AdapterError(f"{label}: expected a JSON object")
    return value


def _note(label: str, value: object) -> str:
    return f"{label}: {jcs_dumps(value)}"


def _evidence_body(
    *, profile: str, result: dict, subject_id: str, snapshot: str, domain: str,
    environment: str, quantifier: str, issuer: str, origins: list[str], policy_digest: str,
    execution: str, observed_at: str, valid_until: str | None, native: list[dict],
    assumptions: list[str] | None = None, limitations: list[str] | None = None,
    deps: list[dict] | None = None,
) -> dict:
    return {
        "schema": SCHEMA_ID, "profile": profile, "issuer": issuer,
        "subject": {"id": subject_id, "snapshot": snapshot, "scope": {
            "domain": domain, "environment": environment, "quantifier": quantifier,
        }},
        "context": {"policy": policy_digest, "execution": execution},
        "observed_at": observed_at, "valid_until": valid_until,
        "origins": sorted(set(origins)), "deps": deps or [], "native": native,
        "result": result, "assumptions": assumptions or [], "limitations": limitations or [],
    }


def build_carrier(
    body: dict, *, artifact_paths: dict[str, str], artifacts_dir: Path | None,
    signature_path: Path | None, principal: str | None, runner_attested: bool,
    trust: TrustPolicy | None, sigs_dir: Path | None = None, cache: object | None = None,
) -> tuple[dict, str, list[str]]:
    checked = validate_envelope(body)
    if not checked.valid_envelope:
        raise AdapterError("; ".join(checked.errors))
    allowed_quantifiers = profile_positive_quantifiers(body)
    observed_quantifier = body["subject"]["scope"]["quantifier"]
    if allowed_quantifiers and observed_quantifier not in allowed_quantifiers:
        choices = ", ".join(sorted(allowed_quantifiers))
        raise AdapterError(
            f"profile {body['profile']} cannot establish quantifier {observed_quantifier!r}; allowed: {choices}"
        )
    rid = evidence_id(body)
    sig_bytes = _read_regular_bytes(signature_path) if signature_path is not None else None
    if signature_path is None and sigs_dir is not None:
        sig_bytes = _signature_for(rid, sigs_dir)
    carrier = {
        "id": rid, "body": body, "artifact_paths": dict(artifact_paths), "principal": principal,
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii") if sig_bytes is not None else None,
        "runner_attested": bool(runner_attested),
    }
    if trust is not None:
        cache_options = {}
        if cache is not None and "cache" in inspect.signature(verify_receipt).parameters:
            cache_options["cache"] = cache
        verification = verify_receipt(
            body, trust, declared_id=rid, signature=sig_bytes, principal=principal,
            artifact_paths=artifact_paths, artifacts_dir=artifacts_dir, runner_attested=runner_attested,
            ssh_keygen_path=find_ssh_keygen() if sig_bytes is not None else None,
            **cache_options,
        )
        return carrier, verification.classification, list(verification.reasons)
    return carrier, "advisory", [
        "unverified_without_trust_policy" if sig_bytes is not None else "unsigned_advisory",
    ]


def signing_payloads_for(carriers: list[dict]) -> dict[str, str]:
    return {carrier["id"]: f"evidence/1:{carrier['id']}" for carrier in carriers}


_CLASSIFICATION_RANK = {"admissible": 0, "advisory": 1, "quarantined": 2}


def _worst_classification(first: str, second: str) -> str:
    return max(first, second, key=_CLASSIFICATION_RANK.__getitem__)


def __getattr__(name: str):
    match name:
        case "ingest_countergreen_replay":
            from . import countergreen as adapter
        case "ingest_drift_evidence_jsonl" | "ingest_drift_gate":
            from . import drift as adapter
        case "ingest_keelpin_evidence":
            from . import keelpin as adapter
        case "ingest_riskweir_evidence":
            from . import riskweir as adapter
        case "ingest_tarebeam_evidence":
            from . import tarebeam as adapter
        case "ingest_gh_actions":
            from . import gh_actions as adapter
        case "ingest_gh_attestation":
            from . import gh_attestation as adapter
        case "ingest_git_ci":
            from . import git_ci as adapter
        case "ingest_execution_plan":
            from . import execution_plan as adapter
        case "ingest_sarif":
            from . import sarif as adapter
        case "ingest_shift_audit":
            from . import shift as adapter
        case _:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(adapter, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(globals().keys() | set(__all__))
