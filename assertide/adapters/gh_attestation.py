"""Ingest verified `gh attestation verify --format json` output for build_provenance.

Zero Sigstore cryptography lives in Assertide's stdlib core: cryptographic
attestation verification is delegated strictly to a trusted `gh attestation
verify` step (either invoked via explicit --verifier-cmd or authenticated from a
trusted CI/owner step via OpenSSH signature or protected runner attestation).
Self-declared JSON is always rejected, and `build_provenance` is never equated
to `suite_tests` or DRIFT obligations.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from ..envelope import GH_ATTESTATION_PROFILE, is_test_or_drift_obligation
from ..jcs import JCSError, jcs_bytes, load_strict_json, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _hash_regular_file, _native_base_dir, _native_path,
    _read_regular_bytes, bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)

DEFAULT_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
DEFAULT_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_GITHUB_HOST = "github.com"
PROVENANCE_SCOPE_LIMITATION = (
    "build_provenance attests artifact build origin only, not suite_tests or DRIFT verification"
)

_REPO_PATTERN = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_HOST_PATTERN = re.compile(r"^[A-Za-z0-9.-]+$")
_HEX_GIT_SHA = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_HEX_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_GIT_SNAPSHOT = re.compile(r"^git:(?:sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})$")


def _git_snapshot(raw_hex: str) -> str:
    lower = raw_hex.lower()
    return f"git:{'sha1' if len(lower) == 40 else 'sha256'}:{lower}"


def _normalize_host(host: str) -> str:
    cleaned = host.strip().lower()
    if not cleaned or not _HOST_PATTERN.fullmatch(cleaned):
        raise AdapterError("github_host must be a valid hostname")
    return cleaned


def _normalize_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not _REPO_PATTERN.fullmatch(cleaned):
        raise AdapterError("source_repo must use OWNER/REPO format")
    return cleaned


def _normalize_signer_workflow(workflow: str, host: str) -> str:
    cleaned = workflow.strip()
    prefix = f"https://{host}/"
    if cleaned.startswith("https://"):
        uri = cleaned
    elif "://" in cleaned:
        raise AdapterError("signer_workflow must use https:// or OWNER/REPO/PATH@REF")
    else:
        uri = prefix + cleaned.lstrip("/")
    body = uri.removeprefix("https://")
    path_part, sep, ref = body.partition("@")
    segments = [seg for seg in path_part.split("/") if seg]
    if not sep or not ref.strip() or len(segments) < 4:
        raise AdapterError(
            "signer_workflow must pin workflow path and revision as [https://HOST/]OWNER/REPO/PATH@REF"
        )
    return uri


def _normalize_git_hex(value: str, label: str) -> str:
    cleaned = value.strip()
    if not _HEX_GIT_SHA.fullmatch(cleaned):
        raise AdapterError(f"{label} must be a 40-char SHA-1 or 64-char SHA-256 Git commit digest")
    return cleaned.lower()


def _valid_rfc3339(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _run_gh_verifier(
    verifier_cmd: list[str], *, artifact_path: Path, source_repo: str, signer_workflow_uri: str,
    signer_digest: str, source_commit_hex: str, predicate_type: str, oidc_issuer: str,
    github_host: str, deny_self_hosted_runners: bool, bundle_path: Path | None,
    custom_trusted_root: Path | None,
) -> bytes:
    if (not isinstance(verifier_cmd, list) or not verifier_cmd or not verifier_cmd[0]
            or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in verifier_cmd)):
        raise AdapterError("verifier_cmd must contain an executable and valid arguments")
    cmd = [
        *verifier_cmd, "attestation", "verify", str(artifact_path),
        "--repo", source_repo,
        "--cert-identity", signer_workflow_uri,
        "--signer-digest", signer_digest,
        "--source-digest", source_commit_hex,
        "--predicate-type", predicate_type,
        "--cert-oidc-issuer", oidc_issuer,
        "--format", "json",
    ]
    if github_host != DEFAULT_GITHUB_HOST:
        cmd.extend(("--hostname", github_host))
    if deny_self_hosted_runners:
        cmd.append("--deny-self-hosted-runners")
    if bundle_path is not None:
        _read_regular_bytes(bundle_path)
        cmd.extend(("--bundle", str(bundle_path)))
    if custom_trusted_root is not None:
        _read_regular_bytes(custom_trusted_root)
        cmd.extend(("--custom-trusted-root", str(custom_trusted_root)))
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        raise AdapterError("gh_attestation_verifier_timeout") from exc
    except (OSError, ValueError) as exc:
        raise AdapterError("gh_attestation_verifier_unavailable") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        suffix = f": {detail[:240]}" if detail else ""
        raise AdapterError(f"gh_attestation_verify_failed (exit {proc.returncode}){suffix}")
    return proc.stdout


def _parse_gh_verify_entries(raw: bytes) -> list[dict]:
    try:
        parsed = load_strict_json(raw)
    except JCSError as exc:
        raise AdapterError(f"gh attestation verify output: {exc}") from exc
    if not isinstance(parsed, list) or not parsed:
        raise AdapterError(
            "expected non-empty `gh attestation verify --format json` array output; "
            "self-declared JSON objects are rejected"
        )
    entries = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise AdapterError(f"gh attestation entry {index} must be a JSON object")
        attestation = item.get("attestation")
        bundle = attestation.get("bundle") if isinstance(attestation, dict) else None
        if (not isinstance(bundle, dict)
                or not isinstance(bundle.get("mediaType"), str) or not bundle["mediaType"]
                or not isinstance(bundle.get("verificationMaterial"), dict)
                or not isinstance(bundle.get("dsseEnvelope"), dict)):
            raise AdapterError(
                f"gh attestation entry {index} is missing attestation.bundle; "
                "self-declared JSON without a verified Sigstore bundle is rejected"
            )
        vr = item.get("verificationResult")
        if not isinstance(vr, dict):
            raise AdapterError(f"gh attestation entry {index} is missing verificationResult")
        media = vr.get("mediaType")
        if not isinstance(media, str) or not media.startswith("application/vnd.dev.sigstore.verificationresult+json"):
            raise AdapterError(f"gh attestation entry {index} has unexpected verificationResult.mediaType")
        stmt = vr.get("statement")
        if not isinstance(stmt, dict) or stmt.get("_type") != "https://in-toto.io/Statement/v1":
            raise AdapterError(f"gh attestation entry {index} requires an in-toto v1 statement")
        predicate_type = stmt.get("predicateType")
        subjects = stmt.get("subject")
        if not isinstance(predicate_type, str) or not predicate_type or not isinstance(subjects, list) or not subjects:
            raise AdapterError(f"gh attestation entry {index} requires statement.predicateType and subjects")
        subject_digests: set[str] = set()
        for subj in subjects:
            if not isinstance(subj, dict) or not isinstance(subj.get("digest"), dict):
                raise AdapterError(f"gh attestation entry {index} has malformed statement.subject")
            sha = subj["digest"].get("sha256")
            if isinstance(sha, str) and _HEX_SHA256.fullmatch(sha):
                subject_digests.add(sha.lower())
        if not subject_digests:
            raise AdapterError(f"gh attestation entry {index} has no SHA-256 subject digest")

        sig = vr.get("signature")
        cert = sig.get("certificate") if isinstance(sig, dict) else None
        if not isinstance(cert, dict):
            raise AdapterError(f"gh attestation entry {index} is missing signature.certificate")
        # Rely strictly on OIDC-authenticated certificate extensions, never statement.predicate.
        required_cert_strings = (
            "certificateIssuer", "subjectAlternativeName", "issuer",
            "sourceRepositoryURI", "sourceRepositoryDigest", "buildSignerURI", "buildSignerDigest",
        )
        for field in required_cert_strings:
            val = cert.get(field)
            if not isinstance(val, str) or not val.strip():
                raise AdapterError(f"gh attestation entry {index} missing certificate.{field}")
        if not _HEX_GIT_SHA.fullmatch(cert["sourceRepositoryDigest"]):
            raise AdapterError(f"gh attestation entry {index} has invalid certificate.sourceRepositoryDigest")
        if not _HEX_GIT_SHA.fullmatch(cert["buildSignerDigest"]):
            raise AdapterError(f"gh attestation entry {index} has invalid certificate.buildSignerDigest")

        timestamps = vr.get("verifiedTimestamps")
        if not isinstance(timestamps, list) or not timestamps:
            raise AdapterError(f"gh attestation entry {index} requires at least one verifiedTimestamp")
        for ts in timestamps:
            if (not isinstance(ts, dict) or not isinstance(ts.get("type"), str) or not ts["type"]
                    or not isinstance(ts.get("uri"), str) or not ts["uri"]
                    or not _valid_rfc3339(ts.get("timestamp"))):
                raise AdapterError(f"gh attestation entry {index} has invalid verifiedTimestamps entry")

        entries.append({
            "subject_digests": subject_digests,
            "predicate_type": predicate_type,
            "san": cert["subjectAlternativeName"],
            "oidc_issuer": cert["issuer"],
            "source_repo_uri": cert["sourceRepositoryURI"],
            "source_commit": _git_snapshot(cert["sourceRepositoryDigest"]),
            "signer_workflow": cert["buildSignerURI"],
            "signer_digest": cert["buildSignerDigest"].lower(),
            "runner_environment": cert.get("runnerEnvironment"),
            "verified_timestamps": len(timestamps),
        })
    return entries


def _evaluate_pins(
    entries: list[dict], *, artifact_hex: str, expected_repo_uri: str, expected_signer_uri: str,
    expected_signer_digest: str, snapshot: str, predicate_type: str, oidc_issuer: str,
    deny_self_hosted_runners: bool,
) -> tuple[str, dict, list[str]]:
    best_stale: dict | None = None
    best_failure: tuple[int, dict, list[str]] | None = None
    for entry in entries:
        mismatches = []
        if artifact_hex not in entry["subject_digests"]:
            mismatches.append("gh_attestation_artifact_digest_mismatch")
        if entry["predicate_type"] != predicate_type:
            mismatches.append("gh_attestation_predicate_type_mismatch")
        if entry["oidc_issuer"] != oidc_issuer:
            mismatches.append("gh_attestation_oidc_issuer_mismatch")
        if entry["source_repo_uri"].rstrip("/").lower() != expected_repo_uri.lower():
            mismatches.append("gh_attestation_source_repo_mismatch")
        if entry["signer_workflow"] != expected_signer_uri or entry["san"] != expected_signer_uri:
            mismatches.append("gh_attestation_signer_workflow_mismatch")
            mismatches.append(
                f"gh_attestation_observed_signer: san={entry['san']} "
                f"build_signer={entry['signer_workflow']} expected={expected_signer_uri}"
            )
        if entry["signer_digest"] != expected_signer_digest:
            mismatches.append("gh_attestation_signer_digest_mismatch")
            mismatches.append(
                f"gh_attestation_observed_signer_digest: observed={entry['signer_digest']} "
                f"expected={expected_signer_digest}"
            )
        if deny_self_hosted_runners and entry["runner_environment"] != "github-hosted":
            mismatches.append("gh_attestation_self_hosted_runner_denied")
        commit_ok = entry["source_commit"] == snapshot.lower()
        if not mismatches and commit_ok:
            return "pass", entry, []
        if not mismatches and not commit_ok:
            best_stale = entry
            continue
        if not commit_ok:
            mismatches.append("gh_attestation_commit_mismatch")
            mismatches.append(
                f"gh_attestation_observed_commit: observed={entry['source_commit']} expected={snapshot.lower()}"
            )
        candidate = (len(mismatches), entry, mismatches)
        if best_failure is None or candidate[0] < best_failure[0]:
            best_failure = candidate
    if best_stale is not None:
        return "stale_revision", best_stale, [
            "gh_attestation_commit_mismatch",
            f"gh_attestation_observed_commit: observed={best_stale['source_commit']} expected={snapshot.lower()}",
        ]
    assert best_failure is not None
    return "fail", best_failure[1], best_failure[2]


def ingest_gh_attestation(
    input_path: Path | None = None, *, artifact_path: Path, source_repo: str, signer_workflow: str,
    signer_digest: str, subject_id: str, snapshot: str, domain: str, environment: str, quantifier: str,
    issuer: str, origins: list[str], policy_digest: str, observed_at: str,
    obligation: str = "build_provenance", artifact_name: str | None = None,
    github_host: str = DEFAULT_GITHUB_HOST, predicate_type: str = DEFAULT_PREDICATE_TYPE,
    oidc_issuer: str = DEFAULT_OIDC_ISSUER, deny_self_hosted_runners: bool = False,
    verifier_cmd: list[str] | None = None, bundle_path: Path | None = None,
    custom_trusted_root: Path | None = None, verify_out: Path | None = None,
    valid_until: str | None = None, execution_digest: str | None = None,
    build_profile: str | None = None, build_digest: str | None = None,
    signature_path: Path | None = None, principal: str | None = None,
    runner_attested: bool = False, trust: TrustPolicy | None = None,
    disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("gh_attestation", disabled)
    if (input_path is None) == (verifier_cmd is None):
        raise AdapterError("provide either a verified gh attestation JSON input file or --verifier-cmd")
    if not isinstance(obligation, str) or not obligation.strip():
        raise AdapterError("obligation must be a non-empty string")
    if is_test_or_drift_obligation(obligation):
        raise AdapterError(
            f"build_provenance cannot be equated to suite_tests or DRIFT obligations (got {obligation!r})"
        )
    if not isinstance(snapshot, str) or not _GIT_SNAPSHOT.fullmatch(snapshot.lower()):
        raise AdapterError("gh-attestation requires a Git commit snapshot (git:sha1:... or git:sha256:...)")

    host = _normalize_host(github_host)
    repo = _normalize_repo(source_repo)
    expected_repo_uri = f"https://{host}/{repo}"
    expected_signer_uri = _normalize_signer_workflow(signer_workflow, host)
    expected_signer_digest = _normalize_git_hex(signer_digest, "signer_digest")
    if not isinstance(predicate_type, str) or not predicate_type.strip():
        raise AdapterError("predicate_type must be a non-empty string")
    if not isinstance(oidc_issuer, str) or not oidc_issuer.strip():
        raise AdapterError("oidc_issuer must be a non-empty string")

    artifact_digest = _hash_regular_file(artifact_path)
    artifact_hex = artifact_digest.removeprefix("sha256:")
    resolved_artifact_name = artifact_name if artifact_name is not None else artifact_path.name
    commit_hex = snapshot.rsplit(":", 1)[-1].lower()

    if verifier_cmd is not None:
        raw = _run_gh_verifier(
            verifier_cmd, artifact_path=artifact_path, source_repo=repo,
            signer_workflow_uri=expected_signer_uri, signer_digest=expected_signer_digest,
            source_commit_hex=commit_hex, predicate_type=predicate_type, oidc_issuer=oidc_issuer,
            github_host=host, deny_self_hosted_runners=deny_self_hosted_runners,
            bundle_path=bundle_path, custom_trusted_root=custom_trusted_root,
        )
        if _hash_regular_file(artifact_path) != artifact_digest:
            raise AdapterError("artifact_digest_mismatch: artifact changed during gh attestation verify")
        verification_source = "gh_cli_verified"
        if verify_out is None:
            raise AdapterError("verify_out is required when executing --verifier-cmd so native output can be bound")
        if verify_out.exists() or verify_out.is_symlink():
            raise AdapterError(f"refusing to overwrite {verify_out}")
        verify_out.parent.mkdir(parents=True, exist_ok=True)
        with verify_out.open("xb") as stream:
            stream.write(raw)
        verify_json_path = verify_out
    else:
        assert input_path is not None
        raw = _read_regular_bytes(input_path)
        verification_source = "trusted_step_output"
        verify_json_path = input_path

    entries = _parse_gh_verify_entries(raw)
    outcome, matched, pin_limitations = _evaluate_pins(
        entries, artifact_hex=artifact_hex, expected_repo_uri=expected_repo_uri,
        expected_signer_uri=expected_signer_uri, expected_signer_digest=expected_signer_digest,
        snapshot=snapshot, predicate_type=predicate_type, oidc_issuer=oidc_issuer,
        deny_self_hosted_runners=deny_self_hosted_runners,
    )

    limitations = [PROVENANCE_SCOPE_LIMITATION, *pin_limitations]
    if verification_source == "trusted_step_output":
        limitations.append("gh_attestation_input_requires_trusted_step_authentication")

    artifacts_dir = _native_base_dir(verify_json_path, artifact_path)
    result_extras, native, paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, {resolved_artifact_name: artifact_path}, base_dir=artifacts_dir,
    )
    verify_digest = sha256_bytes(raw)
    native.append({"role": "gh_attestation", "media_type": "application/json", "digest": verify_digest})
    native.sort(key=lambda item: (item["role"], item["digest"]))
    paths["gh_attestation"] = _native_path(verify_json_path, artifacts_dir)
    native_digests = {item["role"]: item["digest"] for item in native}

    if execution_digest is None:
        manifest = {
            "snapshot": snapshot,
            "source_repo": repo,
            "signer_workflow": expected_signer_uri,
            "signer_digest": expected_signer_digest,
            "predicate_type": predicate_type,
            "oidc_issuer": oidc_issuer,
            "verification_source": verification_source,
            "inputs": native_digests,
            **manifest_extras,
        }
        execution_digest = sha256_bytes(jcs_bytes(manifest))

    result = {
        "obligation": obligation,
        "artifact_name": resolved_artifact_name,
        "artifact_digest": artifact_digest,
        "source_repo": repo,
        "source_commit": matched["source_commit"],
        "signer_workflow": matched["signer_workflow"],
        "signer_digest": matched["signer_digest"],
        "predicate_type": matched["predicate_type"],
        "oidc_issuer": matched["oidc_issuer"],
        "verified_timestamps": matched["verified_timestamps"],
        "verification_source": verification_source,
        "outcome": outcome,
        **result_extras,
    }
    body = _evidence_body(
        profile=GH_ATTESTATION_PROFILE, result=result, subject_id=subject_id, snapshot=snapshot,
        domain=domain, environment=environment, quantifier=quantifier, issuer=issuer, origins=origins,
        policy_digest=policy_digest, execution=execution_digest, observed_at=observed_at,
        valid_until=valid_until, native=native, limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths=paths, artifacts_dir=artifacts_dir, signature_path=signature_path,
        principal=principal, runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    if outcome != "pass":
        reasons = list(dict.fromkeys([*reasons, *pin_limitations]))
    return {
        "adapter": "gh_attestation",
        "mode": "shadow_read_only",
        "classification": classification,
        "receipts": [carrier],
        "reasons": reasons,
        "native_digests": native_digests,
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": execution_digest,
        "action_authority": "none",
    }
