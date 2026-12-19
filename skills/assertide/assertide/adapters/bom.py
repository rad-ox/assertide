"""Offline BOM / release-manifest coherence adapter (`ci.bom_coherence@1`).

Verifies that a local BOM JSON file pins the reviewed repository, optional tag,
Git commit snapshot, and release artifact digest (plus optional SHA256SUMS file)
without hardcoding project-specific field names or organizational defaults.
`bom_coherence` is distinct from `build_provenance`, `suite_tests`, and DRIFT.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from ..envelope import BOM_COHERENCE_PROFILE, is_test_or_drift_obligation
from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _hash_regular_file, _json_object, _native_base_dir,
    _native_path, _read_regular_bytes, bind_build_artifacts, build_carrier,
    require_adapter_enabled, signing_payloads_for,
)

BOM_SCOPE_LIMITATION = (
    "bom_coherence checks manifest-to-artifact and commit consistency only, "
    "not suite_tests, DRIFT, or Sigstore build_provenance"
)

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_GIT_SNAPSHOT_RE = re.compile(r"^git:(?:sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})$")
_HEX_GIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_HEX_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(.+)$")


def _normalize_git(raw: str) -> str | None:
    cleaned = raw.strip().lower()
    if _GIT_SNAPSHOT_RE.fullmatch(cleaned):
        return cleaned
    if _HEX_GIT_RE.fullmatch(cleaned):
        alg = "sha1" if len(cleaned) == 40 else "sha256"
        return f"git:{alg}:{cleaned}"
    return None


def _normalize_sha256(raw: str) -> str | None:
    match = _HEX_SHA256_RE.fullmatch(raw.strip())
    return f"sha256:{match.group(1).lower()}" if match else None


def _parse_checksums(raw: bytes) -> dict[str, str]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdapterError("checksums file must be valid UTF-8") from exc
    out: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _CHECKSUM_LINE_RE.fullmatch(stripped)
        if not match:
            raise AdapterError(f"checksums file line {lineno} is malformed")
        digest = f"sha256:{match.group(1).lower()}"
        filename = Path(match.group(2).strip()).name
        if filename in out and out[filename] != digest:
            raise AdapterError(f"checksums file has conflicting digests for {filename}")
        out[filename] = digest
    return out


def ingest_bom_coherence(
    bom_path: Path, *, artifact_path: Path, repo: str, subject_id: str, snapshot: str,
    domain: str, environment: str, quantifier: str, issuer: str, origins: list[str],
    policy_digest: str, observed_at: str, obligation: str = "bom_coherence",
    tag: str | None = None, artifact_name: str | None = None,
    checksums_path: Path | None = None,
    entries_key: str = "entries", repo_field: str = "repo", tag_field: str = "tag",
    commit_field: str = "commit_sha", artifact_name_field: str = "artifact",
    artifact_digest_field: str = "sha256",
    valid_until: str | None = None, execution_digest: str | None = None,
    build_profile: str | None = None, build_digest: str | None = None,
    signature_path: Path | None = None, principal: str | None = None,
    runner_attested: bool = False, trust: TrustPolicy | None = None,
    disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("bom", disabled)
    if not isinstance(obligation, str) or not obligation.strip():
        raise AdapterError("obligation must be a non-empty string")
    if is_test_or_drift_obligation(obligation) or obligation == "build_provenance":
        raise AdapterError(
            f"bom_coherence cannot be equated to suite_tests, DRIFT, or build_provenance (got {obligation!r})"
        )
    cleaned_repo = repo.strip()
    if not _REPO_RE.fullmatch(cleaned_repo):
        raise AdapterError("repo must use OWNER/REPO format")
    if not isinstance(snapshot, str) or not _GIT_SNAPSHOT_RE.fullmatch(snapshot.lower()):
        raise AdapterError("bom adapter requires a Git commit snapshot (git:sha1:... or git:sha256:...)")
    if tag is not None and (not isinstance(tag, str) or not tag.strip()):
        raise AdapterError("tag must be a non-empty string when supplied")
    for label, value in (
        ("entries_key", entries_key), ("repo_field", repo_field), ("tag_field", tag_field),
        ("commit_field", commit_field), ("artifact_name_field", artifact_name_field),
        ("artifact_digest_field", artifact_digest_field),
    ):
        if not isinstance(value, str) or not value.strip():
            raise AdapterError(f"{label} must be a non-empty string")

    bom_raw = _read_regular_bytes(bom_path)
    bom_doc = _json_object(bom_raw, "BOM JSON")
    entries = bom_doc.get(entries_key)
    if not isinstance(entries, list):
        raise AdapterError(f"BOM JSON requires array field {entries_key!r}")

    artifact_digest = _hash_regular_file(artifact_path)
    resolved_artifact_name = artifact_name if artifact_name is not None else artifact_path.name

    matches = [
        item for item in entries
        if isinstance(item, dict) and isinstance(item.get(repo_field), str)
        and item[repo_field].strip().lower() == cleaned_repo.lower()
    ]

    limitations: list[str] = [BOM_SCOPE_LIMITATION]
    hard_failures: list[str] = []
    commit_mismatch = False
    bom_commit: str | None = None
    bom_tag: str | None = None

    if len(matches) == 0:
        hard_failures.append(f"bom_entry_missing: repo={cleaned_repo}")
    elif len(matches) > 1:
        hard_failures.append(f"bom_entry_ambiguous: repo={cleaned_repo} count={len(matches)}")
    else:
        entry = matches[0]
        raw_commit = entry.get(commit_field)
        bom_commit = _normalize_git(raw_commit) if isinstance(raw_commit, str) else None
        if bom_commit is None:
            hard_failures.append(f"bom_commit_missing_or_invalid: field={commit_field}")
        elif bom_commit != snapshot.lower():
            commit_mismatch = True
            limitations.append(
                f"bom_commit_mismatch: observed={bom_commit} expected={snapshot.lower()}"
            )

        raw_tag = entry.get(tag_field)
        if isinstance(raw_tag, str) and raw_tag.strip():
            bom_tag = raw_tag.strip()
        if tag is not None:
            if bom_tag is None:
                hard_failures.append(f"bom_tag_missing: expected={tag.strip()}")
            elif bom_tag != tag.strip():
                hard_failures.append(f"bom_tag_mismatch: observed={bom_tag} expected={tag.strip()}")

        raw_art_name = entry.get(artifact_name_field)
        if not isinstance(raw_art_name, str) or not raw_art_name.strip():
            hard_failures.append(f"bom_artifact_name_missing: field={artifact_name_field}")
        elif raw_art_name.strip() != resolved_artifact_name:
            hard_failures.append(
                f"bom_artifact_name_mismatch: observed={raw_art_name.strip()} expected={resolved_artifact_name}"
            )

        raw_art_digest = entry.get(artifact_digest_field)
        bom_art_digest = _normalize_sha256(raw_art_digest) if isinstance(raw_art_digest, str) else None
        if bom_art_digest is None:
            hard_failures.append(f"bom_artifact_digest_missing_or_invalid: field={artifact_digest_field}")
        elif bom_art_digest != artifact_digest:
            hard_failures.append(
                f"bom_artifact_digest_mismatch: observed={bom_art_digest} expected={artifact_digest}"
            )

    checksums_verified: bool | None = None
    checksums_raw: bytes | None = None
    extra_paths: list[Path] = [bom_path, artifact_path]
    if checksums_path is not None:
        checksums_raw = _read_regular_bytes(checksums_path)
        extra_paths.append(checksums_path)
        checksums = _parse_checksums(checksums_raw)
        recorded = checksums.get(resolved_artifact_name)
        if recorded is None:
            checksums_verified = False
            hard_failures.append(f"bom_checksums_entry_missing: artifact={resolved_artifact_name}")
        elif recorded != artifact_digest:
            checksums_verified = False
            hard_failures.append(
                f"bom_checksums_digest_mismatch: observed={recorded} expected={artifact_digest}"
            )
        else:
            checksums_verified = True

    limitations.extend(hard_failures)
    if hard_failures:
        outcome = "fail"
    elif commit_mismatch:
        outcome = "stale_revision"
    else:
        outcome = "pass"

    artifacts_dir = _native_base_dir(*extra_paths)
    result_extras, native, paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, {resolved_artifact_name: artifact_path}, base_dir=artifacts_dir,
    )
    native.append({"role": "bom", "media_type": "application/json", "digest": sha256_bytes(bom_raw)})
    paths["bom"] = _native_path(bom_path, artifacts_dir)
    if checksums_path is not None and checksums_raw is not None:
        native.append({"role": "checksums", "media_type": "text/plain", "digest": sha256_bytes(checksums_raw)})
        paths["checksums"] = _native_path(checksums_path, artifacts_dir)
    native.sort(key=lambda item: (item["role"], item["digest"]))
    native_digests = {item["role"]: item["digest"] for item in native}

    if execution_digest is None:
        manifest = {
            "snapshot": snapshot.lower(),
            "repo": cleaned_repo,
            "tag": tag.strip() if tag is not None else None,
            "selector": {
                "entries_key": entries_key,
                "repo_field": repo_field,
                "tag_field": tag_field,
                "commit_field": commit_field,
                "artifact_name_field": artifact_name_field,
                "artifact_digest_field": artifact_digest_field,
            },
            "inputs": native_digests,
            **manifest_extras,
        }
        execution_digest = sha256_bytes(jcs_bytes(manifest))

    result = {
        "obligation": obligation,
        "repo": cleaned_repo,
        "tag": bom_tag if bom_tag is not None else (tag.strip() if tag is not None else None),
        "bom_commit": bom_commit,
        "artifact_name": resolved_artifact_name,
        "artifact_digest": artifact_digest,
        "checksums_verified": checksums_verified,
        "outcome": outcome,
        **result_extras,
    }
    body = _evidence_body(
        profile=BOM_COHERENCE_PROFILE, result=result, subject_id=subject_id,
        snapshot=snapshot.lower(), domain=domain, environment=environment, quantifier=quantifier,
        issuer=issuer, origins=origins, policy_digest=policy_digest, execution=execution_digest,
        observed_at=observed_at, valid_until=valid_until, native=native, limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths=paths, artifacts_dir=artifacts_dir, signature_path=signature_path,
        principal=principal, runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    return {
        "adapter": "bom", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons, "native_digests": native_digests,
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": execution_digest, "action_authority": "none",
    }
