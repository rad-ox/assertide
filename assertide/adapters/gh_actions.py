"""Ingest local GitHub Actions and release exports without contacting GitHub."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..envelope import GH_ACTIONS_PROFILE
from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _native_base_dir, _native_path, _read_regular_bytes,
    bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)

_RAW_SHA = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
_GIT_SHA = re.compile(r"git:(?:sha1:[0-9a-fA-F]{40}|sha256:[0-9a-fA-F]{64})")
_FAILED = {"failure", "timed_out", "action_required", "startup_failure"}


def _git_snapshot(value: str) -> str:
    algorithm = "sha1" if len(value) == 40 else "sha256"
    return f"git:{algorithm}:{value.lower()}"


def _summarize(run: dict) -> dict:
    workflow_run_id = str(run.get("databaseId") or run.get("id") or run.get("run_id") or "")
    if not workflow_run_id:
        raise AdapterError("GitHub Actions workflow run ID is required")
    raw_sha = run.get("headSha") or run.get("head_sha")
    if not isinstance(raw_sha, str):
        raise AdapterError("GitHub Actions head SHA must be a Git SHA-1 or SHA-256")
    if _RAW_SHA.fullmatch(raw_sha):
        head_sha = _git_snapshot(raw_sha)
    elif _GIT_SHA.fullmatch(raw_sha):
        head_sha = raw_sha.lower()
    else:
        raise AdapterError("GitHub Actions head SHA must be a Git SHA-1 or SHA-256")
    jobs = run.get("jobs")
    if not isinstance(jobs, list) or not jobs:
        raise AdapterError("GitHub Actions report must contain a non-empty jobs list")
    totals: Counter[str] = Counter()
    failed_jobs, skipped_jobs = set(), set()
    for job in jobs:
        if not isinstance(job, dict):
            raise AdapterError("GitHub Actions jobs must be objects")
        name, status, conclusion = job.get("name"), job.get("status"), job.get("conclusion")
        if not (isinstance(name, str) and name and isinstance(status, str) and status
                and (conclusion is None or isinstance(conclusion, str))):
            raise AdapterError("GitHub Actions jobs require a name, status, and string or null conclusion")
        if conclusion == "success" and status == "completed":
            totals["passed"] += 1
        elif conclusion in _FAILED:
            totals["failed"] += 1
            failed_jobs.add(name)
        elif conclusion == "cancelled":
            totals["cancelled"] += 1
            skipped_jobs.add(name)
        elif conclusion in {"skipped", "neutral", None, ""} or status != "completed":
            totals["skipped"] += 1
            skipped_jobs.add(name)
        # An unrecognized completed conclusion counts toward jobs_total, never jobs_passed.
    return {
        "workflow_run_id": workflow_run_id, "head_sha": head_sha, "jobs_total": len(jobs),
        "jobs_passed": totals["passed"], "jobs_failed": totals["failed"], "jobs_skipped": totals["skipped"],
        "jobs_cancelled": totals["cancelled"], "skipped_jobs": sorted(skipped_jobs), "failed_jobs": sorted(failed_jobs),
    }


def _release_state(release: dict, snapshot: str, limitations: list[str]) -> tuple[bool, bool]:
    immutable = release.get("isImmutable", False)
    if not isinstance(immutable, bool):
        raise AdapterError("GitHub release isImmutable must be a boolean")
    if not immutable:
        limitations.append("release_tag_not_immutable")
    if release.get("isDraft") is True:
        limitations.append("release_is_draft")
    target = release.get("targetCommitish")
    mismatch = isinstance(target, str) and _RAW_SHA.fullmatch(target) is not None and _git_snapshot(target) != snapshot
    if mismatch:
        limitations.append("release_target_commit_mismatch")
    return immutable, mismatch


def ingest_gh_actions(
    run_path: Path, *, release_path: Path | None = None, subject_id: str, snapshot: str, domain: str,
    environment: str, quantifier: str, issuer: str, origins: list[str], policy_digest: str, observed_at: str,
    obligation: str = "ci_workflow", valid_until: str | None = None, execution_digest: str | None = None,
    build_profile: str | None = None, build_digest: str | None = None, artifact_files: Mapping[str, Path] | None = None,
    signature_path: Path | None = None, principal: str | None = None, runner_attested: bool = False,
    trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("gh_actions", disabled)
    raw = _read_regular_bytes(run_path)
    result = _summarize(_json_object(raw, "GitHub Actions report"))
    limitations = []
    release_immutable, head_mismatch = None, False
    extra_inputs = list((artifact_files or {}).values())
    if release_path is not None:
        release_raw = _read_regular_bytes(release_path)
        release = _json_object(release_raw, "GitHub release report")
        release_immutable, head_mismatch = _release_state(release, snapshot, limitations)
        extra_inputs.append(release_path)

    if result["head_sha"] != snapshot or head_mismatch:
        outcome = "stale_revision"
    elif result["jobs_failed"]:
        outcome = "fail"
    elif result["jobs_passed"] < result["jobs_total"]:
        outcome = "partial"
    else:
        outcome = "pass"

    artifacts_dir = _native_base_dir(run_path, *extra_inputs)
    result_extras, native, paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, artifact_files, base_dir=artifacts_dir,
    )
    if release_path is not None:
        native.append({"role": "gh_release", "media_type": "application/json", "digest": sha256_bytes(release_raw)})
        paths["gh_release"] = _native_path(release_path, artifacts_dir)
    native.append({"role": "gh_run", "media_type": "application/json", "digest": sha256_bytes(raw)})
    paths["gh_run"] = _native_path(run_path, artifacts_dir)
    native_digests = {item["role"]: item["digest"] for item in native}
    if execution_digest is None:
        execution_digest = sha256_bytes(jcs_bytes({"snapshot": snapshot, "inputs": native_digests, **manifest_extras}))
    result.update(obligation=obligation, release_immutable=release_immutable, outcome=outcome, **result_extras)
    body = _evidence_body(
        profile=GH_ACTIONS_PROFILE, result=result, subject_id=subject_id, snapshot=snapshot, domain=domain,
        environment=environment, quantifier=quantifier, issuer=issuer, origins=origins, policy_digest=policy_digest,
        execution=execution_digest, observed_at=observed_at, valid_until=valid_until, native=native,
        limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths=paths, artifacts_dir=artifacts_dir, signature_path=signature_path,
        principal=principal, runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    return {
        "adapter": "gh_actions", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons, "native_digests": native_digests,
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": execution_digest, "action_authority": "none",
    }
