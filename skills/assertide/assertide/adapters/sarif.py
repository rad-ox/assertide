"""Ingest a local SARIF 2.1.0 report without running a scanner."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..envelope import SARIF_PROFILE
from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _native_base_dir, _native_path, _read_regular_bytes,
    bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)

_LEVELS = {"error", "warning", "note", "none"}
_SUPPRESSION_STATUSES = {"accepted", "rejected", "underReview"}


def _objects(value: object, field: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise AdapterError(f"SARIF {field} must be an array of objects")
    return value


def _rule_levels(tool: dict, driver: dict) -> tuple[dict[str, object], list[object]]:
    by_id: dict[str, object] = {}
    driver_levels: list[object] = []
    for component in (driver, *_objects(tool.get("extensions", []), "tool.extensions")):
        for rule in _objects(component.get("rules", []), "tool component rules"):
            config = rule.get("defaultConfiguration", {})
            if not isinstance(config, dict):
                raise AdapterError("SARIF rule defaultConfiguration must be an object")
            level = config.get("level", "warning")
            rule_id = rule.get("id")
            if isinstance(rule_id, str):
                by_id.setdefault(rule_id, level)
            if component is driver:
                driver_levels.append(level)
    return by_id, driver_levels


def _effective_level(finding: dict, by_id: dict[str, object], driver_levels: list[object]) -> str:
    if "level" in finding:
        level = finding["level"]
    else:
        rule_id, index = finding.get("ruleId"), finding.get("ruleIndex")
        if isinstance(rule_id, str) and rule_id in by_id:
            level = by_id[rule_id]
        elif type(index) is int and 0 <= index < len(driver_levels):
            level = driver_levels[index]
        else:
            level = "warning"
    if not isinstance(level, str) or level not in _LEVELS:
        raise AdapterError("invalid SARIF result or rule level")
    return level


def _summarize(report: dict, snapshot: str) -> tuple[dict, list[str]]:
    if report.get("version") != "2.1.0":
        raise AdapterError("expected SARIF version 2.1.0")
    runs = _objects(report.get("runs"), "runs")
    if not runs:
        raise AdapterError("SARIF report must contain at least one run")
    tools, revisions = set(), []
    levels: Counter[str] = Counter()
    suppressed = unaccepted = missing_revision_runs = 0
    invocation_failed = False
    for run in runs:
        tool = run.get("tool", {})
        driver = tool.get("driver", {}) if isinstance(tool, dict) else None
        if not isinstance(driver, dict):
            raise AdapterError("SARIF tool.driver must be an object")
        name = driver.get("name", "")
        if not isinstance(name, str):
            raise AdapterError("SARIF tool.driver.name must be a string")
        if name:
            tools.add(name)
        run_revs = []
        for entry in _objects(run.get("versionControlProvenance", []), "versionControlProvenance"):
            revision = entry.get("revisionId")
            if revision is not None and not isinstance(revision, str):
                raise AdapterError("SARIF revisionId must be a string")
            if revision:
                run_revs.append(revision)
        if not run_revs:
            missing_revision_runs += 1
        revisions.extend(run_revs)
        by_id, driver_levels = _rule_levels(tool, driver)
        invocations = _objects(run.get("invocations", []), "invocations")
        invocation_failed |= any(inv.get("executionSuccessful") is False for inv in invocations)
        for finding in _objects(run.get("results", []), "results"):
            level = _effective_level(finding, by_id, driver_levels)
            suppressions = _objects(finding.get("suppressions", []), "suppressions")
            accepted = False
            for suppression in suppressions:
                status = suppression.get("status", "accepted")
                if not isinstance(status, str) or status not in _SUPPRESSION_STATUSES:
                    raise AdapterError("invalid SARIF suppression status")
                accepted |= status == "accepted"
            if accepted:
                suppressed += 1
                continue
            if suppressions:
                unaccepted += 1
            levels[level] += 1

    limitations = []
    expected_hex = snapshot.rsplit(":", 1)[-1].lower() if snapshot.startswith("git:") else snapshot
    mismatch = next((rev for rev in revisions if rev != snapshot and not (
        re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", rev) and rev.lower() == expected_hex
    )), None)
    if missing_revision_runs:
        limitations.append("sarif_revision_missing")
    if mismatch is not None:
        limitations.append(f"sarif_revision_mismatch: {mismatch} != {snapshot}")
    if suppressed:
        limitations.append(f"sarif_suppressed: {suppressed}")
    if unaccepted:
        limitations.append(f"sarif_unaccepted_suppression: {unaccepted}")
    if invocation_failed:
        limitations.append("sarif_invocation_failed")
    stale = not revisions or missing_revision_runs > 0 or mismatch is not None
    return {
        "tool": ",".join(sorted(tools)) or "unknown",
        "revision_id": mismatch if mismatch is not None else (None if missing_revision_runs else revisions[0]),
        "errors": levels["error"], "warnings": levels["warning"], "notes": levels["note"] + levels["none"],
        "runs_checked": len(runs),
        "outcome": "stale_revision" if stale else "fail" if levels["error"] or invocation_failed else "pass",
    }, limitations


def ingest_sarif(
    sarif_path: Path, *, subject_id: str, snapshot: str, domain: str, environment: str, quantifier: str,
    issuer: str, origins: list[str], policy_digest: str, observed_at: str, obligation: str = "security_scan",
    valid_until: str | None = None, execution_digest: str | None = None, build_profile: str | None = None,
    build_digest: str | None = None, artifact_files: Mapping[str, Path] | None = None,
    signature_path: Path | None = None, principal: str | None = None, runner_attested: bool = False,
    trust: TrustPolicy | None = None, disabled: Iterable[str] | None = None, sigs_dir: Path | None = None,
) -> dict:
    require_adapter_enabled("sarif", disabled)
    raw = _read_regular_bytes(sarif_path)
    result, limitations = _summarize(_json_object(raw, "SARIF report"), snapshot)
    artifacts_dir = _native_base_dir(sarif_path, *(artifact_files or {}).values())
    result_extras, native, paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, artifact_files, base_dir=artifacts_dir,
    )
    native.append({"role": "sarif", "media_type": "application/sarif+json", "digest": sha256_bytes(raw)})
    paths["sarif"] = _native_path(sarif_path, artifacts_dir)
    native_digests = {item["role"]: item["digest"] for item in native}
    if execution_digest is None:
        execution_digest = sha256_bytes(jcs_bytes({"snapshot": snapshot, "inputs": native_digests, **manifest_extras}))
    body = _evidence_body(
        profile=SARIF_PROFILE, result={"obligation": obligation, **result, **result_extras},
        subject_id=subject_id, snapshot=snapshot, domain=domain, environment=environment, quantifier=quantifier,
        issuer=issuer, origins=origins, policy_digest=policy_digest, execution=execution_digest,
        observed_at=observed_at, valid_until=valid_until, native=native, limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths=paths, artifacts_dir=artifacts_dir, signature_path=signature_path,
        principal=principal, runner_attested=runner_attested, trust=trust, sigs_dir=sigs_dir,
    )
    return {
        "adapter": "sarif", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons, "native_digests": native_digests,
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": execution_digest, "action_authority": "none",
    }
