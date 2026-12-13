"""Ingest a native CI report without executing the reported command."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _native_base_dir, _native_path, _read_regular_bytes,
    bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)

_COUNTS = ("tests", "failures", "errors", "skipped")
_SKIP_STATES = {"notrun", "disabled", "suppressed", "skipped"}


def _junit_counts(suite: ET.Element, case_ids: list[str], limitations: list[str]) -> Counter[str]:
    totals: Counter[str] = Counter()
    failed_cases: set[tuple[str | None, str]] = set()
    for child in suite:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag in {"testsuite", "testsuites"}:
            totals.update(_junit_counts(child, case_ids, limitations))
        elif tag == "testcase":
            totals["tests"] += 1
            classname, name = child.get("classname"), child.get("name")
            failure = child.find("{*}failure") is not None
            error = child.find("{*}error") is not None
            if failure or error:
                totals["failed"] += 1
                totals["failures"] += failure
                totals["errors"] += error
                if name:
                    case = (classname, name)
                    totals["dup_failed_cases"] += case in failed_cases
                    failed_cases.add(case)
            elif (child.find("{*}skipped") is not None
                  or child.get("status", "").lower() in _SKIP_STATES
                  or child.get("result", "").lower() in _SKIP_STATES):
                totals["skipped"] += 1
            elif name:
                case_ids.append(f"{classname}::{name}" if classname else name)
    for key in _COUNTS:
        if (value := suite.get(key)) is None:
            continue
        if not re.fullmatch(r"[0-9]+", value):
            raise AdapterError(f"invalid or inconsistent JUnit {key} count")
        count = int(value)
        if key == "tests" and count > totals[key]:
            if not totals[key]:
                raise AdapterError("summary-only JUnit XML without testcase elements cannot establish execution completeness")
            raise AdapterError("inconsistent JUnit tests attribute exceeds enumerated testcases")
        if (key == "tests" and count < totals[key] and totals["failed"]
                and count == totals[key] - totals["dup_failed_cases"]):
            # Pytest may report call and teardown failures separately but count the test once.
            if "junit_duplicate_failed_testcase" not in limitations:
                limitations.append("junit_duplicate_failed_testcase")
            continue
        if count != totals[key]:
            raise AdapterError(f"invalid or inconsistent JUnit {key} count")
    return totals


def _case_census(case_ids: list[str], limitations: list[str]) -> list[str]:
    unique_case_ids = sorted(set(case_ids))
    if duplicates := len(case_ids) - len(unique_case_ids):
        limitations.append(f"duplicate_case_ids: {duplicates}")
    return unique_case_ids


def _parse_junit(
    raw: bytes, obligation: str, exit_code: int | None = None, *, record_case_ids: bool = False,
) -> tuple[dict, list[str]]:
    # Strip NUL padding for the DTD check so UTF-16 markup is checked as well.
    markup = raw.replace(b"\x00", b"").upper()
    if b"<!DOCTYPE" in markup or b"<!ENTITY" in markup:
        raise AdapterError("JUnit XML must not contain a DTD or entity declaration")
    limitations: list[str] = []
    try:
        root = ET.fromstring(raw)
        if root.tag.rsplit("}", 1)[-1] not in {"testsuite", "testsuites"}:
            raise AdapterError("JUnit XML must contain a testsuite or testsuites root")
        case_ids: list[str] = []
        counts = _junit_counts(root, case_ids, limitations)
    except AdapterError:
        raise
    except (ET.ParseError, LookupError, ValueError, RecursionError) as exc:
        raise AdapterError(f"invalid JUnit XML: {exc}") from exc
    collected, failed, skipped = counts["tests"], counts["failed"], counts["skipped"]
    if skipped:
        limitations.append(f"skipped: {skipped}")
    unique_case_ids = _case_census(case_ids, limitations)
    if exit_code is None:
        exit_code = int(failed > 0)
        limitations.append("exit_code_inferred_from_junit")
    result = {
        "obligation": obligation, "exit_code": exit_code, "collected": collected,
        "passed": collected - failed - skipped, "failed": failed,
        "outcome": _run_outcome(exit_code, collected, failed, skipped),
    }
    if record_case_ids:
        result["case_ids"] = unique_case_ids
    return result, limitations


def _run_outcome(exit_code: int, collected: int, failed: int, skipped: int = 0) -> str:
    if exit_code or failed:
        return "fail"
    if collected == 0:
        return "empty"
    return "partial" if skipped > 0 else "pass"


def _parse_json(raw: bytes, obligation: str | None) -> tuple[str, dict, list[str]]:
    report = _json_object(raw, "CI report")
    result = report.get("result", report)
    if not isinstance(result, dict):
        raise AdapterError("CI result must be a JSON object")
    report_obligation = result.get("obligation")
    if report_obligation is not None and not isinstance(report_obligation, str):
        raise AdapterError("CI result obligation must be a string")
    if obligation is None:
        obligation = report_obligation or "suite_tests"
    elif report_obligation and report_obligation != obligation:
        raise AdapterError("obligation_mismatch: report obligation differs from requested obligation")
    if "collected" in result or "exit_code" in result:
        counts = {key: result.get(key) for key in ("exit_code", "collected", "passed", "failed")}
        skipped = result.get("skipped", 0)
        if (any(type(value) is not int for value in counts.values())
                or type(skipped) is not int or skipped < 0):
            raise AdapterError("CI test run requires integer exit_code and counts")
        if counts["passed"] + counts["failed"] + skipped > counts["collected"]:
            raise AdapterError("CI test counts exceed collected tests")
        exit_code, collected, failed = counts["exit_code"], counts["collected"], counts["failed"]
        inferred_skipped = skipped
        limitations = []
        if exit_code == 0 and failed == 0:
            inferred_skipped = max(skipped, collected - counts["passed"] - failed)
            if inferred_skipped:
                limitations.append("skipped_tests_present")
        if inferred_skipped:
            limitations.append(f"skipped: {inferred_skipped}")
        outcome = result.get("outcome", _run_outcome(exit_code, collected, failed, inferred_skipped))
        if outcome == "pass" and exit_code == 0 and failed == 0 and inferred_skipped:
            outcome = "partial"
        normalized = {"obligation": obligation, **counts, "outcome": outcome}
        if "case_ids" in result:
            case_ids = result["case_ids"]
            if not isinstance(case_ids, list) or not all(isinstance(case, str) and case for case in case_ids):
                raise AdapterError("case_ids must be a list of non-empty strings")
            unique_case_ids = _case_census(case_ids, limitations)
            if len(unique_case_ids) > counts["passed"]:
                limitations.append("case_ids_exceed_passed_tests")
            else:
                normalized["case_ids"] = unique_case_ids
        return "ci.test_run@1", normalized, limitations
    if "cases_verified" in result:
        return "ci.fix_check@1", {
            "obligation": obligation, "outcome": result.get("outcome"), "cases_verified": result["cases_verified"],
        }, []
    if "outcome" in result:
        return "ci.obligation@1", {"obligation": obligation, "outcome": result["outcome"]}, []
    raise AdapterError("unrecognized CI JSON result")


def ingest_git_ci(
    input_path: Path, *, format_kind: str = "auto", subject_id: str, snapshot: str, domain: str,
    environment: str, quantifier: str, issuer: str, origins: list[str], policy_digest: str,
    observed_at: str, obligation: str | None = None, valid_until: str | None = None,
    command: list[str] | None = None, runner: str | None = None, signature_path: Path | None = None,
    principal: str | None = None, runner_attested: bool = False, trust: TrustPolicy | None = None,
    disabled: Iterable[str] | None = None, exit_code: int | None = None, sigs_dir: Path | None = None,
    build_profile: str | None = None, build_digest: str | None = None,
    artifact_files: Mapping[str, Path] | None = None, record_case_ids: bool = False,
) -> dict:
    require_adapter_enabled("git_ci", disabled)
    if exit_code is not None and type(exit_code) is not int:
        raise AdapterError("exit_code must be an integer")
    raw = _read_regular_bytes(input_path)
    raw_digest = sha256_bytes(raw)
    if format_kind == "auto":
        suffix = input_path.suffix.lower()
        prefix = raw.replace(b"\x00", b"")
        prefix = prefix.removeprefix(b"\xef\xbb\xbf").removeprefix(b"\xff\xfe").removeprefix(b"\xfe\xff")
        if suffix == ".xml" or prefix.lstrip().startswith(b"<"):
            format_kind = "junit"
        elif suffix == ".json" or prefix.lstrip().startswith(b"{"):
            format_kind = "json"
    execution_manifest = {
        "command": command or [], "inputs": [snapshot, raw_digest],
        "runner": runner or issuer, "snapshot": snapshot,
    }
    if format_kind in {"junit", "xml", "junit_xml"}:
        result, limitations = _parse_junit(
            raw, "suite_tests" if obligation is None else obligation, exit_code, record_case_ids=record_case_ids,
        )
        profile, media_type = "ci.test_run@1", "application/xml"
        execution_manifest["exit_code"] = result["exit_code"]
    elif format_kind == "json":
        if exit_code is not None:
            raise AdapterError("explicit exit_code is only supported for JUnit XML")
        profile, result, limitations = _parse_json(raw, obligation)
        media_type = "application/json"
    else:
        raise AdapterError(f"unrecognized CI format: {format_kind}")
    artifacts_dir, report_path = input_path.parent, input_path.name
    if artifact_files:
        artifacts_dir = _native_base_dir(input_path, *artifact_files.values())
        report_path = _native_path(input_path, artifacts_dir)
    result_extras, extra_native, extra_paths, manifest_extras = bind_build_artifacts(
        build_profile, build_digest, artifact_files, base_dir=artifacts_dir,
    )
    result.update(result_extras)
    execution_manifest.update(manifest_extras)
    exec_digest = sha256_bytes(jcs_bytes(execution_manifest))
    native = [*extra_native, {"role": "report", "media_type": media_type, "digest": raw_digest}]
    body = _evidence_body(
        profile=profile, result=result, subject_id=subject_id, snapshot=snapshot, domain=domain,
        environment=environment, quantifier=quantifier, issuer=issuer, origins=origins,
        policy_digest=policy_digest, execution=exec_digest, observed_at=observed_at, valid_until=valid_until,
        native=native, limitations=limitations,
    )
    carrier, classification, reasons = build_carrier(
        body, artifact_paths={"report": report_path, **extra_paths}, artifacts_dir=artifacts_dir,
        signature_path=signature_path, principal=principal, runner_attested=runner_attested, trust=trust,
        sigs_dir=sigs_dir,
    )
    return {
        "adapter": "git_ci", "mode": "shadow_read_only", "classification": classification,
        "receipts": [carrier], "reasons": reasons, "native_digests": {item["role"]: item["digest"] for item in native},
        "signing_payloads": signing_payloads_for([carrier]),
        "execution_manifest_digest": exec_digest, "action_authority": "none",
    }
