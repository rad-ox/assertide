"""Ingest a native CI report without executing the reported command."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..envelope import TEST_RUN_V2_PROFILE
from ..jcs import jcs_bytes, sha256_bytes
from ..trust import TrustPolicy
from . import (
    AdapterError, _evidence_body, _json_object, _native_base_dir, _native_path, _read_regular_bytes,
    bind_build_artifacts, build_carrier, require_adapter_enabled, signing_payloads_for,
)

_COUNTS = ("tests", "failures", "errors", "skipped")
_FAIL_STATES = frozenset({"fail", "failed", "failure", "error", "errored", "aborted", "timedout", "timed_out"})
_SKIP_STATES = frozenset({"notrun", "disabled", "suppressed", "skipped", "ignored", "pending", "xfail"})
_PASS_STATES = frozenset({"pass", "passed", "ok", "success", "completed", "run"})
_FLAKY_TAGS = frozenset({"flakyFailure", "flakyError", "rerunFailure", "rerunError"})


def _add_note(limitations: list[str], note: str) -> None:
    if note not in limitations:
        limitations.append(note)


def _junit_counts(
    suite: ET.Element, events: list[tuple[str | None, str | None, str]], limitations: list[str],
) -> Counter[str]:
    totals: Counter[str] = Counter()
    failed_cases: set[tuple[str | None, str]] = set()
    for child in suite:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag in {"testsuite", "testsuites"}:
            totals.update(_junit_counts(child, events, limitations))
        elif tag == "testcase":
            totals["tests"] += 1
            raw_class, raw_name = child.get("classname"), child.get("name")
            classname = raw_class if (raw_class and raw_class.strip()) else None
            name = raw_name if (raw_name and raw_name.strip()) else None
            failure = child.find("{*}failure") is not None
            error = child.find("{*}error") is not None
            status_vals = [v.strip().lower() for v in (child.get("status", ""), child.get("result", ""))
                           if v and v.strip()]
            has_flaky = any(sub.tag.rsplit("}", 1)[-1] in _FLAKY_TAGS for sub in child)
            if failure or error or any(v in _FAIL_STATES for v in status_vals):
                totals["failed"] += 1
                totals["failures"] += failure
                totals["errors"] += error
                outcome = "failed"
                if name:
                    case = (classname, name)
                    totals["dup_failed_cases"] += case in failed_cases
                    failed_cases.add(case)
                else:
                    totals["anonymous"] += 1
                    _add_note(limitations, "junit_anonymous_testcase")
            elif child.find("{*}skipped") is not None or any(v in _SKIP_STATES for v in status_vals):
                totals["skipped"] += 1
                outcome = "skipped"
                if not name:
                    totals["anonymous"] += 1
                    _add_note(limitations, "junit_anonymous_testcase")
            elif any(v not in _PASS_STATES for v in status_vals):
                totals["unknown"] += 1
                outcome = "unknown"
                _add_note(limitations, "junit_unknown_testcase_outcome")
                if not name:
                    totals["anonymous"] += 1
                    _add_note(limitations, "junit_anonymous_testcase")
            elif not name:
                totals["unknown"] += 1
                totals["anonymous"] += 1
                outcome = "unknown"
                _add_note(limitations, "junit_anonymous_testcase")
            elif has_flaky:
                totals["flaky"] += 1
                outcome = "flaky"
                _add_note(limitations, "junit_flaky_retry_present")
            else:
                totals["passed"] += 1
                outcome = "passed"
            events.append((classname, name, outcome))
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
            _add_note(limitations, "junit_duplicate_failed_testcase")
            continue
        if key == "failures" and totals["errors"] == 0 and count == totals["failed"]:
            continue
        if count != totals[key]:
            raise AdapterError(f"invalid or inconsistent JUnit {key} count")
    return totals


def _case_census(case_ids: list[str], limitations: list[str]) -> list[str]:
    unique_case_ids = sorted(set(case_ids))
    if duplicates := len(case_ids) - len(unique_case_ids):
        limitations.append(f"duplicate_case_ids: {duplicates}")
    return unique_case_ids


def _case_label(classname: str | None, name: str) -> str:
    return f"{classname}::{name}" if classname else name


def _analyze_junit_events(
    events: list[tuple[str | None, str | None, str]], limitations: list[str],
) -> tuple[dict[tuple[str | None, str], list[str]], set[str], list[str]]:
    per_case: dict[tuple[str | None, str], list[str]] = defaultdict(list)
    by_label: dict[str, set[tuple[str | None, str]]] = defaultdict(set)
    anon_outcomes: list[str] = []
    for classname, name, outcome in events:
        if name is None:
            anon_outcomes.append(outcome)
            continue
        key = (classname, name)
        per_case[key].append(outcome)
        by_label[_case_label(classname, name)].add(key)
    colliding = {label for label, keys in by_label.items() if len(keys) > 1}
    if colliding:
        _add_note(limitations, "case_id_collision")
    if any(len(set(outcomes)) > 1 for outcomes in per_case.values()):
        _add_note(limitations, "conflicting_case_outcomes")
    return per_case, colliding, anon_outcomes


def _parse_junit(
    raw: bytes, obligation: str, exit_code: int | None = None, *, record_case_ids: bool = False,
    profile_version: int = 1,
) -> tuple[str, dict, list[str]]:
    # Strip NUL padding for the DTD check so UTF-16 markup is checked as well.
    markup = raw.replace(b"\x00", b"").upper()
    if b"<!DOCTYPE" in markup or b"<!ENTITY" in markup:
        raise AdapterError("JUnit XML must not contain a DTD or entity declaration")
    limitations: list[str] = []
    try:
        root = ET.fromstring(raw)
        if root.tag.rsplit("}", 1)[-1] not in {"testsuite", "testsuites"}:
            raise AdapterError("JUnit XML must contain a testsuite or testsuites root")
        events: list[tuple[str | None, str | None, str]] = []
        counts = _junit_counts(root, events, limitations)
    except AdapterError:
        raise
    except (ET.ParseError, LookupError, ValueError, RecursionError) as exc:
        raise AdapterError(f"invalid JUnit XML: {exc}") from exc
    per_case, colliding, anon_outcomes = _analyze_junit_events(events, limitations)
    if exit_code is None:
        exit_code = int(counts["failed"] > 0)
        limitations.append("exit_code_inferred_from_junit")

    if profile_version == 2:
        logical: Counter[str] = Counter()
        collected_ids: set[str] = set()
        passed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        failed_ids: set[str] = set()
        attempts: list[dict] = []
        duplicate_named = 0
        for key in sorted(per_case, key=lambda item: (item[0] is not None, item[0] or "", item[1])):
            classname, name = key
            outcomes = per_case[key]
            if len(outcomes) > 1:
                duplicate_named += len(outcomes) - 1
            for index, outcome in enumerate(outcomes, 1):
                attempts.append({"classname": classname, "name": name, "index": index, "outcome": outcome})
            label = _case_label(classname, name)
            collected_ids.add(label)
            outcome_set = set(outcomes)
            if "failed" in outcome_set:
                logical["failed"] += 1
                if label not in colliding:
                    failed_ids.add(label)
            elif "unknown" in outcome_set:
                logical["unknown"] += 1
                logical["unknown_executed"] += 1
            elif "flaky" in outcome_set or ("passed" in outcome_set and "skipped" in outcome_set):
                logical["flaky"] += 1
            elif outcome_set == {"skipped"}:
                logical["skipped"] += 1
                if label not in colliding:
                    skipped_ids.add(label)
            else:
                logical["passed"] += 1
                if label not in colliding:
                    passed_ids.add(label)
        for anon in anon_outcomes:
            if anon == "failed":
                logical["failed"] += 1
            elif anon == "skipped":
                logical["unknown"] += 1
            else:
                logical["unknown"] += 1
                logical["unknown_executed"] += 1
        if duplicate_named:
            limitations.append(f"duplicate_case_ids: {duplicate_named}")
        passed, failed, skipped = logical["passed"], logical["failed"], logical["skipped"]
        flaky, unknown = logical["flaky"], logical["unknown"]
        collected = passed + failed + skipped + flaky + unknown
        executed = passed + failed + flaky + logical["unknown_executed"]
        if skipped:
            limitations.append(f"skipped: {skipped}")
        result = {
            "obligation": obligation, "exit_code": exit_code, "collected": collected,
            "executed": executed, "passed": passed, "failed": failed,
            "skipped": skipped, "flaky": flaky, "unknown": unknown,
            "outcome": _run_outcome(exit_code, collected, failed, skipped, flaky, unknown),
            "collected_case_ids": sorted(collected_ids), "passed_case_ids": sorted(passed_ids),
            "skipped_case_ids": sorted(skipped_ids), "failed_case_ids": sorted(failed_ids),
            "attempts": attempts,
        }
        return TEST_RUN_V2_PROFILE, result, limitations

    collected, failed, skipped = counts["tests"], counts["failed"], counts["skipped"]
    passed, flaky, unknown = counts["passed"], counts["flaky"], counts["unknown"]
    if skipped:
        limitations.append(f"skipped: {skipped}")
    clean_passed_ids: list[str] = []
    for (classname, name), outcomes in per_case.items():
        label = _case_label(classname, name)
        if set(outcomes) == {"passed"} and label not in colliding:
            clean_passed_ids.extend([label] * len(outcomes))
    unique_case_ids = _case_census(clean_passed_ids, limitations)
    result = {
        "obligation": obligation, "exit_code": exit_code, "collected": collected,
        "passed": passed, "failed": failed,
        "outcome": _run_outcome(exit_code, collected, failed, skipped, flaky, unknown),
    }
    if record_case_ids:
        result["case_ids"] = unique_case_ids
    return "ci.test_run@1", result, limitations


def _run_outcome(
    exit_code: int, collected: int, failed: int, skipped: int = 0, flaky: int = 0, unknown: int = 0,
) -> str:
    if exit_code or failed:
        return "fail"
    if collected == 0:
        return "empty"
    return "partial" if (skipped > 0 or flaky > 0 or unknown > 0) else "pass"


def _parse_json_v2(result: dict, obligation: str) -> tuple[str, dict, list[str]]:
    limitations: list[str] = []
    raw_attempts = result.get("attempts")
    if not isinstance(raw_attempts, list):
        raise AdapterError("ci.test_run@2 JSON report requires an attempts list")
    events: list[tuple[str | None, str | None, str]] = []
    valid_outcomes = {"passed", "failed", "skipped", "flaky", "unknown"}
    for item in raw_attempts:
        if not isinstance(item, dict):
            raise AdapterError("ci.test_run@2 attempts must be JSON objects")
        raw_class, raw_name, outcome = item.get("classname"), item.get("name"), item.get("outcome")
        if raw_class is not None and not isinstance(raw_class, str):
            raise AdapterError("ci.test_run@2 attempt classname must be a string or null")
        if raw_name is not None and not isinstance(raw_name, str):
            raise AdapterError("ci.test_run@2 attempt name must be a string or null")
        if not isinstance(outcome, str) or outcome not in valid_outcomes:
            raise AdapterError("ci.test_run@2 attempt outcome must be passed, failed, skipped, flaky, or unknown")
        classname = raw_class if (raw_class and raw_class.strip()) else None
        name = raw_name if (raw_name and raw_name.strip()) else None
        if name is None:
            _add_note(limitations, "junit_anonymous_testcase")
        events.append((classname, name, outcome))
    per_case, colliding, anon_outcomes = _analyze_junit_events(events, limitations)
    logical: Counter[str] = Counter()
    collected_ids, passed_ids, skipped_ids, failed_ids = set(), set(), set(), set()
    attempts: list[dict] = []
    for key in sorted(per_case, key=lambda item: (item[0] is not None, item[0] or "", item[1])):
        classname, name = key
        outcomes = per_case[key]
        for index, outcome in enumerate(outcomes, 1):
            attempts.append({"classname": classname, "name": name, "index": index, "outcome": outcome})
        label = _case_label(classname, name)
        collected_ids.add(label)
        outcome_set = set(outcomes)
        if "failed" in outcome_set:
            logical["failed"] += 1
            if label not in colliding:
                failed_ids.add(label)
        elif "unknown" in outcome_set:
            logical["unknown"] += 1
            logical["unknown_executed"] += 1
        elif "flaky" in outcome_set or ("passed" in outcome_set and "skipped" in outcome_set):
            logical["flaky"] += 1
        elif outcome_set == {"skipped"}:
            logical["skipped"] += 1
            if label not in colliding:
                skipped_ids.add(label)
        else:
            logical["passed"] += 1
            if label not in colliding:
                passed_ids.add(label)
    for anon in anon_outcomes:
        if anon == "failed":
            logical["failed"] += 1
        elif anon == "skipped":
            logical["unknown"] += 1
        else:
            logical["unknown"] += 1
            logical["unknown_executed"] += 1
    exit_code = result.get("exit_code", int(logical["failed"] > 0))
    if type(exit_code) is not int:
        raise AdapterError("CI test run requires integer exit_code")
    passed, failed, skipped = logical["passed"], logical["failed"], logical["skipped"]
    flaky, unknown = logical["flaky"], logical["unknown"]
    collected = passed + failed + skipped + flaky + unknown
    executed = passed + failed + flaky + logical["unknown_executed"]
    if skipped:
        limitations.append(f"skipped: {skipped}")
    normalized = {
        "obligation": obligation, "exit_code": exit_code, "collected": collected,
        "executed": executed, "passed": passed, "failed": failed,
        "skipped": skipped, "flaky": flaky, "unknown": unknown,
        "outcome": _run_outcome(exit_code, collected, failed, skipped, flaky, unknown),
        "collected_case_ids": sorted(collected_ids), "passed_case_ids": sorted(passed_ids),
        "skipped_case_ids": sorted(skipped_ids), "failed_case_ids": sorted(failed_ids),
        "attempts": attempts,
    }
    if (plan_digest := result.get("plan_digest")) is not None:
        normalized["plan_digest"] = plan_digest
    return TEST_RUN_V2_PROFILE, normalized, limitations


def _parse_json(raw: bytes, obligation: str | None, *, profile_version: int = 1) -> tuple[str, dict, list[str]]:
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
    if profile_version == 2:
        return _parse_json_v2(result, obligation)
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
    profile_version: int = 1, plan_digest: str | None = None,
    execution_identity: Mapping[str, object] | None = None, oracle_id: str | None = None,
) -> dict:
    require_adapter_enabled("git_ci", disabled)
    if profile_version not in (1, 2):
        raise AdapterError("profile_version must be 1 or 2")
    if profile_version != 2 and (plan_digest is not None or execution_identity is not None or oracle_id is not None):
        raise AdapterError("plan_digest, execution_identity, and oracle_id require --profile-version 2")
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
        profile, result, limitations = _parse_junit(
            raw, "suite_tests" if obligation is None else obligation, exit_code,
            record_case_ids=record_case_ids, profile_version=profile_version,
        )
        media_type = "application/xml"
        execution_manifest["exit_code"] = result["exit_code"]
    elif format_kind == "json":
        if exit_code is not None:
            raise AdapterError("explicit exit_code is only supported for JUnit XML")
        profile, result, limitations = _parse_json(raw, obligation, profile_version=profile_version)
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
    if profile == TEST_RUN_V2_PROFILE:
        if plan_digest is not None:
            result["plan_digest"] = plan_digest
            execution_manifest["plan_digest"] = plan_digest
        if execution_identity is not None:
            result["execution_identity"] = dict(execution_identity)
            execution_manifest["execution_identity"] = dict(execution_identity)
        if oracle_id is not None:
            result["oracle_id"] = oracle_id
            execution_manifest["oracle_id"] = oracle_id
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
