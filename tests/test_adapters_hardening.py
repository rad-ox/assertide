import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from assertide import adapters
from assertide.adapters import (
    AdapterDisabledError, AdapterError, ingest_countergreen_replay, ingest_drift_gate,
    ingest_gh_actions, ingest_git_ci, ingest_sarif, ingest_shift_audit,
)
from assertide.envelope import validate_envelope
from assertide.epistemic import _build_policy_rejection
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes


HEAD = "a" * 40
PREV = "b" * 40
SNAPSHOT = "git:sha1:" + HEAD
DIGEST = "sha256:" + "c" * 64
OPTIONS = {
    "subject_id": "app", "snapshot": SNAPSHOT, "domain": "demo", "environment": "test",
    "quantifier": "tested_cases", "issuer": "ci:runner", "origins": ["ci:runner"],
    "policy_digest": DIGEST, "observed_at": "2026-01-01T00:00:00Z",
}


class AdapterHardeningTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, name, data):
        path = self.work / name
        path.write_bytes(data)
        return path

    def write_json(self, name, data):
        return self.write(name, json.dumps(data).encode("utf-8"))

    def sarif(self, finding, *, revision=HEAD, driver=None, **run_fields):
        tool = {"driver": {"name": "scanner", **(driver or {})}, **run_fields.pop("tool", {})}
        return self.write_json("report.sarif", {"version": "2.1.0", "runs": [{
            "tool": tool, "versionControlProvenance": [{"revisionId": revision}],
            "results": [finding], **run_fields,
        }]})

    def test_sarif_effective_levels(self):
        error = {"id": "driver-rule", "defaultConfiguration": {"level": "error"}}
        no_level = {"id": "no-level", "defaultConfiguration": {}}
        extension = {"id": "extension-rule", "defaultConfiguration": {"level": "error"}}
        for finding, expected in (
            ({"ruleId": "driver-rule"}, (1, 0, 0, "fail")),
            ({"ruleIndex": 0}, (1, 0, 0, "fail")),
            ({"ruleId": "extension-rule"}, (1, 0, 0, "fail")),
            ({"ruleId": "driver-rule", "level": "note"}, (0, 0, 1, "pass")),
            ({"level": "none"}, (0, 0, 1, "pass")),
            ({"ruleId": "no-level"}, (0, 1, 0, "pass")),
            ({"ruleIndex": -1}, (0, 1, 0, "pass")),
            ({}, (0, 1, 0, "pass")),
        ):
            with self.subTest(finding=finding):
                path = self.sarif(finding, driver={"rules": [error, no_level]},
                                  tool={"extensions": [{"rules": [extension]}]})
                result = ingest_sarif(path, **OPTIONS)["receipts"][0]["body"]["result"]
                self.assertEqual(tuple(result[k] for k in ("errors", "warnings", "notes", "outcome")), expected)
        for level in (None, "fatal", [], 1):
            for finding, driver in (
                ({"level": level, "suppressions": [{}]}, {}),
                ({"ruleIndex": 0}, {"rules": [{"id": "rule", "defaultConfiguration": {"level": level}}]}),
            ):
                with self.subTest(level=level, finding=finding):
                    with self.assertRaisesRegex(AdapterError, "SARIF .*level"):
                        ingest_sarif(self.sarif(finding, driver=driver), **OPTIONS)

    def test_sarif_suppression_status(self):
        for suppressions, outcome, limitation in (
            ([], "fail", None),
            ([{}], "pass", "sarif_suppressed: 1"),
            ([{"status": "accepted"}], "pass", "sarif_suppressed: 1"),
            ([{"status": "rejected"}, {"status": "underReview"}], "fail", "sarif_unaccepted_suppression: 1"),
            ([{"status": "rejected"}, {"status": "accepted"}], "pass", "sarif_suppressed: 1"),
        ):
            with self.subTest(suppressions=suppressions):
                body = ingest_sarif(self.sarif({"level": "error", "suppressions": suppressions}),
                                    **OPTIONS)["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], outcome)
                self.assertEqual(body["limitations"], [limitation] if limitation else [])
        for suppressions in (None, [None], [{}, {"status": None}], [{"status": "ignore"}]):
            with self.subTest(invalid=suppressions):
                with self.assertRaisesRegex(AdapterError, "SARIF suppression"):
                    ingest_sarif(self.sarif({"suppressions": suppressions}), **OPTIONS)

    def test_sarif_invocation_failure_and_stale_precedence(self):
        for revision, invocations, outcome in (
            (HEAD, [], "pass"), (HEAD, [{}], "pass"), (HEAD, [{"executionSuccessful": True}], "pass"),
            (HEAD, [{"executionSuccessful": True}, {"executionSuccessful": False}], "fail"),
            (PREV, [{"executionSuccessful": False}], "stale_revision"),
        ):
            with self.subTest(revision=revision, invocations=invocations):
                body = ingest_sarif(self.sarif({}, revision=revision, invocations=invocations),
                                    **OPTIONS)["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], outcome)
                self.assertEqual("sarif_invocation_failed" in body["limitations"], outcome != "pass")
        for invocations in (None, {}, [False]):
            with self.subTest(invalid=invocations):
                with self.assertRaisesRegex(AdapterError, "SARIF invocations"):
                    ingest_sarif(self.sarif({}, invocations=invocations), **OPTIONS)

    def junit(self, raw):
        return ingest_git_ci(self.write("report.xml", raw), record_case_ids=True,
                             **OPTIONS)["receipts"][0]["body"]

    def test_junit_only_passed_cases_in_census(self):
        for marker in (b'><skipped/></testcase>', b' status="notrun"/>', b' status="disabled"/>',
                       b' result="suppressed"/>', b' result="skipped"/>'):
            with self.subTest(marker=marker):
                body = self.junit(b'<testsuite tests="2" skipped="1">'
                                  b'<testcase name="ok" classname="suite"/><testcase name="mandatory"'
                                  + marker + b'</testsuite>')
                self.assertEqual(body["result"]["case_ids"], ["suite::ok"])
                self.assertEqual(body["result"]["outcome"], "partial")
                policy = {"required_case_ids": {"suite_tests": ["mandatory"]}}
                self.assertEqual(_build_policy_rejection(body, policy, "suite_tests", positive=True),
                                 "missing_required_case_ids")

    def test_junit_pytest_call_and_teardown_failures(self):
        body = self.junit(b'<testsuites tests="2"><testsuite tests="2" failures="1" errors="1">'
                          b'<testcase classname="suite" name="ok"/>'
                          b'<testcase classname="suite" name="both"><failure/></testcase>'
                          b'<testcase classname="suite" name="both"><error/></testcase>'
                          b'</testsuite></testsuites>')
        result = body["result"]
        self.assertEqual((result["collected"], result["passed"], result["failed"], result["outcome"]),
                         (3, 1, 2, "fail"))
        self.assertEqual(result["case_ids"], ["suite::ok"])
        self.assertEqual(body["limitations"].count("junit_duplicate_failed_testcase"), 1)

    def test_junit_other_count_mismatches_still_rejected(self):
        for raw, reason in (
            (b'<testsuite tests="2"/>', "summary-only"),
            (b'<testsuite tests="2"><testcase name="ok"/></testsuite>', "exceeds enumerated"),
            (b'<testsuite tests="1"><testcase name="ok"/><testcase name="ok"/></testsuite>', "inconsistent"),
            (b'<testsuite tests="1"><testcase name="a"><failure/></testcase>'
             b'<testcase name="b"><error/></testcase></testsuite>', "inconsistent"),
            (b'<testsuite tests="1"><testcase name="a"><failure/></testcase>'
             b'<testcase name="a"/></testsuite>', "inconsistent"),
            (b'<testsuites tests="1"><testsuite><testcase name="a"><failure/></testcase></testsuite>'
             b'<testsuite><testcase name="a"><error/></testcase></testsuite></testsuites>', "inconsistent"),
        ):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(AdapterError, reason):
                    self.junit(raw)

    def workflow(self, **fields):
        return self.write_json("run.json", {
            "id": 1, "head_sha": HEAD,
            "jobs": [{"name": "verify", "status": "completed", "conclusion": "success"}], **fields,
        })

    def test_gh_run_status_and_conclusion(self):
        for fields, outcome, limitation in (
            ({}, "pass", None),
            ({"status": "completed", "conclusion": "success"}, "pass", None),
            ({"status": "in_progress"}, "partial", "gh_actions_run_incomplete"),
            ({"status": "queued"}, "partial", "gh_actions_run_incomplete"),
            ({"status": "in_progress", "conclusion": "failure"}, "fail", "gh_actions_run_failed"),
            ({"status": "completed", "conclusion": "failure"}, "fail", "gh_actions_run_failed"),
            ({"conclusion": "neutral"}, "partial", "gh_actions_run_conclusion: neutral"),
            ({"conclusion": "cancelled"}, "partial", "gh_actions_run_conclusion: cancelled"),
            ({"conclusion": "skipped"}, "partial", "gh_actions_run_conclusion: skipped"),
            ({"head_sha": PREV, "conclusion": "failure"}, "stale_revision", "gh_actions_run_failed"),
        ):
            with self.subTest(fields=fields):
                body = ingest_gh_actions(self.workflow(**fields), **OPTIONS)["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], outcome)
                if limitation:
                    self.assertIn(limitation, body["limitations"])
        for field, values, pattern in (
            ("status", (None, "", True, []), "run status must be a non-empty string"),
            ("conclusion", (True, [], 123), "run conclusion must be a string or null"),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(AdapterError, pattern):
                        ingest_gh_actions(self.workflow(**{field: value}), **OPTIONS)

    def test_gh_attempt_is_bound_in_execution_manifest(self):
        for fields, attempt in (({}, {}), ({"attempt": 2}, {"attempt": 2}),
                                ({"run_attempt": 3}, {"attempt": 3})):
            with self.subTest(fields=fields):
                report = ingest_gh_actions(self.workflow(**fields), **OPTIONS)
                manifest = {"snapshot": SNAPSHOT, "inputs": report["native_digests"], **attempt}
                expected = sha256_bytes(jcs_bytes(manifest))
                self.assertEqual(report["execution_manifest_digest"], expected)
                self.assertEqual(report["receipts"][0]["body"]["context"]["execution"], expected)

    def test_gh_release_pinning_and_immutability(self):
        for release, immutable, limitations, outcome in (
            ({"immutable": True, "draft": True, "target_commitish": HEAD}, True, ["release_is_draft"], "pass"),
            ({"isImmutable": True, "isDraft": True, "targetCommitish": HEAD.upper()},
             True, ["release_is_draft"], "pass"),
            ({"isImmutable": False, "targetCommitish": HEAD}, False, ["release_tag_not_immutable"], "pass"),
            ({"targetCommitish": HEAD}, None, ["release_immutability_unknown"], "pass"),
            ({"isImmutable": True, "targetCommitish": "main"}, None, ["release_target_unpinned"], "pass"),
            ({"immutable": True, "target_commitish": None}, None, ["release_target_unpinned"], "pass"),
            ({"immutable": True}, None, ["release_target_unpinned"], "pass"),
            ({"immutable": False}, None, ["release_tag_not_immutable", "release_target_unpinned"], "pass"),
            ({"immutable": True, "target_commitish": PREV}, True, ["release_target_commit_mismatch"], "stale_revision"),
        ):
            with self.subTest(release=release):
                body = ingest_gh_actions(self.workflow(), release_path=self.write_json("release.json", release),
                                         **OPTIONS)["receipts"][0]["body"]
                self.assertIs(body["result"]["release_immutable"], immutable)
                self.assertEqual(body["result"]["outcome"], outcome)
                self.assertCountEqual(body["limitations"], limitations)
                policy = {"require_immutable_release": True}
                self.assertEqual(_build_policy_rejection(body, policy, "ci_workflow", positive=True),
                                 None if immutable is True else "release_tag_not_immutable")
        sha256 = "a" * 64
        report = ingest_gh_actions(self.workflow(head_sha=sha256), release_path=self.write_json(
            "release.json", {"immutable": True, "target_commitish": sha256}),
            **(OPTIONS | {"snapshot": "git:sha256:" + sha256}))
        self.assertIs(report["receipts"][0]["body"]["result"]["release_immutable"], True)
        for field in ("immutable", "isImmutable"):
            with self.subTest(invalid=field):
                with self.assertRaisesRegex(AdapterError, "must be a boolean"):
                    ingest_gh_actions(self.workflow(), release_path=self.write_json(
                        "release.json", {field: None, "targetCommitish": HEAD}), **OPTIONS)

    def test_gh_release_tag_peel_pins_branch_but_does_not_prove_immutability(self):
        for observed, flag, immutable, limitation in (
            (PREV, {"isImmutable": False}, False, "release_tag_not_immutable"),
            (HEAD, {}, None, "release_immutability_unknown"),
        ):
            with self.subTest(observed=observed):
                release = self.write_json("release.json", {
                    "repo": "acme/App", "tag_name": "stable/v1", "targetCommitish": "main", **flag,
                })
                proof = {"repo": "Acme/app", "ref": "refs/tags/stable/v1",
                         "observed_oid": observed, "peeled_commit": HEAD}
                path = self.write_json("tag-proof.json", proof)
                run = self.workflow()
                unpinned = ingest_gh_actions(run, release_path=release, **OPTIONS)
                self.assertIn("release_target_unpinned", unpinned["receipts"][0]["body"]["limitations"])
                report = ingest_gh_actions(run, release_path=release, release_tag_proof_path=path, **OPTIONS)
                body = report["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], "pass")
                self.assertIs(body["result"]["release_immutable"], immutable)
                self.assertEqual(body["limitations"], [limitation])
                self.assertEqual(body["result"]["release_tag_proof"], proof)
                self.assertEqual(report["action_authority"], "none")
                self.assertEqual(report["native_digests"]["gh_release_tag_proof"], sha256_bytes(path.read_bytes()))
                self.assertNotEqual(report["execution_manifest_digest"], unpinned["execution_manifest_digest"])
                self.assertTrue(validate_envelope(body).valid_envelope)
                self.assertFalse(validate_envelope(body | {
                    "native": [item for item in body["native"] if item["role"] != "gh_release_tag_proof"],
                }).valid_envelope)

    def test_gh_release_tag_peel_disagreement_is_stale(self):
        for target, peeled in (("main", PREV), (HEAD, PREV), (PREV, HEAD)):
            with self.subTest(target=target, peeled=peeled):
                release = self.write_json("release.json", {
                    "repo": "acme/app", "tagName": "v1", "targetCommitish": target, "immutable": True,
                })
                path = self.write_json("tag-proof.json", {
                    "repo": "acme/app", "ref": "refs/tags/v1", "observed_oid": peeled, "peeled_commit": peeled,
                })
                report = ingest_gh_actions(self.workflow(), release_path=release, release_tag_proof_path=path, **OPTIONS)
                body = report["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], "stale_revision")
                self.assertEqual(body["limitations"], ["release_target_commit_mismatch"])
                self.assertTrue(validate_envelope(body).valid_envelope)

    def test_gh_release_tag_peel_rejects_missing_or_mismatched_bindings(self):
        proof = {"repo": "acme/app", "ref": "refs/tags/v1", "observed_oid": HEAD, "peeled_commit": HEAD}
        release = {"repo": "acme/app", "tagName": "v1", "targetCommitish": "main"}
        path = self.write_json("tag-proof.json", proof)
        run = self.workflow()
        for fields, error in (
            (None, "requires a release report"), ({"repo": "acme/other"}, "repo does not match"),
            ({"repo": None}, "repo does not match"), ({"tagName": "V1"}, "ref does not match"),
            ({"tagName": None}, "ref does not match"), ({"tag_name": "different"}, "ref does not match"),
        ):
            with self.subTest(fields=fields):
                release_path = self.write_json("release.json", release | fields) if fields is not None else None
                with self.assertRaisesRegex(AdapterError, error):
                    ingest_gh_actions(run, release_path=release_path, release_tag_proof_path=path, **OPTIONS)
        release_path = self.write_json("release.json", release)
        for malformed in (
            {key: value for key, value in proof.items() if key != "peeled_commit"},
            proof | {"observed_oid": "sha256:" + "a" * 64},
            proof | {"peeled_commit": "z" * 40},
            proof | {"ref": "refs/heads/v1"}, proof | {"ref": "refs/tags/../v1"},
            proof | {"repo": "https://github.com/acme/app"},
        ):
            with self.subTest(proof=malformed):
                path = self.write_json("tag-proof.json", malformed)
                with self.assertRaisesRegex(AdapterError, "tag proof requires repo"):
                    ingest_gh_actions(run, release_path=release_path, release_tag_proof_path=path, **OPTIONS)

    def test_countergreen_missing_bindings_are_in_receipt(self):
        attr_ev = {"expect_failure": None, "base_matches_property": None,
                   "head_failed_test_ids": [], "base_failed_test_ids": []}
        for revs, pin, missing in (
            ({"base": PREV}, DIGEST[7:], "missing_replay_head_binding"),
            ({"base": PREV, "head": HEAD}, None, "missing_native_policy_pin"),
        ):
            with self.subTest(missing=missing):
                record = self.write_json("record.json", {
                    "schema": "countergreen.record/1", "record_kind": "witness_replay",
                    "owner_decision": None, "revs": revs,
                })
                receipt = self.write_json("receipt.json", {
                    "schema": "countergreen.receipt/2", "rules_version": "2", "owner_decision": None,
                    "record_sha256": sha256_bytes(record.read_bytes())[7:], "policy_sha256": pin,
                    "replay_status": "candidate_assert_fails", "semantic_status": "gap_witness",
                    "attribution_evidence": attr_ev, "completion_state": "completed",
                })
                report = ingest_countergreen_replay(record, receipt, **OPTIONS)
                carrier, = report["receipts"]
                self.assertEqual(report["classification"], "advisory")
                self.assertIn(missing, report["reasons"])
                self.assertIn(missing, carrier["body"]["limitations"])
                self.assertEqual(carrier["id"], evidence_id(carrier["body"]))
        bad_kind = self.write_json("bad-kind.json", {
            "schema": "countergreen.record/1", "record_kind": "stryker_triage",
            "owner_decision": None, "revs": {"base": PREV, "head": HEAD},
        })
        receipt = self.write_json("receipt-kind.json", {
            "schema": "countergreen.receipt/2", "rules_version": "2", "owner_decision": None,
            "record_sha256": sha256_bytes(bad_kind.read_bytes())[7:], "policy_sha256": DIGEST[7:],
            "replay_status": "candidate_assert_fails", "semantic_status": "gap_witness",
            "attribution_evidence": attr_ev, "completion_state": "completed",
        })
        with self.assertRaisesRegex(AdapterError, "witness_replay"):
            ingest_countergreen_replay(bad_kind, receipt, **OPTIONS)

    def test_countergreen_receipt_v2_rejects_malformed_schema_rules_and_attribution_evidence(self):
        record = self.write_json("record-v2-bad.json", {
            "schema": "countergreen.record/1", "record_kind": "witness_replay",
            "owner_decision": None, "revs": {"base": PREV, "head": HEAD},
        })
        base_v2 = {
            "schema": "countergreen.receipt/2", "rules_version": "2", "owner_decision": None,
            "record_sha256": sha256_bytes(record.read_bytes())[7:], "policy_sha256": DIGEST[7:],
            "replay_status": "candidate_assert_fails", "semantic_status": "defect_witness",
            "attribution": "unknown",
            "attribution_evidence": {
                "expect_failure": "ZERO_BUG", "base_matches_property": False,
                "head_failed_test_ids": ["c1"], "base_failed_test_ids": ["c1"],
            },
            "completion_state": "completed",
        }
        for bad_fields, error in (
            ({"schema": "countergreen.receipt/1"}, "expected countergreen.receipt/2"),
            ({"schema": "countergreen.receipt/3"}, "expected countergreen.receipt/2"),
            ({"rules_version": "1"}, "requires rules_version '2'"),
            ({"rules_version": None}, "requires rules_version '2'"),
            ({"attribution_evidence": None}, "requires valid attribution_evidence"),
            ({"attribution_evidence": {"expect_failure": None}}, "requires valid attribution_evidence"),
            ({"attribution_evidence": {**base_v2["attribution_evidence"], "base_matches_property": 0}},
             "requires valid attribution_evidence"),
            ({"attribution_evidence": {**base_v2["attribution_evidence"], "head_failed_test_ids": [1]}},
             "requires valid attribution_evidence"),
            ({"owner_decision": "approved"}, "owner_decision_not_null"),
        ):
            with self.subTest(bad_fields=bad_fields):
                path = self.write_json("receipt-v2-bad.json", base_v2 | bad_fields)
                with self.assertRaisesRegex(AdapterError, error):
                    ingest_countergreen_replay(record, path, **OPTIONS)

    def drift_verdict(self, *cases):
        return self.write_json("verdict.json", {
            "contract": "example", "digest": "dr2b:" + DIGEST, "ok": True,
            "results": [{"case": case, "state": "verified"} for case in cases],
        })

    def test_drift_jsonl_preserves_bare_envelopes_without_attestation(self):
        body = ingest_drift_gate(self.drift_verdict("only"), **OPTIONS)["receipts"][0]["body"]
        bodies = [body, body | {"origins": []}]
        path = self.write("evidence.jsonl", b"\n" + jcs_bytes(body) + b"\r\n \t\n" + jcs_bytes(bodies[1]))
        report = adapters.ingest_drift_evidence_jsonl(path)
        self.assertIn("ingest_drift_evidence_jsonl", adapters.__all__)
        self.assertEqual((report["adapter"], report["mode"], report["classification"], report["action_authority"]),
                         ("drift_evidence", "shadow_read_only", "advisory", "none"))
        self.assertCountEqual(report["reasons"], ["unsigned_advisory", "empty_origins", "native_artifacts_unbound"])
        self.assertEqual(report["receipts"], [{
            "id": evidence_id(item), "body": item, "artifact_paths": {}, "principal": None,
            "signature_b64": None, "runner_attested": False,
        } for item in bodies])
        self.assertEqual(report["signing_payloads"], {evidence_id(item): "evidence/1:" + evidence_id(item)
                                                      for item in bodies})
        with self.assertRaisesRegex(AdapterDisabledError, "adapter_disabled: drift"):
            adapters.ingest_drift_evidence_jsonl(path, disabled=["drift"])
        no_native = body | {"profile": "example.audit@1", "native": []}
        report = adapters.ingest_drift_evidence_jsonl(self.write("evidence.jsonl", jcs_bytes(no_native)))
        self.assertEqual(report["classification"], "advisory")
        self.assertEqual(report["reasons"], ["unsigned_advisory"])

    def test_drift_jsonl_quarantines_entire_batch_with_line_diagnostic(self):
        body = ingest_drift_gate(self.drift_verdict("only"), **OPTIONS)["receipts"][0]["body"]
        for invalid, reason in (
            (b"{", "invalid JSON"), (b'{"a":1,"a":2}', "duplicate JSON key"),
            (b"null", "exactly the evidence/1 fields"),
            (jcs_bytes({"body": body}), "exactly the evidence/1 fields"),
            (jcs_bytes(body | {"unexpected": "field"}), "exactly the evidence/1 fields"),
        ):
            with self.subTest(reason=reason, invalid=invalid[:40]):
                path = self.write("evidence.jsonl", jcs_bytes(body) + b"\n\n" + invalid + b"\n")
                report = adapters.ingest_drift_evidence_jsonl(path)
                self.assertEqual(report["classification"], "quarantined")
                self.assertEqual(report["receipts"], [])
                self.assertEqual(report["signing_payloads"], {})
                self.assertRegex(report["reasons"][0], f"line 3: .*{reason}")

    def test_drift_multiple_case_error_names_actual_flag(self):
        with self.assertRaisesRegex(AdapterError, r"--contract/--case-name"):
            ingest_drift_gate(self.drift_verdict("one", "two"), signature_path=self.work / "unused.sig", **OPTIONS)

    def test_shift_field_specific_errors_and_numeric_boundaries(self):
        audit = {"population": "customers", "epoch": "q1", "metric": "score", "observed_shift": 0}
        for field, values, reason in (
            ("population", ("", 1, None), "population.*non-empty string"),
            ("epoch", ("", [], None), "epoch.*non-empty string"),
            ("metric", ("", {}, None), "metric.*non-empty string"),
            ("status", ("", [], None), "status.*measured.*inconclusive"),
            ("observed_shift", (-1, True, "1", None, 2**53), "observed_shift.*finite nonnegative"),
            ("covered_share", (-0.1, 1.1, 20, False, "0.5"), r"covered_share.*fraction 0\.\.1.*not a percentage"),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    path = self.write_json("audit.json", audit | {field: value})
                    with self.assertRaisesRegex(AdapterError, reason):
                        ingest_shift_audit(path, **OPTIONS)
        for share in (None, 0, 0.5, 1):
            with self.subTest(covered_share=share):
                path = self.write_json("audit.json", audit | {"covered_share": share, "observed_shift": 0.5,
                                                              "status": "inconclusive"})
                result = ingest_shift_audit(path, **OPTIONS)["receipts"][0]["body"]["result"]
                self.assertEqual(result["covered_share"], share)
                self.assertEqual(result["observed_shift"], 0.5)
        path = self.write_json("audit.json", audit | {"observed_shift": float("inf")})
        with self.assertRaisesRegex(AdapterError, "non-finite JSON number"):
            ingest_shift_audit(path, **OPTIONS)

    def test_artifact_hash_streams_in_bounded_chunks_and_is_used_for_binding(self):
        chunk_size = 256 * 1024
        payload = bytes(range(256)) * 3000
        path = self.write("app.bin", payload)
        with patch.object(adapters.os, "read", wraps=os.read) as read:
            self.assertEqual(adapters._hash_regular_file(path), sha256_bytes(payload))
        self.assertGreaterEqual(read.call_count, 3)
        self.assertTrue(all(call.args[1] == chunk_size for call in read.call_args_list))
        with patch.object(adapters, "_read_regular_bytes", side_effect=AssertionError("must stream")):
            _, native, paths, manifest = adapters.bind_build_artifacts(None, None, {"app": path}, base_dir=self.work)
        self.assertEqual(native[0]["digest"], sha256_bytes(payload))
        self.assertEqual(manifest["artifacts"], {"app": sha256_bytes(payload)})
        self.assertEqual(paths, {"artifact:app": "app.bin"})

    def test_artifact_hash_checks_stat_and_actual_bytes(self):
        path = self.write("big.bin", b"abcd")
        with patch.object(adapters, "MAX_NATIVE_BYTES", 4):
            self.assertEqual(adapters._hash_regular_file(path), sha256_bytes(b"abcd"))
        with patch.object(adapters, "MAX_NATIVE_BYTES", 3):
            with self.assertRaisesRegex(AdapterError, "native_input_too_large"):
                adapters._hash_regular_file(path)
            early_stat = SimpleNamespace(st_mode=path.stat().st_mode, st_size=3)
            with patch.object(adapters.os, "fstat", return_value=early_stat):
                with self.assertRaisesRegex(AdapterError, "native_input_too_large"):
                    adapters._hash_regular_file(path)
        with self.assertRaisesRegex(AdapterError, "not a regular file"):
            adapters._hash_regular_file(self.work)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd,
                         "requires descriptor-relative symlink protection")
    def test_signature_lookup_resolves_only_parent_symlinks(self):
        real = self.work / "real"
        real.mkdir()
        sigs = real / "sigs"
        sigs.mkdir()
        alias = self.work / "alias"
        alias.symlink_to(real, target_is_directory=True)
        for filename in (DIGEST[7:] + ".sig", DIGEST + ".sig"):
            sig = sigs / filename
            sig.write_bytes(b"signature bytes")
            self.assertEqual(adapters._signature_for(DIGEST, alias / "sigs"), b"signature bytes")
            sig.unlink()
        self.assertIsNone(adapters._signature_for(DIGEST, alias / "sigs"))
        final_alias = self.work / "signatures"
        final_alias.symlink_to(sigs, target_is_directory=True)
        with self.assertRaisesRegex(AdapterError, "cannot read signatures"):
            adapters._signature_for(DIGEST, final_alias)
        path = self.write("target", b"must not follow")
        (sigs / (DIGEST[7:] + ".sig")).symlink_to(path)
        with self.assertRaisesRegex(AdapterError, "cannot read signatures"):
            adapters._signature_for(DIGEST, sigs)
        with self.assertRaisesRegex(AdapterError, "cannot read"):
            adapters._hash_regular_file(sigs / (DIGEST[7:] + ".sig"))

    def test_gh_actions_in_progress_run_with_null_conclusion_yields_partial(self):
        in_progress = self.write_json("run-in-progress.json", {
            "databaseId": 4102, "headSha": HEAD, "status": "in_progress", "conclusion": None,
            "jobs": [
                {"name": "build", "status": "completed", "conclusion": "success"},
                {"name": "verify", "status": "in_progress", "conclusion": None},
            ],
        })
        body = ingest_gh_actions(in_progress, **OPTIONS)["receipts"][0]["body"]
        self.assertEqual(body["result"]["outcome"], "partial")
        self.assertEqual(body["result"]["skipped_jobs"], ["verify"])
        self.assertIn("gh_actions_run_incomplete", body["limitations"])

        completed_null = self.write_json("run-completed-null.json", {
            "databaseId": 4103, "headSha": HEAD, "status": "completed", "conclusion": None,
            "jobs": [{"name": "build", "status": "completed", "conclusion": "success"}],
        })
        body_null = ingest_gh_actions(completed_null, **OPTIONS)["receipts"][0]["body"]
        self.assertEqual(body_null["result"]["outcome"], "partial")
        self.assertIn("gh_actions_run_conclusion: null", body_null["limitations"])

        bad_conclusion = self.write_json("run-bad.json", {
            "databaseId": 4104, "headSha": HEAD, "status": "completed", "conclusion": 123,
            "jobs": [{"name": "build", "status": "completed", "conclusion": "success"}],
        })
        with self.assertRaisesRegex(AdapterError, "conclusion must be a string or null"):
            ingest_gh_actions(bad_conclusion, **OPTIONS)

    def test_git_ci_json_case_ids_exceeding_passed_cannot_satisfy_required_case_ids(self):
        partial_json = self.write_json("partial.json", {
            "exit_code": 0, "collected": 2, "passed": 1, "failed": 0, "skipped": 1,
            "case_ids": ["smoke", "security-boundary"],
        })
        body = ingest_git_ci(partial_json, **OPTIONS)["receipts"][0]["body"]
        self.assertNotIn("case_ids", body["result"])
        self.assertIn("case_ids_exceed_passed_tests", body["limitations"])
        policy = {"max_skipped": 1, "required_case_ids": {"suite_tests": ["smoke", "security-boundary"]}}
        self.assertEqual(_build_policy_rejection(body, policy, "suite_tests", positive=True),
                         "missing_required_case_ids")

        failing_json = self.write_json("failing.json", {
            "exit_code": 1, "collected": 2, "passed": 1, "failed": 1,
            "case_ids": ["smoke", "security-boundary"],
        })
        fail_body = ingest_git_ci(failing_json, **OPTIONS)["receipts"][0]["body"]
        self.assertEqual(fail_body["result"]["outcome"], "fail")
        self.assertNotIn("case_ids", fail_body["result"])
        self.assertIn("case_ids_exceed_passed_tests", fail_body["limitations"])
