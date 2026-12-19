"""Standalone profiles and optional envelope parity with DRIFT main."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import (
    ReverseIndex, admit_dossier, check_verdict_certificate, evidence_id, jcs_bytes, judge_dossier,
    load_strict_json, load_trust_policy, parse_sshsig_header, sha256_bytes, validate_envelope,
)

HEAD = "git:sha1:1111111111111111111111111111111111111111"
BASE = "git:sha1:2222222222222222222222222222222222222222"
NOW = "2026-12-08T12:00:00Z"
OBS = "2026-11-01T00:00:00Z"
UNTIL = "2027-01-01T00:00:00Z"
BEHAVIOR = "dr2b:sha256:08bf2418cca97fefbdf7f0d29719b005a6117989d84358de68bc57570ffbae36"
ASSURANCE = "dr2a:sha256:9b2d53abee432c914a126f5f79a306160b6dd2eebfa9d46e7691f4f29790f0eb"
REQUIREMENT = "dr2r:sha256:f8dcb7a13bf4991a7d7969ea1c8add149e79b13ae91c0e6c13994da38eb3636a"
EXEC = "dr2x:sha256:a402c4336ebfd78227dea06341f394c60ab50d13d841cedf38df329afe4a304e"
PLAIN_EXEC = EXEC.removeprefix("dr2x:")
PROD_POLICY = "sha256:823412d1eacb67956220e532959f0104603057c88704863ca38e7cd188fda812"
VERDICT_BYTES = b'{"ok":true}\n'
VERDICT_DIGEST = sha256_bytes(VERDICT_BYTES)
RECORD_BYTES = b'{"schema":"countergreen.record/1"}\n'
RECORD_DIGEST = sha256_bytes(RECORD_BYTES)
RECEIPT_BYTES = b'{"schema":"countergreen.receipt/2"}\n'
RECEIPT_DIGEST = sha256_bytes(RECEIPT_BYTES)
SUITE_BYTES = b'{"passed":4}\n'
SUITE_DIGEST = sha256_bytes(SUITE_BYTES)
CHALLENGE = "drift.challenge@1"
TOMBSTONE = "drift.tombstone@1"
CHALLENGE_OBLIGATION = f"drift.challenge:{BEHAVIOR}"
TOMBSTONE_OBLIGATION = "drift.tombstone:ci"
CHALLENGE_LIMIT = "drift.challenge establishes only fixed artifact in challenge context, not global absence of regressions"
TOMBSTONE_LIMIT = "drift.tombstone checks temporal rollout constraints only, without rollback enforcement or release authority"


def _resolve_drift_vectors() -> Path | None:
    candidates: list[Path] = []
    if env := os.environ.get("DRIFT_REPO"):
        base = Path(env)
        candidates.extend((base / "drift" / "conformance", base / "conformance"))
    candidates.append(ROOT.parent / "drift" / "drift" / "conformance")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


DOMAIN_ARTIFACTS = {
    role: jcs_bytes({"fixture": role}) for role in ("challenge", "commit", "ledger", "inventory", "list", "verdict")
}


def _scope(quantifier: str = "tested_cases") -> dict:
    return {
        "id": "checkout.total",
        "snapshot": HEAD,
        "scope": {"domain": "checkout", "environment": "ci", "quantifier": quantifier},
    }


def _policy(predicate: str, obligations: list[str], *, allow_inclusion: bool = False) -> dict:
    return {
        "policy_id": f"interop-{predicate}",
        "predicate": predicate,
        "required_obligations": obligations,
        "min_independent_origins": 1,
        "allow_scope_inclusion": allow_inclusion,
        "required_status": "established",
    }


def _trust(policy_bytes: bytes) -> dict:
    profiles = ["drift.gate@1", "ci.test_run@1", "countergreen.replay@1", CHALLENGE, TOMBSTONE]
    return {
        "schema": "assertide.trust/1",
        "trust_root_id": "interop-root",
        "allowed_algorithms": ["ssh-ed25519"],
        "trusted_origins": ["ci:runner-1", "ci:runner-2"],
        "pinned_policy_digest": sha256_bytes(policy_bytes),
        "issuers": {
            "drift.gate": {
                "principals": ["drift@example.invalid"],
                "public_keys": [],
                "allowed_profiles": profiles,
                "runner_attested_profiles": profiles,
            }
        },
    }


def _carrier(body: dict, paths: dict[str, str]) -> dict:
    return {
        "id": evidence_id(body),
        "body": body,
        "artifact_paths": paths,
        "runner_attested": True,
    }


def _drift_gate_receipt(result_override: dict | None = None, *, quantifier: str = "tested_cases") -> dict:
    result = {
        "gate": "green",
        "proof": "verified",
        "behavior": BEHAVIOR,
        "assurance": ASSURANCE,
        "requirement": BEHAVIOR,  # DRIFT contract-level requirement (dr2b:sha256:...)
    }
    if result_override:
        result.update(result_override)
    body = {
        "schema": "evidence/1",
        "profile": "drift.gate@1",
        "issuer": "drift.gate",
        "subject": _scope(quantifier),
        "context": {"policy": PROD_POLICY, "execution": EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-1"],
        "deps": [],
        "native": [{"role": "verdict", "media_type": "application/json", "digest": VERDICT_DIGEST}],
        "result": result,
        "assumptions": ["Synthetic DRIFT evidence/1 interop scenario."],
        "limitations": ["Scope is limited to tested cases."],
    }
    return _carrier(body, {"verdict": "verdict.json"})


def _ci_suite_receipt() -> dict:
    body = {
        "schema": "evidence/1",
        "profile": "ci.test_run@1",
        "issuer": "drift.gate",
        "subject": _scope(),
        "context": {"policy": PROD_POLICY, "execution": EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-1"],
        "deps": [],
        "native": [{"role": "report", "media_type": "application/json", "digest": SUITE_DIGEST}],
        "result": {
            "obligation": "suite_tests",
            "exit_code": 0,
            "collected": 4,
            "passed": 4,
            "failed": 0,
            "outcome": "pass",
        },
        "assumptions": [],
        "limitations": [],
    }
    return _carrier(body, {"report": "suite.json"})


def _drift_cg_receipt(result_override: dict | None = None, *, execution: str | None = PLAIN_EXEC) -> dict:
    result = {
        "base": BASE,
        "completion_state": "completed",
        "replay_status": "variant_survives",
        "semantic_status": "gap_witness",
    }
    if result_override:
        result.update(result_override)
    body = {
        "schema": "evidence/1",
        "profile": "countergreen.replay@1",
        "issuer": "drift.gate",
        "subject": _scope(),
        "context": {"policy": PROD_POLICY, "execution": execution},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-2"],
        "deps": [],
        "native": [
            {"role": "receipt", "media_type": "application/json", "digest": RECEIPT_DIGEST},
            {"role": "record", "media_type": "application/json", "digest": RECORD_DIGEST},
        ],
        "result": result,
        "assumptions": [],
        "limitations": ["gap_witness does not prove a defect on HEAD"],
    }
    return _carrier(body, {"receipt": "cg-receipt.json", "record": "cg-record.json"})


def _domain_receipt(profile: str, result_override: dict | None = None, *,
                    execution: str | None = PLAIN_EXEC, origins: list[str] | None = None) -> dict:
    if profile == CHALLENGE:
        roles = ("challenge", "commit", "ledger")
        result = {
            "behavior": BEHAVIOR, "commit_id": sha256_bytes(b"commit"), "reveal_id": sha256_bytes(b"reveal"),
            "generator_digest": sha256_bytes(b"generator"), "challenge_digest": sha256_bytes(b"challenge"),
            "ledger_head": sha256_bytes(b"ledger"), "beacon_id": "fixture-beacon", "generator_id": "fixture-generator",
            "generator_version": "1", "round": 2, "committed_at_round": 1, "attempts": 1, "failed_attempts": 0,
            "binding_verified": True, "status": "passed",
        }
    else:
        roles = ("inventory", "list", "verdict")
        result = {
            "authority_external": True, "rollback_protected": True, "checked_at": OBS,
            "observed_window_start": "2026-10-31T23:00:00Z", "observed_window_end": OBS,
            "constraints_checked": 1, "inventory_epoch": 1, "list_epoch": 2, "min_list_epoch": 2,
            "must_cease_by_violations": 0, "must_not_reappear_violations": 0,
            "environment": "ci", "list_head": sha256_bytes(b"list"), "target_snapshot": HEAD, "status": "compliant",
        }
    body = {
        "schema": "evidence/1", "profile": profile, "issuer": "drift.gate", "subject": _scope("bounded"),
        "context": {"policy": PROD_POLICY, "execution": execution}, "observed_at": OBS, "valid_until": UNTIL,
        "origins": ["ci:runner-1"] if origins is None else origins, "deps": [], "assumptions": [], "limitations": [],
        "native": [{"role": role, "media_type": "application/json", "digest": sha256_bytes(DOMAIN_ARTIFACTS[role])}
                   for role in roles],
        "result": result | (result_override or {}),
    }
    return _carrier(body, {role: f"domain-{role}.json" for role in roles})


class DriftEvidenceInteropTests(unittest.TestCase):
    def _write_artifacts(self, root: Path) -> None:
        (root / "verdict.json").write_bytes(VERDICT_BYTES)
        (root / "cg-record.json").write_bytes(RECORD_BYTES)
        (root / "cg-receipt.json").write_bytes(RECEIPT_BYTES)
        (root / "suite.json").write_bytes(SUITE_BYTES)
        for role, raw in DOMAIN_ARTIFACTS.items():
            (root / f"domain-{role}.json").write_bytes(raw)

    def _judge(self, predicate: str, obligations: list[str], carriers: list[dict],
               *, quantifier: str = "tested_cases", allow_inclusion: bool = False,
               allowed_origins: list[str] | None = None, allow_runner_attested: bool = True):
        claim = {
            "claim_id": f"interop-{predicate}",
            "predicate": predicate,
            "subject": _scope(quantifier),
            "as_of": NOW,
        }
        pol = _policy(predicate, obligations, allow_inclusion=allow_inclusion)
        pol_bytes = jcs_bytes(pol)
        cfg = _trust(pol_bytes)
        if allowed_origins is not None:
            cfg["issuers"]["drift.gate"]["allowed_origins"] = allowed_origins
        trust = load_trust_policy(jcs_bytes(cfg))
        with tempfile.TemporaryDirectory(prefix="assertide-interop-") as tmp:
            root = Path(tmp)
            self._write_artifacts(root)
            dossier = admit_dossier(carriers, trust, artifacts_dir=root, allow_runner_attested=allow_runner_attested)
            res = judge_dossier(dossier, jcs_bytes(claim), pol_bytes, trust, as_of=NOW)
            return res, dossier, pol, trust

    def test_drift_gate_accepts_dr2b_requirement_and_optional_metadata(self):
        rec = _drift_gate_receipt({
            "unverified_surface": ["legacy-case-a"],
            "warnings": ["partial-cache"],
        })
        self.assertTrue(validate_envelope(rec["body"], declared_id=rec["id"]).valid_envelope)
        res, dossier, pol, trust = self._judge("task_completed", [BEHAVIOR], [rec])
        self.assertEqual(res["decision"], "allow")
        self.assertIn("drift.unverified_surface: legacy-case-a", res["verdict"]["limitations"])
        self.assertIn("drift.warnings: partial-cache", res["verdict"]["limitations"])
        self.assertEqual(check_verdict_certificate(res, dossier.bodies, pol, trust, NOW), (True, []))

        # dr2a: in requirement must still be rejected (obligation_mismatch).
        bad = _drift_gate_receipt({"requirement": ASSURANCE})
        self.assertFalse(validate_envelope(bad["body"]).valid_envelope)

    def test_drift_gate_typed_waivers_and_scope_restricted_do_not_escalate(self):
        waived = _drift_gate_receipt({"waivers": ["waiver-123"]})
        self.assertTrue(validate_envelope(waived["body"], declared_id=waived["id"]).valid_envelope)
        res_w, dossier_w, pol_w, trust_w = self._judge("task_completed", [BEHAVIOR], [waived])
        self.assertEqual(res_w["decision"], "defer")
        self.assertIn("waived_obligation_not_proof", res_w["reasons"])
        self.assertIn("drift.waivers: waiver-123", res_w["verdict"]["limitations"])
        # Certificate checker must agree even if someone forged allow.
        forged = res_w | {"decision": "allow"}
        self.assertFalse(check_verdict_certificate(forged, dossier_w.bodies, pol_w, trust_w, NOW)[0])

        restricted = _drift_gate_receipt({"scope_restricted": True}, quantifier="universal")
        res_r, _, _, _ = self._judge("task_completed", [BEHAVIOR], [restricted], quantifier="universal")
        self.assertEqual(res_r["decision"], "defer")
        self.assertIn("drift_scope_restricted", res_r["reasons"])
        self.assertIn("drift.scope_restricted: true", res_r["verdict"]["limitations"])

    def test_drift_countergreen_vocabulary_parity(self):
        ci = _ci_suite_receipt()
        drift_gap = _drift_cg_receipt()
        self.assertTrue(validate_envelope(drift_gap["body"], declared_id=drift_gap["id"]).valid_envelope)

        # A completed gap witness does NOT block tests_passed on HEAD.
        res_t, _, _, _ = self._judge("tests_passed", ["suite_tests"], [ci, drift_gap])
        self.assertEqual(res_t["decision"], "allow")
        self.assertIn("countergreen_gap_witness_noted", res_t["reasons"])

        # A completed gap witness DOES contest task_completed.
        res_task, _, _, _ = self._judge("task_completed", ["suite_tests"], [ci, drift_gap])
        self.assertEqual(res_task["decision"], "defer")
        self.assertEqual(res_task["verdict"]["result"]["status"], "contested")
        self.assertIn("countergreen_gap_witness_conflict", res_task["reasons"])

        # A variant already caught does not block.
        clean = _drift_cg_receipt({"replay_status": "baseline_stable", "semantic_status": "variant_already_caught"})
        res_c, _, _, _ = self._judge("task_completed", ["suite_tests"], [ci, clean])
        self.assertEqual(res_c["decision"], "allow")
        self.assertIn("countergreen_variant_already_caught_noted", res_c["reasons"])

        partial = _drift_cg_receipt({"completion_state": "partial", "replay_status": "inconclusive",
                                     "semantic_status": "inconclusive"})
        res_p, _, _, _ = self._judge("task_completed", ["suite_tests"], [ci, partial])
        self.assertEqual(res_p["decision"], "allow")
        self.assertIn("countergreen_incomplete_ignored", res_p["reasons"])

    def test_countergreen_rejects_provisional_enums(self):
        for field, values in {
            "completion_state": ("complete", "done"),
            "replay_status": ("verified", "gap_witness", "clean_or_no_defect", "baseline_already_red", "partial",
                              "failed", "safely_aborted", "unresolved_policy"),
            "semantic_status": ("confirmed_gap", "no_gap_observed"),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assertFalse(validate_envelope(_drift_cg_receipt({field: value})["body"]).valid_envelope)

    def test_countergreen_missing_execution_cannot_contest(self):
        replay = _drift_cg_receipt(execution=None)
        self.assertTrue(validate_envelope(replay["body"]).valid_envelope)
        res, dossier, _, _ = self._judge("task_completed", ["suite_tests"], [_ci_suite_receipt(), replay])
        self.assertIn(replay["id"], dossier.admissible)
        self.assertEqual(res["decision"], "allow")
        self.assertIn("countergreen_incomplete_ignored", res["reasons"])

    def test_drift_challenge_kernel_votes(self):
        cases = [
            ({}, PLAIN_EXEC, "allow", "requirements_met"),
            *[({"status": status}, PLAIN_EXEC, "defer", "challenge_not_established")
              for status in ("aborted", "beacon_unavailable", "round_future", "round_consumed", "replay_detected",
                             "ledger_fork", "generator_drift", "authority_not_independent", "reveal_invalid",
                             "commit_invalid")],
            ({"binding_verified": False}, PLAIN_EXEC, "defer", "challenge_not_established"),
            ({"failed_attempts": 1}, PLAIN_EXEC, "defer", "challenge_not_established"),
            ({}, None, "defer", "challenge_not_established"),
            ({"status": "failed"}, None, "deny", "obligation_failed"),
        ]
        for changes, execution, decision, reason in cases:
            with self.subTest(changes=changes, execution=execution):
                self._assert_domain_vote(CHALLENGE, CHALLENGE_OBLIGATION, CHALLENGE_LIMIT,
                                         changes, execution, decision, reason)

    def test_drift_tombstone_kernel_votes(self):
        cases = [
            ({}, PLAIN_EXEC, "allow", "requirements_met"),
            *[({"status": status}, PLAIN_EXEC, "defer", "tombstone_not_compliant")
              for status in ("advisory_no_external_authority", "list_epoch_stale", "list_fork_or_tampered",
                             "snapshot_mismatch", "inventory_stale", "inventory_missing", "receipt_reused")],
            *[({key: value}, PLAIN_EXEC, "defer", "tombstone_not_compliant")
              for key, value in (("authority_external", False), ("rollback_protected", False),
                                 ("min_list_epoch", 3), ("environment", "other"), ("target_snapshot", BASE))],
            ({}, None, "defer", "tombstone_not_compliant"),
            *[({key: value}, None, "deny", "obligation_failed")
              for key, value in (("status", "must_not_reappear_violated"), ("status", "must_cease_by_violated"),
                                 ("must_cease_by_violations", 1), ("must_not_reappear_violations", 1))],
        ]
        for changes, execution, decision, reason in cases:
            with self.subTest(changes=changes, execution=execution):
                obligation = f"drift.tombstone:{changes.get('environment', 'ci')}"
                self._assert_domain_vote(TOMBSTONE, obligation, TOMBSTONE_LIMIT, changes, execution, decision, reason)

    def _assert_domain_vote(self, profile, obligation, limitation, changes, execution, decision, reason):
        rec = _domain_receipt(profile, changes, execution=execution)
        res, dossier, pol, trust = self._judge("task_completed", [obligation], [rec], quantifier="bounded")
        self.assertIn(rec["id"], dossier.admissible)
        self.assertEqual(res["decision"], decision)
        self.assertIn(reason, res["reasons"])
        self.assertIn(limitation, res["verdict"]["limitations"])
        self.assertEqual(res["action_authority"], "none")
        rel = {"allow": "supports", "defer": "qualifies", "deny": "contradicts"}[decision]
        self.assertIn({"rel": rel, "ref": rec["id"]}, res["verdict"]["deps"])
        if decision == "allow":
            self.assertEqual(check_verdict_certificate(res, dossier.bodies, pol, trust, NOW), (True, []))
        else:
            # Present the non-supporting receipt as the sole proof in an otherwise valid certificate.
            good = _domain_receipt(profile)
            good_obligation = CHALLENGE_OBLIGATION if profile == CHALLENGE else TOMBSTONE_OBLIGATION
            forged, _, pol, trust = self._judge("task_completed", [good_obligation], [good], quantifier="bounded")
            forged["verdict"]["deps"] = [{"rel": "supports", "ref": rec["id"]}]
            forged["verdict_id"] = evidence_id(forged["verdict"])
            forged["independence_witness"] = [rec["id"]]
            self.assertFalse(check_verdict_certificate(forged, dossier.bodies, pol, trust, NOW)[0])

    def test_domain_votes_do_not_escalate_to_generic_or_universal_claims(self):
        for profile, obligation in ((CHALLENGE, CHALLENGE_OBLIGATION), (TOMBSTONE, TOMBSTONE_OBLIGATION)):
            with self.subTest(profile=profile):
                rec = _domain_receipt(profile)
                res, _, _, _ = self._judge("tests_passed", [obligation], [rec], quantifier="bounded")
                self.assertEqual(res["decision"], "defer")
                self.assertIn("profile_not_allowed_for_obligation", res["reasons"])
                res, _, _, _ = self._judge("task_completed", [obligation], [rec], quantifier="universal",
                                           allow_inclusion=True)
                self.assertEqual(res["decision"], "defer")
                self.assertIn("scope_escalation", res["reasons"])
        other_artifact = f"drift.challenge:dr2b:{sha256_bytes(b'other artifact')}"
        res, _, _, _ = self._judge("task_completed", [other_artifact], [_domain_receipt(CHALLENGE)],
                                   quantifier="bounded")
        self.assertEqual(res["decision"], "defer")
        self.assertEqual(res["open_obligations"], [other_artifact])

    def test_new_profiles_fail_closed_at_admission(self):
        for profile, obligation in ((CHALLENGE, CHALLENGE_OBLIGATION), (TOMBSTONE, TOMBSTONE_OBLIGATION)):
            cases = [
                ([], [], True, "untrusted_origin"),
                (["unknown"], ["unknown"], True, "untrusted_origin"),
                (["ci:runner-1"], [], True, "issuer_origin_unauthorized"),
                (["ci:runner-2"], ["ci:runner-1"], True, "issuer_origin_unauthorized"),
                (["ci:runner-1"], ["ci:runner-1"], False, "unsigned_advisory"),
                (["ci:runner-1"], ["ci:runner-1"], True, None),
            ]
            for origins, allowed, attested, reason in cases:
                with self.subTest(profile=profile, origins=origins, allowed=allowed, attested=attested):
                    rec = _domain_receipt(profile, origins=origins)
                    res, dossier, _, _ = self._judge(
                        "task_completed", [obligation], [rec], quantifier="bounded",
                        allowed_origins=allowed, allow_runner_attested=attested)
                    if reason is None:
                        self.assertEqual(res["decision"], "allow")
                        self.assertIn(rec["id"], dossier.admissible)
                    else:
                        self.assertEqual(res["decision"], "defer")
                        self.assertNotIn(rec["id"], dossier.admissible)
                        self.assertIn(reason, res["receipt_diagnostics"][0]["reasons"])
                        self.assertEqual(res["verdict"]["deps"], [])

    def test_domain_obligation_reverse_index_selectors(self):
        for profile, obligation in ((CHALLENGE, CHALLENGE_OBLIGATION), (TOMBSTONE, TOMBSTONE_OBLIGATION)):
            with self.subTest(profile=profile):
                res, _, _, _ = self._judge("task_completed", [obligation], [], quantifier="bounded")
                index = ReverseIndex([{
                    "kind": "verdict", "id": res["verdict_id"], "verdict": res["verdict"],
                    "policy_digest": res["policy_digest"], "trust_root_id": res["trust_root_id"],
                    "required_obligations": [obligation], "input_refs": [], "key_ids": [],
                }])
                impact = index.impact_for_receipt(_domain_receipt(profile)["body"])
                self.assertIn(f"selector:obligation:checkout.total:checkout:{obligation}", impact.changed)
                self.assertEqual(impact.affected_verdicts, [res["verdict_id"]])

    def test_domain_profiles_require_plain_execution_and_exact_json_roles(self):
        for rec in (_drift_cg_receipt(), _domain_receipt(CHALLENGE), _domain_receipt(TOMBSTONE)):
            original = rec["body"]
            for execution in (None, PLAIN_EXEC, EXEC, "", False, PLAIN_EXEC.upper(), PLAIN_EXEC + "\n"):
                with self.subTest(profile=original["profile"], execution=execution):
                    context = original["context"] | {"execution": execution}
                    self.assertEqual(validate_envelope(original | {"context": context}).valid_envelope,
                                     execution in (None, PLAIN_EXEC))
            self.assertFalse(validate_envelope(original | {"context": {"policy": PROD_POLICY}}).valid_envelope)
            native = original["native"]
            duplicate = sorted(native + [native[0] | {"digest": sha256_bytes(b"second artifact for the role")}],
                               key=lambda item: (item["role"], item["digest"]))
            extra = native + [native[0] | {"role": "z-extra"}]
            for entries in ([], native[1:], duplicate, extra, [native[0] | {"media_type": "text/plain"}, *native[1:]]):
                with self.subTest(profile=original["profile"], entries=entries):
                    self.assertFalse(validate_envelope(original | {"native": entries}).valid_envelope)

    def test_replay_and_tombstone_quantifiers_are_bounded(self):
        for rec in (_drift_cg_receipt(), _domain_receipt(TOMBSTONE)):
            for quantifier in ("single", "tested_cases", "bounded", "statistical", "universal"):
                with self.subTest(profile=rec["body"]["profile"], quantifier=quantifier):
                    body = rec["body"] | {"subject": _scope(quantifier)}
                    self.assertEqual(validate_envelope(body).valid_envelope,
                                     quantifier in {"single", "tested_cases", "bounded"})

    def test_new_results_are_closed_and_typed(self):
        cases = {
            CHALLENGE: {"behavior": PLAIN_EXEC, "commit_id": EXEC, "round": 0, "committed_at_round": -1,
                        "attempts": True, "failed_attempts": 2**53, "binding_verified": 1,
                        "beacon_id": "", "generator_id": None, "status": "unknown"},
            TOMBSTONE: {"authority_external": 1, "rollback_protected": "true", "constraints_checked": 0,
                        "inventory_epoch": 2**53, "list_epoch": 1.0, "min_list_epoch": True,
                        "must_cease_by_violations": -1, "must_not_reappear_violations": False,
                        "checked_at": "2026-02-30T00:00:00Z", "observed_window_start": "",
                        "observed_window_end": "2026-12-01T00:00:00+00:00", "status": "unknown",
                        "environment": "", "target_snapshot": "HEAD", "list_head": None},
        }
        for profile, invalid in cases.items():
            body = _domain_receipt(profile)["body"]
            for key in body["result"]:
                with self.subTest(profile=profile, missing=key):
                    missing = {k: v for k, v in body["result"].items() if k != key}
                    self.assertFalse(validate_envelope(body | {"result": missing}).valid_envelope)
            for key, invalid_value in (invalid | {"unexpected": "value"}).items():
                with self.subTest(profile=profile, key=key, invalid=invalid_value):
                    self.assertFalse(validate_envelope(body | {"result": body["result"] | {key: invalid_value}}).valid_envelope)

    def test_optional_live_drift_evidence_vectors_parity(self):
        path = self._vectors_path("evidence/1")
        vecs = load_strict_json((path / "vectors.json").read_bytes())
        for name, info in vecs["receipts"].items():
            raw = (path / info["fixture"]).read_bytes()
            with self.subTest(fixture=name):
                if name == "duplicate_json_key":
                    with self.assertRaises(ValueError):
                        load_strict_json(raw)
                    continue
                body = load_strict_json(raw)
                self.assertEqual(evidence_id(body), info["id"])
                res = validate_envelope(body, declared_id=info["id"])
                if name == "unknown_profile":
                    self.assertTrue(res.valid_envelope and res.advisory_only)
                elif name in {"invalid_clock", "obligation_mismatch", "snapshot_mismatch",
                              "reserved_profile_claim_verdict", "reserved_profile_evidence_change"}:
                    self.assertFalse(res.valid_envelope)
                else:
                    self.assertTrue(res.valid_envelope, res.errors)
        for sig in vecs["sshsigs"].values():
            hdr = parse_sshsig_header(sig.encode("ascii"))
            self.assertEqual(hdr.namespace, "evidence/1")
            self.assertEqual(hdr.pubkey_algorithm, "ssh-ed25519")

    def _vectors_path(self, relative):
        vectors = _resolve_drift_vectors()
        if vectors is None or not (vectors / relative).is_dir():
            self.skipTest("Sibling DRIFT conformance checkout not present (set DRIFT_REPO=/path/to/drift)")
        return vectors / relative

    def test_optional_live_drift_challenge_receipts(self):
        path = self._vectors_path("challenge")
        manifest = load_strict_json((path / "vectors.json").read_bytes())
        for name, status in (("valid", "passed"), ("aborted", "aborted")):
            with self.subTest(receipt=name):
                body = load_strict_json((path / "fixtures" / f"receipt_{name}.json").read_bytes())
                checked = validate_envelope(body, declared_id=manifest["constants"][f"{name}_receipt_id"])
                self.assertTrue(checked.valid_envelope and checked.known_profile, checked.errors)
                self.assertEqual(body["result"]["behavior"], manifest["constants"]["behavior"])
                self.assertEqual(body["result"]["status"], status)

    def test_optional_live_drift_tombstone_receipts(self):
        path = self._vectors_path("tombstone")
        manifest = load_strict_json((path / "vectors.json").read_bytes())
        cases = {case["id"]: case for case in manifest["cases"]}
        for fixture, case_id in (("compliant", "compliant_rollout"), ("rollback_violated", "rollback_reappearance_caught"),
                                 ("advisory_shared_auth", "no_external_authority_advisory")):
            with self.subTest(receipt=fixture):
                body = load_strict_json((path / f"receipt_{fixture}.json").read_bytes())
                checked = validate_envelope(body)
                self.assertTrue(checked.valid_envelope and checked.known_profile, checked.errors)
                self.assertEqual(body["result"]["status"], cases[case_id]["want_status"])
                self.assertEqual(body["result"]["target_snapshot"], cases[case_id]["target_snapshot"])
        invalid = load_strict_json((path / "receipt_universal_invalid.json").read_bytes())
        self.assertFalse(validate_envelope(invalid).valid_envelope)


if __name__ == "__main__":
    unittest.main()
