"""2C-6 evidence/1 matrix: Free advisory non-promotion, tarebeam.eval@1 reader, and negative cases."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import (
    admit_dossier,
    check_verdict_certificate,
    cli,
    evaluate_tarebeam_claim,
    evidence_id,
    ingest_drift_evidence_jsonl,
    ingest_keelpin_evidence,
    ingest_riskweir_evidence,
    ingest_tarebeam_evidence,
    jcs_bytes,
    judge_dossier,
    load_trust_policy,
    sha256_bytes,
    validate_tarebeam_evidence,
)
from assertide.keelpin import PREDICATE_V2, PROFILE_V2, matrix_obligation
from assertide.trust import find_ssh_keygen, signing_payload
from tests.test_keelpin_evidence_interop import fixture_v2_body

HEAD = "git:sha1:" + "a" * 40
OTHER_HEAD = "git:sha1:" + "b" * 40
NOW = "2026-12-17T12:00:00Z"
OBS = "2026-12-17T11:00:00Z"
UNTIL = "2026-12-24T12:00:00Z"
SKIP_SSH = unittest.skipUnless(find_ssh_keygen(), "OpenSSH ssh-keygen not installed")


def _resolve_tarebeam_repo() -> Path | None:
    candidates = []
    if env := os.environ.get("TAREBEAM_REPO"):
        candidates.append(Path(env))
    candidates.append(ROOT.parent / "tarebeam")
    for candidate in candidates:
        if (candidate / "scripts" / "tarebeam.py").is_file():
            return candidate
    return None


def _tarebeam_envelope(
    *,
    runners=("copilot-cli",),
    models=("claude-sonnet",),
    oracle_mode="executable",
    oracle_provenance="trace_observed",
    disagreement_count=0,
    proves_label_validity=False,
    trace_not_label=True,
    bounded_pairs=True,
    cannot_generalize=True,
    advisory=True,
    owner_decision=None,
    action_authority="none",
) -> dict:
    pairs = [{"runner": r, "model": m} for r in runners for m in models]
    ceiling = (
        "executable_oracle_verified" if oracle_mode == "executable"
        else "judge_dependent_with_disagreements" if (oracle_mode == "judge" and disagreement_count)
        else "judge_dependent_advisory" if oracle_mode == "judge"
        else "mixed_oracle_with_judge_disagreements" if (oracle_mode == "mixed" and disagreement_count)
        else "mixed_oracle_advisory" if oracle_mode == "mixed"
        else "oracle_unverified"
    )
    doc = {
        "schema": "evidence/1",
        "profile": "tarebeam.eval@1",
        "engine_version": "0.5.0",
        "canonicalization": "rfc8785-jcs",
        "advisory": advisory,
        "owner_decision": owner_decision,
        "action_authority": action_authority,
        "source": {
            "receipt_schema": "tarebeam.compare/4",
            "receipt_sha256": "1" * 64,
            "policy_name": "default",
            "policy_sha256": "2" * 64,
            "scope": "three_arm",
            "verdict": "promote_candidate",
            "change_profile": "prompt_edit",
            "exit_code": 0,
        },
        "claim_scope": {
            "runners": list(runners),
            "models": list(models),
            "runner_model_pairs": pairs,
            "coexistence_scope": "isolated",
            "workload_sha256": "3" * 64,
            "stable_skill_payload_sha256": "4" * 64,
            "candidate_skill_payload_sha256": "5" * 64,
            "task_count": 6,
            "negative_case_count": 2,
            "trial_mode": "multi_trial",
            "bounded_to_observed_runners_and_models": bounded_pairs,
            "cannot_generalize_to_untested_runners": cannot_generalize,
        },
        "trace_integrity": {
            "receipt_digest_valid": True,
            "input_digests_valid": True,
            "analysis_replayed": True,
            "experiment_identity_status": "verified",
            "experiment_identity_verified": True,
            "capture_completeness": "complete",
            "provenance_status": "unverified",
            "inputs": [{"role": "base", "sha256": "6" * 64}, {"role": "head", "sha256": "7" * 64}],
            "proves_label_validity": proves_label_validity,
        },
        "label_reliability": {
            "oracle_mode": oracle_mode,
            "oracle_provenance": oracle_provenance,
            "oracle_mode_counts": {
                "executable": 6 if oracle_mode == "executable" else 0,
                "judge": 6 if oracle_mode == "judge" else 0,
                "mixed": 6 if oracle_mode == "mixed" else 0,
                "unlabeled": 0 if oracle_mode else 6,
            },
            "executable_oracle_coverage": {
                "numerator": 6 if oracle_mode == "executable" else 0,
                "denominator": 6,
                "rate": 1.0 if oracle_mode == "executable" else 0.0,
            },
            "judge_disagreements": {
                "observed_runs": 6,
                "disagreement_count": disagreement_count,
                "disagreement_rate": disagreement_count / 6 if disagreement_count is not None else None,
                "witness_ids": ["candidate:t1"] if disagreement_count else [],
            },
            "trace_integrity_does_not_establish_label_reliability": trace_not_label,
            "advisory_claim_ceiling": ceiling,
        },
        "diagnostics": {"warnings": []},
        "claim_limits": [
            "Bounded strictly to observed (runner, model) pairs.",
            "Trace integrity does not establish label reliability.",
        ],
    }
    doc["envelope_sha256"] = hashlib.sha256(jcs_bytes(doc)).hexdigest()
    return doc


def _run_cli(*args) -> tuple[int, str, str]:
    buf = io.BytesIO()
    out = io.TextIOWrapper(buf, encoding="utf-8")
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    out.flush()
    return code, buf.getvalue().decode("utf-8"), err.getvalue()


class TarebeamReaderTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-tb-")))

    def test_valid_executable_and_judge_envelopes_preserve_trace_vs_label_and_runner_model_scope(self):
        exec_doc = _tarebeam_envelope(
            runners=("copilot-cli",), models=("claude-sonnet",), oracle_mode="executable",
        )
        exec_path = self.work / "tb-exec.json"
        exec_path.write_bytes(jcs_bytes(exec_doc))

        valid, parsed, errors = validate_tarebeam_evidence(exec_path.read_bytes())
        self.assertTrue(valid, errors)
        self.assertIsNotNone(parsed)

        # In-scope (runner, model) succeeds as advisory only.
        in_scope = ingest_tarebeam_evidence(
            exec_path, target_runner="copilot-cli", target_model="claude-sonnet", require_executable_oracle=True,
        )
        self.assertEqual(in_scope["classification"], "advisory")
        self.assertTrue(in_scope["advisory"])
        self.assertIsNone(in_scope["owner_decision"])
        self.assertEqual(in_scope["action_authority"], "none")
        self.assertTrue(in_scope["claim_scope"]["in_scope"])
        self.assertFalse(in_scope["trace_integrity"]["proves_label_validity"])
        self.assertTrue(in_scope["label_reliability"]["trace_integrity_does_not_establish_label_reliability"])
        self.assertTrue(in_scope["label_reliability"]["executable_oracle_satisfied"])

        # Out-of-scope untested runner or model is explicitly flagged.
        out_runner = evaluate_tarebeam_claim(parsed, target_runner="codex-cli", target_model="claude-sonnet")
        self.assertFalse(out_runner["claim_scope"]["in_scope"])
        self.assertIn("tarebeam_untested_runner_or_model", out_runner["reasons"])

        out_model = evaluate_tarebeam_claim(parsed, target_runner="copilot-cli", target_model="other-model")
        self.assertFalse(out_model["claim_scope"]["in_scope"])
        self.assertIn("tarebeam_untested_runner_or_model", out_model["reasons"])

        # Judge oracle with replayed trace integrity NEVER satisfies executable oracle requirement!
        judge_doc = _tarebeam_envelope(oracle_mode="judge", disagreement_count=2)
        judge_path = self.work / "tb-judge.json"
        judge_path.write_bytes(jcs_bytes(judge_doc))
        judge_res = ingest_tarebeam_evidence(
            judge_path, target_runner="copilot-cli", target_model="claude-sonnet", require_executable_oracle=True,
        )
        self.assertEqual(judge_res["classification"], "advisory")
        self.assertTrue(judge_res["trace_integrity"]["analysis_replayed"])
        self.assertFalse(judge_res["trace_integrity"]["proves_label_validity"])
        self.assertFalse(judge_res["label_reliability"]["executable_oracle_satisfied"])
        self.assertIn("tarebeam_oracle_not_executable", judge_res["reasons"])
        self.assertIn("tarebeam_judge_disagreements_present", judge_res["reasons"])

    def test_tarebeam_negative_invariants_and_tamper_quarantine(self):
        cases = (
            ("conflated_proves_label", _tarebeam_envelope(proves_label_validity=True), "tarebeam_trace_label_conflation"),
            ("conflated_not_label_flag", _tarebeam_envelope(trace_not_label=False), "tarebeam_trace_label_conflation"),
            ("unbounded_pairs", _tarebeam_envelope(bounded_pairs=False), "tarebeam_scope_unbounded"),
            ("can_generalize", _tarebeam_envelope(cannot_generalize=False), "tarebeam_scope_unbounded"),
            ("non_advisory", _tarebeam_envelope(advisory=False), "tarebeam_authority_violation"),
            ("owner_decision_set", _tarebeam_envelope(owner_decision="approve"), "tarebeam_authority_violation"),
            ("action_authority_set", _tarebeam_envelope(action_authority="promote"), "tarebeam_authority_violation"),
            ("exec_with_judge_disagreements", _tarebeam_envelope(oracle_mode="executable", disagreement_count=1),
             "tarebeam_executable_judge_conflict"),
        )
        for label, doc, expected_reason in cases:
            with self.subTest(case=label):
                path = self.work / f"{label}.json"
                path.write_bytes(jcs_bytes(doc))
                res = ingest_tarebeam_evidence(path)
                self.assertEqual(res["classification"], "quarantined")
                self.assertIn(expected_reason, res["reasons"])

        # Tampered bytes after digest computation -> quarantined.
        tampered = _tarebeam_envelope()
        tampered["source"]["verdict"] = "tampered_verdict"
        t_path = self.work / "tampered.json"
        t_path.write_bytes(jcs_bytes(tampered))
        res_t = ingest_tarebeam_evidence(t_path)
        self.assertEqual(res_t["classification"], "quarantined")
        self.assertIn("tarebeam_digest_mismatch", res_t["reasons"])

    def test_tarebeam_cli_ingest_inspect_and_disable_adapter(self):
        doc = _tarebeam_envelope(runners=("claude-code",), models=("claude-sonnet",))
        path = self.work / "tb-cli.json"
        path.write_bytes(jcs_bytes(doc))

        # ingest returns exit 1 (advisory) unless --allow-advisory is set.
        code, out, err = _run_cli(
            "ingest", "tarebeam-evidence", path, "--runner", "claude-code", "--model", "claude-sonnet", "--json",
        )
        self.assertEqual(code, 1, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["classification"], "advisory")
        self.assertTrue(parsed["claim_scope"]["in_scope"])

        # inspect recognizes tarebeam.eval@1 as advisory (exit 1) without authenticating issuer.
        code, out, err = _run_cli("inspect", path, "--json")
        self.assertEqual(code, 1, err)
        insp = json.loads(out)
        self.assertEqual(insp["kind"], "tarebeam_evidence")
        self.assertEqual(insp["integrity"], "valid")

        # --disable-adapter fails closed with exit 3.
        code, out, err = _run_cli(
            "ingest", "tarebeam-evidence", path, "--disable-adapter", "tarebeam-evidence", "--json",
        )
        self.assertEqual(code, 3, out)
        self.assertIn("adapter_disabled", out)

    def test_optional_live_tarebeam_export_interop(self):
        repo = _resolve_tarebeam_repo()
        if repo is None:
            self.skipTest("Sibling Tarebeam checkout absent (set TAREBEAM_REPO=/path/to/tarebeam)")
        paired = repo / "examples" / "paired-eval"
        no_skill = paired / "no-skill.codex.jsonl"
        stable = paired / "stable.codex.jsonl"
        head = paired / "improvement.codex.jsonl"
        if not all(p.is_file() for p in (no_skill, stable, head)):
            self.skipTest("Sibling Tarebeam paired-eval fixtures unavailable")
        report_path = self.work / "tarebeam-compare.json"
        cmp_proc = subprocess.run(
            [sys.executable, "-B", str(repo / "scripts" / "tarebeam.py"), "compare",
             "--no-skill", str(no_skill), "--base", str(stable), "--head", str(head),
             "--format", "json"],
            cwd=self.work, capture_output=True, timeout=30, check=False,
        )
        self.assertIn(cmp_proc.returncode, (0, 1, 2), cmp_proc.stderr)
        report_path.write_bytes(cmp_proc.stdout)
        out_path = self.work / "exported-tb.json"
        proc = subprocess.run(
            [sys.executable, "-B", str(repo / "scripts" / "tarebeam.py"), "export-evidence",
             "--report", str(report_path),
             "--input", str(no_skill), str(stable), str(head),
             "--oracle-mode", "executable", "--format", "jcs", "--output", str(out_path)],
            cwd=self.work, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = ingest_tarebeam_evidence(out_path, target_runner="untested-runner", target_model="untested-model")
        self.assertEqual(res["classification"], "advisory", res["reasons"])
        self.assertFalse(res["trace_integrity"]["proves_label_validity"])
        self.assertTrue(res["label_reliability"]["trace_integrity_does_not_establish_label_reliability"])
        self.assertFalse(res["claim_scope"]["in_scope"])
        self.assertIn("tarebeam_untested_runner_or_model", res["reasons"])
        # Observed pair from the live export must be in scope.
        obs_pair = res["claim_scope"]["runner_model_pairs"][0]
        res_in = ingest_tarebeam_evidence(
            out_path, target_runner=obs_pair["runner"], target_model=obs_pair["model"],
        )
        self.assertTrue(res_in["claim_scope"]["in_scope"])


class EvidenceV1NegativeMatrixTests(unittest.TestCase):
    """Comprehensive negative matrix for evidence/1 admission, judgment, and certificate verification."""

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-neg-")))
        self.key = self.work / "signer"
        if ssh := find_ssh_keygen():
            subprocess.run([ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True, timeout=30)

    def _pubkey_entry(self) -> dict:
        alg, blob, *_ = self.key.with_suffix(".pub").read_text(encoding="ascii").split()
        return {"key_id": "k1", "algorithm": alg, "key": f"{alg} {blob}"}

    def _sign_body(self, body: dict, artifact_paths: dict[str, str], *, principal: str = "ci@example.invalid") -> dict:
        rid = evidence_id(body)
        sig = subprocess.run(
            [find_ssh_keygen(), "-Y", "sign", "-f", str(self.key), "-n", "evidence/1"],
            input=signing_payload(rid), capture_output=True, check=True, timeout=30,
        ).stdout
        return {
            "id": rid, "body": body, "artifact_paths": artifact_paths,
            "principal": principal, "signature": sig, "runner_attested": False,
        }

    def _make_test_body(
        self,
        *,
        snapshot: str = HEAD,
        env: str = "ci",
        origin: str = "ci:runner-1",
        build_profile: str = "release",
        build_digest: str | None = None,
        passed: int = 4,
        collected: int = 4,
        outcome: str = "pass",
        deps: list[dict] | None = None,
        profile: str = "ci.test_run@1",
        artifact_name: str = "report.json",
    ) -> tuple[dict, dict[str, str]]:
        raw = jcs_bytes({"passed": passed, "collected": collected, "snapshot": snapshot, "env": env})
        (self.work / artifact_name).write_bytes(raw)
        result = {
            "obligation": "suite_tests", "exit_code": 0, "collected": collected,
            "passed": passed, "failed": 0, "outcome": outcome,
            "build_profile": build_profile,
            "build_digest": build_digest or sha256_bytes(b"build-release-v1"),
        }
        body = {
            "schema": "evidence/1", "profile": profile, "issuer": "ci",
            "subject": {"id": "checkout", "snapshot": snapshot,
                        "scope": {"domain": "checkout", "environment": env, "quantifier": "tested_cases"}},
            "context": {"policy": sha256_bytes(b"producer-pol"), "execution": sha256_bytes(raw)},
            "observed_at": OBS, "valid_until": UNTIL,
            "origins": [origin], "deps": deps or [],
            "native": [{"role": "report", "media_type": "application/json", "digest": sha256_bytes(raw)}],
            "result": result, "assumptions": [], "limitations": [],
        }
        return body, {"report": artifact_name}

    def _eval(self, carriers: list[dict], *, policy_overrides: dict | None = None,
              claim_env: str = "ci", origins=("ci:runner-1", "ci:runner-2"),
              profiles=("ci.test_run@1", "ci.gh_attestation@1", "drift.gate@1", PROFILE_V2)):
        pol = {
            "policy_id": "neg-matrix", "predicate": "tests_passed",
            "required_obligations": ["suite_tests"], "min_independent_origins": 1,
            "allow_scope_inclusion": False, "required_status": "established",
            "required_build_profile": "release",
            "required_build_digest": sha256_bytes(b"build-release-v1"),
        }
        if policy_overrides:
            pol.update(policy_overrides)
        pol_bytes = jcs_bytes(pol)
        trust = load_trust_policy(jcs_bytes({
            "schema": "assertide.trust/1", "trust_root_id": "neg-root",
            "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": list(origins),
            "pinned_policy_digest": sha256_bytes(pol_bytes),
            "issuers": {"ci": {
                "principals": ["ci@example.invalid"],
                "public_keys": [self._pubkey_entry()],
                "allowed_profiles": list(profiles),
                "runner_attested_profiles": [],
            }},
        }))
        claim = {
            "claim_id": "neg-claim", "predicate": pol["predicate"], "as_of": NOW,
            "subject": {"id": "checkout", "snapshot": HEAD,
                        "scope": {"domain": "checkout", "environment": claim_env, "quantifier": "tested_cases"}},
        }
        dossier = admit_dossier(carriers, trust, artifacts_dir=self.work, ssh_keygen_path=find_ssh_keygen())
        verdict = judge_dossier(dossier, jcs_bytes(claim), pol_bytes, trust, as_of=NOW)
        return verdict, dossier, pol, trust

    @SKIP_SSH
    def test_full_negative_matrix_evidence_v1(self):
        # 1. Authentic pertinent receipt -> ALLOW + verified certificate.
        good_body, good_paths = self._make_test_body()
        good = self._sign_body(good_body, good_paths)
        res, dossier, pol, trust = self._eval([good])
        self.assertEqual(res["decision"], "allow")
        self.assertEqual(check_verdict_certificate(res, dossier.bodies, pol, trust, NOW), (True, []))

        # 2. Authentic receipt from OTHER SHA -> DEFER (stale_snapshot).
        other_sha_body, other_sha_paths = self._make_test_body(snapshot=OTHER_HEAD, artifact_name="other-sha.json")
        res_sha, _, _, _ = self._eval([self._sign_body(other_sha_body, other_sha_paths)])
        self.assertEqual(res_sha["decision"], "defer")
        self.assertIn("stale_snapshot", res_sha["reasons"])

        # 3. Authentic receipt from OTHER build digest / profile -> DEFER.
        other_build_body, other_build_paths = self._make_test_body(
            build_digest=sha256_bytes(b"build-debug-v9"), artifact_name="other-build.json",
        )
        res_build, _, _, _ = self._eval([self._sign_body(other_build_body, other_build_paths)])
        self.assertEqual(res_build["decision"], "defer")
        self.assertIn("build_digest_mismatch", res_build["reasons"])

        # 4. Authentic receipt from OTHER environment -> DEFER.
        other_env_body, other_env_paths = self._make_test_body(env="staging", artifact_name="other-env.json")
        res_env, _, _, _ = self._eval([self._sign_body(other_env_body, other_env_paths)], claim_env="prod")
        self.assertEqual(res_env["decision"], "defer")

        # 5. Unsupported profile -> advisory only, NEVER allow.
        unknown_body, unknown_paths = self._make_test_body(profile="custom.unsupported@9", artifact_name="unk.json")
        res_unk, dossier_unk, _, _ = self._eval([self._sign_body(unknown_body, unknown_paths)])
        self.assertEqual(res_unk["decision"], "defer")
        self.assertIn(evidence_id(unknown_body), dossier_unk.advisory)

        # 6. Tampered artifact bytes after signing -> quarantined (artifact_digest_mismatch).
        tamper_body, tamper_paths = self._make_test_body(artifact_name="tampered-art.json")
        tamper_carrier = self._sign_body(tamper_body, tamper_paths)
        (self.work / "tampered-art.json").write_bytes(b'{"tampered":true}')
        res_tamp, dossier_tamp, _, _ = self._eval([tamper_carrier])
        self.assertEqual(res_tamp["decision"], "defer")
        self.assertIn(tamper_carrier["id"], dossier_tamp.quarantined)
        self.assertIn("artifact_digest_mismatch", res_tamp["reasons"])

        # 7. Valid build attestation (ci.gh_attestation@1) WITHOUT test execution proof -> NEVER satisfies tests_passed!
        bin_bytes = b"ELF-release-binary"
        (self.work / "app.bin").write_bytes(bin_bytes)
        att_bytes = b'{"verified":true}'
        (self.work / "att.json").write_bytes(att_bytes)
        att_body = {
            "schema": "evidence/1", "profile": "ci.gh_attestation@1", "issuer": "ci",
            "subject": {"id": "checkout", "snapshot": HEAD,
                        "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"}},
            "context": {"policy": sha256_bytes(b"p"), "execution": sha256_bytes(att_bytes)},
            "observed_at": OBS, "valid_until": UNTIL, "origins": ["ci:runner-1"], "deps": [],
            "native": sorted([
                {"role": "artifact:app.bin", "media_type": "application/octet-stream", "digest": sha256_bytes(bin_bytes)},
                {"role": "gh_attestation", "media_type": "application/json", "digest": sha256_bytes(att_bytes)},
            ], key=lambda item: (item["role"], item["digest"])),
            "result": {
                "obligation": "build_provenance", "artifact_name": "app.bin",
                "artifact_digest": sha256_bytes(bin_bytes), "source_repo": "rad-ox/assertide",
                "source_commit": HEAD,
                "signer_workflow": "https://github.com/rad-ox/assertide/.github/workflows/release.yml@refs/tags/v0.2.0",
                "signer_digest": "a" * 40, "predicate_type": "https://slsa.dev/provenance/v1",
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "verified_timestamps": 1, "verification_source": "gh_cli_verified", "outcome": "pass",
            },
            "assumptions": [], "limitations": [],
        }
        att_carrier = self._sign_body(att_body, {"artifact:app.bin": "app.bin", "gh_attestation": "att.json"})
        res_att, _, _, _ = self._eval([att_carrier])
        self.assertEqual(res_att["decision"], "defer")
        self.assertEqual(res_att["supports"], [])

        # 8. Double origin / derived copy of the same test -> NO double counting!
        base_body, base_paths = self._make_test_body(origin="ci:runner-1", artifact_name="base-run.json")
        base_carrier = self._sign_body(base_body, base_paths)
        derived_body, derived_paths = self._make_test_body(
            origin="ci:runner-2",
            deps=[{"rel": "derived_from", "ref": base_carrier["id"]}],
            artifact_name="derived-run.json",
        )
        derived_carrier = self._sign_body(derived_body, derived_paths)
        res_dup, _, _, _ = self._eval(
            [base_carrier, derived_carrier],
            policy_overrides={"min_independent_origins": 2},
        )
        self.assertEqual(res_dup["decision"], "defer")
        self.assertIn("insufficient_independent_origins", res_dup["reasons"])

        # 9. Partial run (skipped tests) vs complete run -> DEFER when max_skipped=0.
        partial_body, partial_paths = self._make_test_body(
            collected=4, passed=3, outcome="partial", artifact_name="partial-run.json",
        )
        res_part, _, _, _ = self._eval([self._sign_body(partial_body, partial_paths)])
        self.assertEqual(res_part["decision"], "defer")
        self.assertIn("tests_skipped_or_not_run", res_part["reasons"])

        # 10. Free unsigned advisory DRIFT JSONL never promoted to signed allow.
        drift_body = {
            "schema": "evidence/1", "profile": "drift.gate@1", "issuer": "ci",
            "subject": {"id": "checkout", "snapshot": HEAD,
                        "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"}},
            "context": {"policy": sha256_bytes(b"p"), "execution": sha256_bytes(b"e")},
            "observed_at": OBS, "valid_until": UNTIL, "origins": ["ci:runner-1"], "deps": [],
            "native": [{"role": "verdict", "media_type": "application/json", "digest": sha256_bytes(b"{}")}],
            "result": {
                "gate": "green", "proof": "verified",
                "behavior": "dr2b:" + sha256_bytes(b"b"),
                "assurance": "dr2a:" + sha256_bytes(b"a"),
                "requirement": "suite_tests" if False else "dr2b:" + sha256_bytes(b"b"),
            },
            "assumptions": [], "limitations": [],
        }
        jsonl = self.work / "drift.jsonl"
        jsonl.write_bytes(jcs_bytes(drift_body) + b"\n")
        drift_imp = ingest_drift_evidence_jsonl(jsonl)
        self.assertEqual(drift_imp["classification"], "advisory")
        res_drift, _, _, _ = self._eval(
            drift_imp["receipts"],
            policy_overrides={
                "predicate": "task_completed",
                "required_obligations": [drift_body["result"]["requirement"]],
                "required_build_profile": None,
                "required_build_digest": None,
            } if False else {"predicate": "task_completed", "required_obligations": [drift_body["result"]["requirement"]]},
        )
        self.assertEqual(res_drift["decision"], "defer")
        self.assertEqual(res_drift["supports"], [])

        # 11. Partial removal sets {wa-a} + {wa-b} NEVER satisfy compound {wa-a, wa-b}.
        v2_a = fixture_v2_body(["wa-a"], status="preservato")
        v2_b = fixture_v2_body(["wa-b"], status="preservato")
        v2_ab = fixture_v2_body(["wa-a", "wa-b"], status="preservato")
        self.assertNotEqual(matrix_obligation(v2_a), matrix_obligation(v2_ab))
        self.assertNotEqual(matrix_obligation(v2_b), matrix_obligation(v2_ab))


if __name__ == "__main__":
    unittest.main()
