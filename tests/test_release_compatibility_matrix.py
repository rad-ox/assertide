"""Release compatibility matrix verifier (P1-06).

Verifies docs/compatibility-matrix.md + tests/fixtures/compat_matrix/* against all
published and current suite producers:
  - drift v0.15.0 / v0.16.2 (drift.gate@1, drift.challenge@1, drift.tombstone@1)
  - countergreen v0.3.0 (countergreen.replay@1, countergreen.replay@2)
  - keelpin v0.2.0 @1 & @2 (python/pip, node/npm, cargo/cargo, cli/cli)
  - riskweir v0.2.0 (riskweir.sequential@1, R1 scope M_null/M_fail)
  - tarebeam v0.5.0 (tarebeam.eval@1, advisory-only)
  - github_artifact_attestation (ci.gh_attestation@1, build-only)

Checks all 6 mandatory scenario classes across every row:
  1. Authentic pertinent receipt (@1 & @2; Free advisory custody="none" vs Enterprise sshsig)
  2. Keelpin exact removal set vs different set ({A} vs {B} vs {A,B}; cargo/cli included)
  3. Authentic receipt for different SHA / different build / different environment
  4. Unsupported format / profile
  5. Tampered bytes / signature mismatch
  6. Valid build attestation alone NEVER proves test execution (explicit missing link)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import (
    admit_dossier,
    check_verdict_certificate,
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
    validate_envelope,
)
from assertide.keelpin import (
    PREDICATE as KEELPIN_PRED_V1,
    PREDICATE_V2 as KEELPIN_PRED_V2,
    PROFILE as KEELPIN_V1,
    PROFILE_V2 as KEELPIN_V2,
    matrix_obligation,
    native_problem as keelpin_native_problem,
)
from assertide.riskweir import PREDICATE as RISKWEIR_PRED, PROFILE as RISKWEIR_PROFILE, sequential_obligation
from assertide.trust import find_ssh_keygen, signing_payload
from scripts import check_compat_matrix

FIXTURES_DIR = ROOT / "tests" / "fixtures" / "compat_matrix"
NOW = check_compat_matrix.NOW
HEAD = check_compat_matrix.HEAD
OTHER_HEAD = check_compat_matrix.OTHER_HEAD
SKIP_SSH = unittest.skipUnless(find_ssh_keygen(), "OpenSSH ssh-keygen not installed")


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_bytes().decode("utf-8"))


def _resolve_keelpin_repo() -> Path | None:
    if env := os.environ.get("KEELPIN_REPO"):
        candidate = Path(env)
        if (candidate / "scripts" / "keelpin").is_file():
            return candidate
    candidate = ROOT.parent / "keelpin"
    if (candidate / "scripts" / "keelpin").is_file():
        return candidate
    return None


class ReleaseCompatibilityMatrixTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="assertide-compat-matrix-")
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.key = self.work / "enterprise_key"
        self.wrong_key = self.work / "wrong_key"
        if ssh := find_ssh_keygen():
            for key_path in (self.key, self.wrong_key):
                subprocess.run([ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)], check=True, timeout=30)

    def _pubkey_entry(self, key_path: Path | None = None, key_id: str = "k1") -> dict:
        target = key_path or self.key
        alg, blob, *_ = target.with_suffix(".pub").read_text(encoding="ascii").split()
        return {"key_id": key_id, "algorithm": alg, "key": f"{alg} {blob}"}

    def _stage_fixture(self, fx: dict, tag: str) -> tuple[dict, dict[str, str]]:
        body = deepcopy(fx["body"])
        art_dir = self.work / tag
        art_dir.mkdir(parents=True, exist_ok=True)
        paths: dict[str, str] = {}
        for role, content in fx["native_files"].items():
            safe_name = role.replace(":", "_") + ".dat"
            rel = f"{tag}/{safe_name}"
            (self.work / rel).write_bytes(content.encode("utf-8"))
            paths[role] = rel
        return body, paths

    def _sign_carrier(
        self,
        body: dict,
        artifact_paths: dict[str, str],
        *,
        principal: str = "producer@example.invalid",
        key_path: Path | None = None,
        corrupt_sig: bool = False,
        declared_id: str | None = None,
    ) -> dict:
        rid = declared_id or evidence_id(body)
        sig = subprocess.run(
            [find_ssh_keygen(), "-Y", "sign", "-f", str(key_path or self.key), "-n", "evidence/1"],
            input=signing_payload(rid), capture_output=True, check=True, timeout=30,
        ).stdout
        if corrupt_sig:
            sig = sig.replace(b"AAAA", b"BBBB", 1) if b"AAAA" in sig else sig[:-10] + b"CORRUPTED\n"
        return {
            "id": rid,
            "body": body,
            "artifact_paths": artifact_paths,
            "principal": principal,
            "signature": sig,
            "runner_attested": False,
        }

    def _unsigned_advisory_carrier(self, body: dict, artifact_paths: dict[str, str]) -> dict:
        return {
            "id": evidence_id(body),
            "body": body,
            "artifact_paths": artifact_paths,
            "runner_attested": False,
        }

    def _make_ci_suite_carrier(
        self,
        *,
        snapshot: str = HEAD,
        env: str = "ci",
        artifact_bytes: bytes | None = None,
        build_digest: str | None = None,
        tag: str = "ci-suite",
    ) -> dict:
        art_dir = self.work / tag
        art_dir.mkdir(parents=True, exist_ok=True)
        report_bytes = jcs_bytes({"passed": 4, "failed": 0, "snapshot": snapshot, "env": env})
        report_rel = f"{tag}/suite.json"
        (self.work / report_rel).write_bytes(report_bytes)
        native = [{"role": "report", "media_type": "application/json", "digest": sha256_bytes(report_bytes)}]
        paths = {"report": report_rel}
        result: dict = {
            "obligation": "suite_tests",
            "exit_code": 0,
            "collected": 4,
            "passed": 4,
            "failed": 0,
            "outcome": "pass",
        }
        if artifact_bytes is not None:
            bin_rel = f"{tag}/release.tar.gz"
            (self.work / bin_rel).write_bytes(artifact_bytes)
            native.append({
                "role": "artifact:release.tar.gz",
                "media_type": "application/octet-stream",
                "digest": sha256_bytes(artifact_bytes),
            })
            native.sort(key=lambda item: (item["role"], item["digest"]))
            paths["artifact:release.tar.gz"] = bin_rel
            result["build_digest"] = build_digest or sha256_bytes(artifact_bytes)
        elif build_digest is not None:
            result["build_digest"] = build_digest
        body = {
            "schema": "evidence/1",
            "profile": "ci.test_run@1",
            "issuer": "ci-suite",
            "subject": {
                "id": "checkout.total",
                "snapshot": snapshot,
                "scope": {"domain": "checkout", "environment": env, "quantifier": "tested_cases"},
            },
            "context": {"policy": sha256_bytes(b"suite-pol"), "execution": sha256_bytes(report_bytes)},
            "observed_at": check_compat_matrix.OBS,
            "valid_until": check_compat_matrix.UNTIL,
            "origins": ["ci:suite"],
            "deps": [],
            "native": native,
            "result": result,
            "assumptions": [],
            "limitations": [],
        }
        return self._sign_carrier(body, paths)

    def _judge(
        self,
        carriers: list[dict],
        *,
        subject: dict,
        predicate: str,
        required_obligations: list[str],
        issuers: dict[str, list[str]],
        origins: list[str],
        policy_extras: dict | None = None,
        allow_runner_attested: bool = False,
    ) -> tuple[dict, object, dict, object]:
        policy: dict = {
            "policy_id": f"compat-{predicate}",
            "predicate": predicate,
            "required_obligations": required_obligations,
            "min_independent_origins": 1,
            "allow_scope_inclusion": False,
            "required_status": "established",
        }
        if policy_extras:
            policy.update(policy_extras)
        policy_bytes = jcs_bytes(policy)
        trust = load_trust_policy(jcs_bytes({
            "schema": "assertide.trust/1",
            "trust_root_id": "compat-root",
            "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": sorted(set(origins)),
            "pinned_policy_digest": sha256_bytes(policy_bytes),
            "issuers": {
                issuer: {
                    "principals": ["producer@example.invalid"],
                    "public_keys": [self._pubkey_entry()],
                    "allowed_profiles": profiles,
                    "runner_attested_profiles": [],
                }
                for issuer, profiles in issuers.items()
            },
        }))
        claim = {
            "claim_id": f"compat-claim-{predicate}",
            "predicate": predicate,
            "subject": subject,
            "as_of": NOW,
        }
        dossier = admit_dossier(
            carriers,
            trust,
            artifacts_dir=self.work,
            allow_runner_attested=allow_runner_attested,
            ssh_keygen_path=find_ssh_keygen(),
        )
        verdict = judge_dossier(dossier, jcs_bytes(claim), policy_bytes, trust, as_of=NOW)
        return verdict, dossier, policy, trust

    def test_01_docs_and_fixtures_in_sync_with_generator(self):
        """docs/compatibility-matrix.md and tests/fixtures/compat_matrix/* cannot diverge from tests."""
        errors = check_compat_matrix.verify_sync()
        self.assertEqual(errors, [], f"compatibility matrix drift detected: {errors}")
        manifest = _load_fixture("manifest.json")
        self.assertEqual(manifest["schema"], "assertide.compat_matrix/1")
        self.assertIsNone(manifest["invariants"]["owner_decision"])
        self.assertEqual(manifest["invariants"]["action_authority"], "none")
        producers = {row["producer"] for row in manifest["rows"]}
        self.assertEqual(
            producers,
            {"drift", "countergreen", "keelpin", "riskweir", "tarebeam", "github_artifact_attestation", "release_bom"},
        )
        self.assertEqual(len(manifest["rows"]), 11)

    @SKIP_SSH
    def test_02_authentic_pertinent_free_advisory_vs_enterprise_signed_for_every_row(self):
        """Class 1: Every matrix row distinguishes Free advisory (custody='none') from Enterprise signed."""
        # --- DRIFT v0.15.0 / v0.16.2: gate@1, challenge@1, tombstone@1 ---
        drift_specs = (
            ("drift_gate_v1.json", "task_completed", check_compat_matrix.DRIFT_BEHAVIOR),
            ("drift_challenge_v1.json", "task_completed", f"drift.challenge:{check_compat_matrix.DRIFT_BEHAVIOR}"),
            ("drift_tombstone_v1.json", "task_completed", "drift.tombstone:ci"),
        )
        for fname, predicate, obligation in drift_specs:
            with self.subTest(row=fname):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, fname.removesuffix(".json"))
                # Free unsigned advisory -> defer, never promoted to allow.
                jsonl = self.work / f"{fname}.jsonl"
                jsonl.write_bytes(jcs_bytes(body) + b"\n")
                free_imp = ingest_drift_evidence_jsonl(jsonl)
                self.assertEqual(free_imp["classification"], "advisory")
                free_v, free_d, _, _ = self._judge(
                    [self._unsigned_advisory_carrier(body, paths)],
                    subject=body["subject"], predicate=predicate, required_obligations=[obligation],
                    issuers={"drift.gate": [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(free_v["decision"], "defer")
                self.assertIn(evidence_id(body), free_d.advisory)
                self.assertEqual(free_v["action_authority"], "none")
                # Enterprise signed -> allow + verified certificate.
                signed = self._sign_carrier(body, paths)
                ent_v, ent_d, pol, trust = self._judge(
                    [signed],
                    subject=body["subject"], predicate=predicate, required_obligations=[obligation],
                    issuers={"drift.gate": [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(ent_v["decision"], "allow")
                self.assertEqual(ent_v["action_authority"], "none")
                self.assertIsNone(ent_v.get("owner_decision"))
                self.assertEqual(check_verdict_certificate(ent_v, ent_d.bodies, pol, trust, NOW), (True, []))

        # --- Countergreen v0.3.0: replay@1 & replay@2 ---
        suite = self._make_ci_suite_carrier(tag="cg-suite")
        for fname in ("countergreen_replay_v1.json", "countergreen_replay_v2.json"):
            with self.subTest(row=fname):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, fname.removesuffix(".json"))
                # Unsigned advisory replay is never admitted to contest.
                adv_v, adv_d, _, _ = self._judge(
                    [suite, self._unsigned_advisory_carrier(body, paths)],
                    subject=body["subject"], predicate="task_completed", required_obligations=["suite_tests"],
                    issuers={"ci-suite": ["ci.test_run@1"], "countergreen-ci": [body["profile"]]},
                    origins=["ci:suite", "ci:countergreen"],
                )
                self.assertIn(evidence_id(body), adv_d.advisory)
                self.assertEqual(adv_v["decision"], "allow")
                # Signed replay contests task_completed (defer/contested) while preserving tests_passed allow!
                signed = self._sign_carrier(body, paths)
                task_v, _, _, _ = self._judge(
                    [suite, signed],
                    subject=body["subject"], predicate="task_completed", required_obligations=["suite_tests"],
                    issuers={"ci-suite": ["ci.test_run@1"], "countergreen-ci": [body["profile"]]},
                    origins=["ci:suite", "ci:countergreen"],
                )
                self.assertEqual(task_v["decision"], "defer")
                self.assertEqual(task_v["verdict"]["result"]["status"], "contested")
                self.assertIn("countergreen_gap_witness_conflict", task_v["reasons"])
                self.assertIsNone(task_v.get("owner_decision"))
                self.assertEqual(task_v["action_authority"], "none")
                tests_v, tests_d, pol, trust = self._judge(
                    [suite, signed],
                    subject=body["subject"], predicate="tests_passed", required_obligations=["suite_tests"],
                    issuers={"ci-suite": ["ci.test_run@1"], "countergreen-ci": [body["profile"]]},
                    origins=["ci:suite", "ci:countergreen"],
                )
                self.assertEqual(tests_v["decision"], "allow")
                self.assertIn("countergreen_gap_witness_noted", tests_v["reasons"])
                self.assertEqual(check_verdict_certificate(tests_v, tests_d.bodies, pol, trust, NOW), (True, []))

        # --- Keelpin v0.2.0 @1 & @2 across python, node, cargo, cli ---
        keelpin_positive_fixtures = (
            ("keelpin_compat_v1_python.json", KEELPIN_PRED_V1),
            ("keelpin_compat_v1_node.json", KEELPIN_PRED_V1),
            ("keelpin_compat_v1_cargo.json", KEELPIN_PRED_V1),
            ("keelpin_compat_v1_cli.json", KEELPIN_PRED_V1),
            ("keelpin_compat_v2_set_a.json", KEELPIN_PRED_V2),
            ("keelpin_compat_v2_node.json", KEELPIN_PRED_V2),
            ("keelpin_compat_v2_cargo.json", KEELPIN_PRED_V2),
            ("keelpin_compat_v2_cli.json", KEELPIN_PRED_V2),
        )
        for fname, predicate in keelpin_positive_fixtures:
            with self.subTest(row=fname):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, fname.removesuffix(".json"))
                ob = matrix_obligation(body)
                # Free advisory carrier (custody="none", advisory=True) stays advisory -> defer.
                free_file = self.work / f"free-{fname}"
                free_file.write_bytes(jcs_bytes({
                    "id": evidence_id(body), "body": body, "advisory": True, "custody": "none",
                }))
                imp = ingest_keelpin_evidence(free_file)
                self.assertEqual(imp["classification"], "advisory")
                self.assertIsNone(imp["receipts"][0]["body"]["result"]["owner_decision"])
                self.assertEqual(imp["receipts"][0]["body"]["result"]["action_authority"], "none")
                self.assertEqual(imp["action_authority"], "none")
                free_v, free_d, _, _ = self._judge(
                    [self._unsigned_advisory_carrier(body, paths)],
                    subject=body["subject"], predicate=predicate, required_obligations=[ob],
                    issuers={"keelpin-ci": [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(free_v["decision"], "defer")
                self.assertIn(evidence_id(body), free_d.advisory)
                # Enterprise signed -> allow + verified certificate.
                signed = self._sign_carrier(body, paths)
                ent_v, ent_d, pol, trust = self._judge(
                    [signed],
                    subject=body["subject"], predicate=predicate, required_obligations=[ob],
                    issuers={"keelpin-ci": [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(ent_v["decision"], "allow", ent_v["reasons"])
                self.assertEqual(ent_v["action_authority"], "none")
                self.assertIsNone(ent_v.get("owner_decision"))
                self.assertIsNone(body["result"]["owner_decision"])
                self.assertEqual(body["result"]["action_authority"], "none")
                self.assertEqual(check_verdict_certificate(ent_v, ent_d.bodies, pol, trust, NOW), (True, []))

        # --- Riskweir v0.2.0 sequential@1 ---
        rw_fx = _load_fixture("riskweir_sequential_v1.json")
        rw_body, rw_paths = self._stage_fixture(rw_fx, "rw-v1")
        rw_ob = sequential_obligation(rw_body)
        # Free advisory (custody="none", advisory=True) NEVER promotes to allow even if signed!
        rw_free_body = deepcopy(rw_body)
        rw_free_body["result"]["custody"] = "none"
        rw_free_body["result"]["advisory"] = True
        rw_free_signed = self._sign_carrier(rw_free_body, rw_paths)
        rw_free_v, _, _, _ = self._judge(
            [rw_free_signed],
            subject=rw_free_body["subject"], predicate=RISKWEIR_PRED, required_obligations=[rw_ob],
            issuers={"riskweir-ci": [RISKWEIR_PROFILE]}, origins=rw_free_body["origins"],
            policy_extras={"riskweir_population": "all_attempted_units"},
        )
        self.assertEqual(rw_free_v["decision"], "defer")
        self.assertIn("producer_advisory_only", rw_free_v["reasons"])
        # Enterprise signed -> allow + verified certificate.
        rw_ent_signed = self._sign_carrier(rw_body, rw_paths)
        rw_ent_v, rw_ent_d, rw_pol, rw_trust = self._judge(
            [rw_ent_signed],
            subject=rw_body["subject"], predicate=RISKWEIR_PRED, required_obligations=[rw_ob],
            issuers={"riskweir-ci": [RISKWEIR_PROFILE]}, origins=rw_body["origins"],
            policy_extras={"riskweir_population": "all_attempted_units"},
        )
        self.assertEqual(rw_ent_v["decision"], "allow")
        self.assertEqual(rw_ent_v["action_authority"], "none")
        self.assertIsNone(rw_ent_v["owner_decision"])
        self.assertEqual(check_verdict_certificate(rw_ent_v, rw_ent_d.bodies, rw_pol, rw_trust, NOW), (True, []))

        # --- Tarebeam v0.5.0 tarebeam.eval@1 (always advisory) ---
        tb_res = ingest_tarebeam_evidence(
            FIXTURES_DIR / "tarebeam_eval_v1.json",
            target_runner="copilot-cli", target_model="claude-sonnet", require_executable_oracle=True,
        )
        self.assertEqual(tb_res["classification"], "advisory")
        self.assertTrue(tb_res["advisory"])
        self.assertIsNone(tb_res["owner_decision"])
        self.assertEqual(tb_res["action_authority"], "none")
        self.assertTrue(tb_res["claim_scope"]["in_scope"])
        self.assertFalse(tb_res["trace_integrity"]["proves_label_validity"])
        self.assertTrue(tb_res["label_reliability"]["trace_integrity_does_not_establish_label_reliability"])

    @SKIP_SSH
    def test_03_keelpin_exact_removal_set_vs_different_set_and_cargo_cli_protocol(self):
        """Class 2: Exact removal set {wa-a} vs {wa-b} vs compound {wa-a, wa-b}, plus cargo/cli protocols."""
        fx_a = _load_fixture("keelpin_compat_v2_set_a.json")
        fx_b = _load_fixture("keelpin_compat_v2_set_b.json")
        fx_ab = _load_fixture("keelpin_compat_v2_set_ab_modified.json")

        body_a, paths_a = self._stage_fixture(fx_a, "kp-set-a")
        body_b, paths_b = self._stage_fixture(fx_b, "kp-set-b")
        body_ab, paths_ab = self._stage_fixture(fx_ab, "kp-set-ab")

        ob_a = matrix_obligation(body_a)
        ob_b = matrix_obligation(body_b)
        ob_ab = matrix_obligation(body_ab)
        self.assertEqual(len({ob_a, ob_b, ob_ab}), 3)

        signed_a = self._sign_carrier(body_a, paths_a)
        signed_b = self._sign_carrier(body_b, paths_b)
        signed_ab = self._sign_carrier(body_ab, paths_ab)

        # 1. Valid signed receipt for {wa-b} presented for obligation pinned to {wa-a} -> DEFER + explicit missing link.
        wrong_set_v, _, _, _ = self._judge(
            [signed_b],
            subject=body_a["subject"], predicate=KEELPIN_PRED_V2, required_obligations=[ob_a],
            issuers={"keelpin-ci": [KEELPIN_V2]}, origins=["runner:keelpin"],
        )
        self.assertEqual(wrong_set_v["decision"], "defer")
        self.assertIn("missing_run_evidence", wrong_set_v["reasons"])
        self.assertEqual(wrong_set_v["open_obligations"], [ob_a])
        self.assertIsNotNone(wrong_set_v["first_gap"])

        # 2. Valid signed {wa-a} + {wa-b} NEVER satisfy compound {wa-a, wa-b} -> DEFER + explicit missing link.
        split_v, _, _, _ = self._judge(
            [signed_a, signed_b],
            subject=body_ab["subject"], predicate=KEELPIN_PRED_V2, required_obligations=[ob_ab],
            issuers={"keelpin-ci": [KEELPIN_V2]}, origins=["runner:keelpin"],
        )
        self.assertEqual(split_v["decision"], "defer")
        self.assertIn("missing_run_evidence", split_v["reasons"])
        self.assertEqual(split_v["open_obligations"], [ob_ab])
        self.assertIsNotNone(split_v["first_gap"])

        # 3. Valid signed {wa-a, wa-b} with modificato -> DENY + explicit first_gap naming contrary receipt.
        mod_v, _, _, _ = self._judge(
            [signed_a, signed_b, signed_ab],
            subject=body_ab["subject"], predicate=KEELPIN_PRED_V2, required_obligations=[ob_ab],
            issuers={"keelpin-ci": [KEELPIN_V2]}, origins=["runner:keelpin"],
        )
        self.assertEqual(mod_v["decision"], "deny")
        self.assertIn("keelpin_behavior_modified", mod_v["reasons"])
        self.assertEqual(mod_v["first_gap"]["code"], "keelpin_behavior_modified")
        self.assertEqual(mod_v["first_gap"]["detail"]["receipt_id"], signed_ab["id"])

        # 4. cargo/cli native installer_protocol mismatch is rejected fail-closed!
        for fname, wrong_proto in (
            ("keelpin_compat_v2_cargo.json", "pip_verified_wheels/1"),
            ("keelpin_compat_v2_cli.json", "npm_verified_tarballs/1"),
        ):
            with self.subTest(ecosystem_guard=fname):
                fx = _load_fixture(fname)
                raw = {role: text.encode("utf-8") for role, text in fx["native_files"].items()}
                self.assertIsNone(keelpin_native_problem(fx["body"], raw))
                bad_report = json.loads(raw["report"].decode("utf-8"))
                bad_report["execution_manifest"]["installer_protocol"] = wrong_proto
                raw["report"] = jcs_bytes(bad_report)
                self.assertEqual(keelpin_native_problem(fx["body"], raw), "keelpin_native_projection_mismatch")

    @SKIP_SSH
    def test_04_wrong_sha_wrong_build_wrong_environment_for_every_row(self):
        """Class 3: Authentic receipt for another SHA / build / environment fails closed with explicit reason."""
        # A. Different SHA (stale_snapshot) across drift, keelpin@1, keelpin@2, riskweir, gh_attestation.
        sha_cases = (
            ("drift_gate_v1.json", "task_completed", lambda b: check_compat_matrix.DRIFT_BEHAVIOR, "drift.gate"),
            ("keelpin_compat_v1_cargo.json", KEELPIN_PRED_V1, matrix_obligation, "keelpin-ci"),
            ("keelpin_compat_v2_cli.json", KEELPIN_PRED_V2, matrix_obligation, "keelpin-ci"),
            ("riskweir_sequential_v1.json", RISKWEIR_PRED, sequential_obligation, "riskweir-ci"),
        )
        for fname, predicate, ob_fn, issuer in sha_cases:
            with self.subTest(wrong_sha=fname):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, "sha-" + fname.removesuffix(".json"))
                signed = self._sign_carrier(body, paths)
                other_subject = deepcopy(body["subject"])
                other_subject["snapshot"] = (
                    sha256_bytes(b"different-ledger-head") if issuer == "riskweir-ci" else OTHER_HEAD
                )
                verdict, _, _, _ = self._judge(
                    [signed],
                    subject=other_subject, predicate=predicate, required_obligations=[ob_fn(body)],
                    issuers={issuer: [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(verdict["decision"], "defer")
                self.assertIn("stale_snapshot", verdict["reasons"])
                self.assertEqual(verdict["open_obligations"], [ob_fn(body)])
                self.assertIsNotNone(verdict["first_gap"])

        # B. Different environment across drift, keelpin@1, keelpin@2, riskweir, and untested (runner, model) on tarebeam.
        for fname, predicate, ob_fn, issuer in sha_cases:
            with self.subTest(wrong_env=fname):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, "env-" + fname.removesuffix(".json"))
                signed = self._sign_carrier(body, paths)
                other_subject = deepcopy(body["subject"])
                other_subject["scope"]["environment"] = "prod-eu-west"
                verdict, _, _, _ = self._judge(
                    [signed],
                    subject=other_subject, predicate=predicate, required_obligations=[ob_fn(body)],
                    issuers={issuer: [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(verdict["decision"], "defer")
                self.assertEqual(verdict["open_obligations"], [ob_fn(body)])
                self.assertIsNotNone(verdict["first_gap"])

        tb_doc = _load_fixture("tarebeam_eval_v1.json")
        tb_out = evaluate_tarebeam_claim(tb_doc, target_runner="untested-cli", target_model="other-model")
        self.assertFalse(tb_out["claim_scope"]["in_scope"])
        self.assertIn("tarebeam_untested_runner_or_model", tb_out["reasons"])

        # C. Different build digest (build_digest_mismatch & build_join_mismatch).
        suite_other_build = self._make_ci_suite_carrier(
            artifact_bytes=b"different-binary-build-v9\n", tag="other-build-suite",
        )
        att_fx = _load_fixture("gh_attestation_build_only_v1.json")
        att_body, att_paths = self._stage_fixture(att_fx, "other-build-att")
        att_signed = self._sign_carrier(att_body, att_paths)
        join_v, _, _, _ = self._judge(
            [suite_other_build, att_signed],
            subject=att_body["subject"],
            predicate="tests_passed",
            required_obligations=["suite_tests", "build_provenance"],
            issuers={"ci-suite": ["ci.test_run@1"], "org-attestation": ["ci.gh_attestation@1"]},
            origins=["ci:suite", "origin:gh-attestation"],
            policy_extras={
                "obligation_profiles": {
                    "suite_tests": ["ci.test_run@1"],
                    "build_provenance": ["ci.gh_attestation@1"],
                },
                "same_build_obligations": ["suite_tests", "build_provenance"],
            },
        )
        self.assertEqual(join_v["decision"], "defer")
        self.assertIn("build_join_mismatch", join_v["reasons"])
        self.assertEqual(join_v["first_gap"]["code"], "build_join_mismatch")

    @SKIP_SSH
    def test_05_unsupported_format_or_profile_for_every_producer(self):
        """Class 4: Unsupported profile versions or schemas never promote to allow."""
        unsupported_cases = (
            ("drift_gate_v1.json", "drift.gate@99", "task_completed", check_compat_matrix.DRIFT_BEHAVIOR, "drift.gate"),
            ("countergreen_replay_v2.json", "countergreen.replay@99", "task_completed", "suite_tests", "countergreen-ci"),
            ("keelpin_compat_v1_python.json", "keelpin.compat@99", KEELPIN_PRED_V1, "ob", "keelpin-ci"),
            ("riskweir_sequential_v1.json", "riskweir.sequential@99", RISKWEIR_PRED, "ob", "riskweir-ci"),
            ("gh_attestation_build_only_v1.json", "ci.gh_attestation@99", "tests_passed", "suite_tests", "org-attestation"),
        )
        for fname, bad_profile, predicate, ob, issuer in unsupported_cases:
            with self.subTest(unsupported=bad_profile):
                fx = _load_fixture(fname)
                body, paths = self._stage_fixture(fx, "unk-" + bad_profile.replace("@", "_"))
                body["profile"] = bad_profile
                checked = validate_envelope(body)
                self.assertFalse(checked.known_profile)
                signed = self._sign_carrier(body, paths)
                verdict, dossier, _, _ = self._judge(
                    [signed],
                    subject=body["subject"], predicate=predicate, required_obligations=[ob],
                    issuers={issuer: [bad_profile]}, origins=body["origins"],
                )
                self.assertEqual(verdict["decision"], "defer")
                self.assertNotIn(signed["id"], dossier.admissible)
                self.assertEqual(verdict["supports"], [])

        # Tarebeam unsupported profile -> quarantined.
        tb_bad = _load_fixture("tarebeam_eval_v1.json")
        tb_bad["profile"] = "tarebeam.eval@99"
        tb_path = self.work / "tb-bad-profile.json"
        tb_path.write_bytes(jcs_bytes(tb_bad))
        tb_res = ingest_tarebeam_evidence(tb_path)
        self.assertEqual(tb_res["classification"], "quarantined")
        self.assertIn("tarebeam_unsupported_profile", tb_res["reasons"])

    @SKIP_SSH
    def test_06_tampered_bytes_and_signature_mismatch_for_every_row(self):
        """Class 5: Tampered native bytes, mismatched IDs, and wrong/corrupted signatures fail closed."""
        cases = (
            ("drift_gate_v1.json", "task_completed", lambda b: check_compat_matrix.DRIFT_BEHAVIOR, "drift.gate"),
            ("drift_challenge_v1.json", "task_completed", lambda b: f"drift.challenge:{check_compat_matrix.DRIFT_BEHAVIOR}", "drift.gate"),
            ("drift_tombstone_v1.json", "task_completed", lambda b: "drift.tombstone:ci", "drift.gate"),
            ("keelpin_compat_v1_node.json", KEELPIN_PRED_V1, matrix_obligation, "keelpin-ci"),
            ("keelpin_compat_v2_cargo.json", KEELPIN_PRED_V2, matrix_obligation, "keelpin-ci"),
            ("riskweir_sequential_v1.json", RISKWEIR_PRED, sequential_obligation, "riskweir-ci"),
            ("gh_attestation_build_only_v1.json", "tests_passed", lambda b: "build_provenance", "org-attestation"),
        )
        for fname, predicate, ob_fn, issuer in cases:
            with self.subTest(tamper=fname):
                fx = _load_fixture(fname)
                # 5a. Tampered native artifact bytes after signing -> quarantined (artifact_digest_mismatch).
                body, paths = self._stage_fixture(fx, "tamp-bytes-" + fname.removesuffix(".json"))
                signed = self._sign_carrier(body, paths)
                first_rel = next(iter(paths.values()))
                (self.work / first_rel).write_bytes(b'{"tampered":true}\n')
                v_tamp, d_tamp, _, _ = self._judge(
                    [signed],
                    subject=body["subject"], predicate=predicate, required_obligations=[ob_fn(body)],
                    issuers={issuer: [body["profile"]]}, origins=body["origins"],
                )
                self.assertEqual(v_tamp["decision"], "defer")
                self.assertIn(signed["id"], d_tamp.quarantined)
                self.assertIn("artifact_digest_mismatch", v_tamp["reasons"])

                # 5b. Wrong signing key / corrupted signature -> never admitted, defer.
                body2, paths2 = self._stage_fixture(fx, "tamp-sig-" + fname.removesuffix(".json"))
                wrong_signed = self._sign_carrier(body2, paths2, key_path=self.wrong_key)
                corrupt_signed = self._sign_carrier(body2, paths2, corrupt_sig=True)
                for label, bad_carrier in (("wrong_key", wrong_signed), ("corrupt_sig", corrupt_signed)):
                    v_sig, d_sig, _, _ = self._judge(
                        [bad_carrier],
                        subject=body2["subject"], predicate=predicate, required_obligations=[ob_fn(body2)],
                        issuers={issuer: [body2["profile"]]}, origins=body2["origins"],
                    )
                    self.assertEqual(v_sig["decision"], "defer", label)
                    self.assertNotIn(bad_carrier["id"], d_sig.admissible, label)

        # 5c. Tarebeam tampered bytes after envelope_sha256 -> quarantined (tarebeam_digest_mismatch).
        tb_tamp = _load_fixture("tarebeam_eval_v1.json")
        tb_tamp["source"]["verdict"] = "tampered"
        tb_path = self.work / "tb-tampered.json"
        tb_path.write_bytes(jcs_bytes(tb_tamp))
        tb_res = ingest_tarebeam_evidence(tb_path)
        self.assertEqual(tb_res["classification"], "quarantined")
        self.assertIn("tarebeam_digest_mismatch", tb_res["reasons"])

    @SKIP_SSH
    def test_07_build_attestation_alone_never_proves_test_execution(self):
        """Class 6: Valid ci.gh_attestation@1 alone NEVER proves test execution and names exact missing link."""
        att_fx = _load_fixture("gh_attestation_build_only_v1.json")
        att_body, att_paths = self._stage_fixture(att_fx, "build-only")
        att_signed = self._sign_carrier(att_body, att_paths)
        issuers = {"ci-suite": ["ci.test_run@1"], "org-attestation": ["ci.gh_attestation@1"]}
        origins = ["ci:suite", "origin:gh-attestation"]
        ob_profiles = {
            "suite_tests": ["ci.test_run@1"],
            "build_provenance": ["ci.gh_attestation@1"],
        }

        # 6a. Policy requires [suite_tests, build_provenance] without same_build_obligations:
        #     build_provenance closes, suite_tests remains explicitly OPEN.
        v_no_join, _, _, _ = self._judge(
            [att_signed],
            subject=att_body["subject"], predicate="tests_passed",
            required_obligations=["suite_tests", "build_provenance"],
            issuers=issuers, origins=origins,
            policy_extras={"obligation_profiles": ob_profiles},
        )
        self.assertEqual(v_no_join["decision"], "defer")
        self.assertEqual(v_no_join["open_obligations"], ["suite_tests"])
        self.assertEqual(v_no_join["first_gap"]["code"], "missing_required_obligation")
        self.assertEqual(v_no_join["first_gap"]["detail"]["obligation"], "suite_tests")
        self.assertIn("suite_tests", v_no_join["first_gap"]["summary"])

        # 6b. Policy requires [suite_tests, build_provenance] WITH same_build_obligations:
        #     explains exact missing cross-obligation build digest join + open suite_tests.
        v_join, _, _, _ = self._judge(
            [att_signed],
            subject=att_body["subject"], predicate="tests_passed",
            required_obligations=["suite_tests", "build_provenance"],
            issuers=issuers, origins=origins,
            policy_extras={
                "obligation_profiles": ob_profiles,
                "same_build_obligations": ["suite_tests", "build_provenance"],
            },
        )
        self.assertEqual(v_join["decision"], "defer")
        self.assertIn("build_join_mismatch", v_join["reasons"])
        self.assertIn("suite_tests", v_join["open_obligations"])
        self.assertEqual(v_join["first_gap"]["code"], "build_join_mismatch")
        self.assertIn("suite_tests, build_provenance", v_join["first_gap"]["summary"])

        # 6c. Even if policy mistakenly lists ONLY build_provenance for tests_passed,
        #     the policy gate fails closed explaining tests_passed requires test execution evidence!
        with self.assertRaisesRegex(ValueError, "tests_passed requires at least one test execution obligation"):
            self._judge(
                [att_signed],
                subject=att_body["subject"], predicate="tests_passed",
                required_obligations=["build_provenance"],
                issuers=issuers, origins=origins,
                policy_extras={"obligation_profiles": {"build_provenance": ["ci.gh_attestation@1"]}},
            )

        # 6d. Positive control: adding signed suite_tests bound to the SAME artifact digest yields ALLOW + cert!
        suite_same = self._make_ci_suite_carrier(
            artifact_bytes=check_compat_matrix.BUILD_ARTIFACT_BYTES, tag="suite-same-build",
        )
        v_ok, d_ok, p_ok, t_ok = self._judge(
            [suite_same, att_signed],
            subject=att_body["subject"], predicate="tests_passed",
            required_obligations=["suite_tests", "build_provenance"],
            issuers=issuers, origins=origins,
            policy_extras={
                "obligation_profiles": ob_profiles,
                "same_build_obligations": ["suite_tests", "build_provenance"],
            },
        )
        self.assertEqual(v_ok["decision"], "allow")
        self.assertEqual(v_ok["action_authority"], "none")
        self.assertIsNone(v_ok.get("owner_decision"))
        self.assertEqual(check_verdict_certificate(v_ok, d_ok.bodies, p_ok, t_ok, NOW), (True, []))

        # 6e. BOM coherence (`ci.bom_coherence@1`): Free unsigned -> defer; Enterprise signed covers bom_coherence
        #     ONLY (leaves suite_tests open); combined with suite_tests + build_provenance -> allow + cert.
        bom_fx = _load_fixture("bom_coherence_v1.json")
        bom_body, bom_paths = self._stage_fixture(bom_fx, "bom-only")
        bom_free_v, bom_free_d, _, _ = self._judge(
            [self._unsigned_advisory_carrier(bom_body, bom_paths)],
            subject=bom_body["subject"], predicate="task_completed",
            required_obligations=["bom_coherence"],
            issuers={"org-bom": ["ci.bom_coherence@1"]}, origins=["origin:bom"],
        )
        self.assertEqual(bom_free_v["decision"], "defer")
        self.assertIn(evidence_id(bom_body), bom_free_d.advisory)

        bom_signed = self._sign_carrier(bom_body, bom_paths)
        bom_vs_tests, _, _, _ = self._judge(
            [bom_signed],
            subject=bom_body["subject"], predicate="tests_passed",
            required_obligations=["suite_tests", "bom_coherence"],
            issuers={"ci-suite": ["ci.test_run@1"], "org-bom": ["ci.bom_coherence@1"]},
            origins=["ci:suite", "origin:bom"],
            policy_extras={"obligation_profiles": {"suite_tests": ["ci.test_run@1"], "bom_coherence": ["ci.bom_coherence@1"]}},
        )
        self.assertEqual(bom_vs_tests["decision"], "defer")
        self.assertEqual(bom_vs_tests["open_obligations"], ["suite_tests"])

        bom_all_v, bom_all_d, bom_all_p, bom_all_t = self._judge(
            [suite_same, att_signed, bom_signed],
            subject=bom_body["subject"], predicate="task_completed",
            required_obligations=["suite_tests", "build_provenance", "bom_coherence"],
            issuers={"ci-suite": ["ci.test_run@1"], "org-attestation": ["ci.gh_attestation@1"], "org-bom": ["ci.bom_coherence@1"]},
            origins=["ci:suite", "origin:gh-attestation", "origin:bom"],
            policy_extras={
                "obligation_profiles": {
                    "suite_tests": ["ci.test_run@1"],
                    "build_provenance": ["ci.gh_attestation@1"],
                    "bom_coherence": ["ci.bom_coherence@1"],
                },
                "same_build_obligations": ["suite_tests", "build_provenance", "bom_coherence"],
            },
        )
        self.assertEqual(bom_all_v["decision"], "allow")
        self.assertEqual(check_verdict_certificate(bom_all_v, bom_all_d.bodies, bom_all_p, bom_all_t, NOW), (True, []))

    def test_08_optional_live_keelpin_modular_ecosystems_cargo_and_cli(self):
        """When sibling KEELPIN_REPO is present, verify modular layout exposes python/node/cargo/cli."""
        repo = _resolve_keelpin_repo()
        if repo is None:
            self.skipTest("Sibling Keelpin checkout absent (set KEELPIN_REPO=/path/to/keelpin)")
        sys.path.insert(0, str(repo / "scripts"))
        try:
            import keelpin_lock  # type: ignore[import-not-found]
        finally:
            sys.path.remove(str(repo / "scripts"))
        self.assertEqual(set(keelpin_lock.SUPPORTED_ECOSYSTEMS), {"python", "node", "cargo", "cli"})
        self.assertEqual(keelpin_lock.ECOSYSTEM_PACKAGE_MANAGERS["cargo"], "cargo")
        self.assertEqual(keelpin_lock.ECOSYSTEM_PACKAGE_MANAGERS["cli"], "cli")
        # Live doctor check works cleanly with modular scripts layout.
        proc = subprocess.run(
            [sys.executable, "-B", str(repo / "scripts" / "keelpin"), "doctor", "--json"],
            cwd=self.work, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout.decode("utf-8"))
        self.assertIn("export-evidence-advisory", doc["capabilities"])


if __name__ == "__main__":
    unittest.main()
