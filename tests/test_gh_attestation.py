"""Tests for AS-1: trusted `gh attestation verify` ingestion for distinct build_provenance."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/assertide"
HEAD = "a" * 40
OTHER_COMMIT = "b" * 40
SNAPSHOT = f"git:sha1:{HEAD}"
SIGNER_DIGEST = "c" * 40
WRONG_SIGNER_DIGEST = "d" * 40
SOURCE_REPO = "radoxv/demo-lib"
SIGNER_WORKFLOW = "radoxv/.github/.github/workflows/v-library-release.yml@refs/tags/v1.0.1"
SIGNER_URI = f"https://github.com/{SIGNER_WORKFLOW}"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
AS_OF = "2026-01-15T12:00:00Z"
JUNIT = b'<testsuite tests="2" failures="0"><testcase name="t1"/><testcase name="t2"/></testsuite>'


def make_gh_verify_json(
    artifact_bytes: bytes,
    *,
    source_repo_uri: str = f"https://github.com/{SOURCE_REPO}",
    source_commit: str = HEAD,
    signer_uri: str = SIGNER_URI,
    san: str | None = None,
    signer_digest: str = SIGNER_DIGEST,
    predicate_type: str = PREDICATE_TYPE,
    oidc_issuer: str = OIDC_ISSUER,
    runner_env: str = "github-hosted",
    timestamps: list | None = None,
    predicate: dict | None = None,
) -> list[dict]:
    art_hex = hashlib.sha256(artifact_bytes).hexdigest()
    return [
        {
            "attestation": {
                "bundle": {
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "verificationMaterial": {"certificate": {"rawBytes": "ZmFrZQ=="}},
                    "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": "e30="},
                }
            },
            "verificationResult": {
                "mediaType": "application/vnd.dev.sigstore.verificationresult+json;version=0.1",
                "statement": {
                    "_type": "https://in-toto.io/Statement/v1",
                    "subject": [{"name": "demo-lib-v0.1.0.tar.gz", "digest": {"sha256": art_hex}}],
                    "predicateType": predicate_type,
                    "predicate": predicate or {"buildType": "https://actions.github.io/buildtypes/workflow/v1"},
                },
                "signature": {
                    "certificate": {
                        "certificateIssuer": "CN=sigstore-intermediate,O=sigstore.dev",
                        "subjectAlternativeName": signer_uri if san is None else san,
                        "issuer": oidc_issuer,
                        "sourceRepositoryURI": source_repo_uri,
                        "sourceRepositoryDigest": source_commit,
                        "sourceRepositoryRef": "refs/tags/v0.1.0",
                        "buildSignerURI": signer_uri,
                        "buildSignerDigest": signer_digest,
                        "runnerEnvironment": runner_env,
                    }
                },
                "verifiedTimestamps": [
                    {"type": "Tlog", "uri": "https://rekor.sigstore.dev", "timestamp": "2026-01-15T11:55:00Z"}
                ] if timestamps is None else timestamps,
            },
        }
    ]


class GhAttestationTests(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required")
        tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-as1-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}

        self.ci_key = self.work / "ci_key"
        self.prov_key = self.work / "prov_key"
        for key in (self.ci_key, self.prov_key):
            subprocess.run([self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        self.ci_pub = " ".join(self.ci_key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()[:2])
        self.prov_pub = " ".join(self.prov_key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()[:2])

        self.artifact = self.work / "demo-lib-v0.1.0.tar.gz"
        self.artifact.write_bytes(b"deterministic-release-tarball-bytes\n")

    def run_cli(self, code: int, *args, env: dict | None = None) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run(
            [sys.executable, "-B", str(CLI), *[str(a) for a in args]],
            cwd=self.work, env=self.env | (env or {}), capture_output=True, timeout=20,
        )
        self.assertEqual(proc.returncode, code, (args, proc.stdout, proc.stderr))
        return proc

    def write_trust_config(
        self,
        name: str = "trust-config.json",
        *,
        require_cli_verified: bool = True,
        signer_digest: str = SIGNER_DIGEST,
        source_repo: str = SOURCE_REPO,
        required_obligations: list[str] | None = None,
        min_origins: int = 2,
        same_build: bool = True,
        predicate: str = "tests_passed",
    ) -> Path:
        obligations = required_obligations or ["suite_tests", "build_provenance"]
        policy: dict = {
            "policy_id": "release-policy",
            "predicate": predicate,
            "required_obligations": obligations,
            "min_independent_origins": min_origins,
            "allow_scope_inclusion": False,
            "required_status": "established",
            "obligation_profiles": {
                "suite_tests": ["ci.test_run@1"],
                "build_provenance": ["ci.gh_attestation@1"],
            },
            "build_provenance_policy": {
                "source_repo": source_repo,
                "signer_workflow": SIGNER_URI,
                "signer_digest": signer_digest,
                "predicate_type": PREDICATE_TYPE,
                "oidc_issuer": OIDC_ISSUER,
                "require_cli_verified": require_cli_verified,
            },
        }
        if same_build and set(obligations) >= {"suite_tests", "build_provenance"}:
            policy["same_build_obligations"] = ["suite_tests", "build_provenance"]
        doc = {
            "schema": "assertide.trust_config/1",
            "trust_root_id": "org-release-root",
            "scope_defaults": {"domain": "release", "environment": "ci", "quantifier": "tested_cases"},
            "policy": policy,
            "trust": {
                "allowed_algorithms": ["ssh-ed25519"],
                "trusted_origins": ["origin:ci", "origin:gh-attestation"],
                "issuers": {
                    "org-ci": {
                        "principals": ["ci@org.example"],
                        "public_keys": [{"key_id": "ci-k1", "algorithm": "ssh-ed25519", "key": self.ci_pub}],
                        "allowed_profiles": ["ci.test_run@1"],
                        "allowed_origins": ["origin:ci"],
                    },
                    "org-attestation": {
                        "principals": ["prov@org.example"],
                        "public_keys": [{"key_id": "prov-k1", "algorithm": "ssh-ed25519", "key": self.prov_pub}],
                        "allowed_profiles": ["ci.gh_attestation@1"],
                        "allowed_origins": ["origin:gh-attestation"],
                    },
                },
            },
        }
        path = self.work / name
        path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        return path

    def make_gh_stub(self, payload: object, *, exit_code: int = 0) -> Path:
        stub = self.work / f"fake_gh_{exit_code}.py"
        stub.write_text(textwrap.dedent(f"""
            import json, sys
            argv = sys.argv[1:]
            assert argv[:2] == ["attestation", "verify"], argv
            assert "--repo" in argv and "--cert-identity" in argv, argv
            assert "--signer-digest" in argv and "--source-digest" in argv, argv
            assert "--format" in argv and "json" in argv, argv
            if {exit_code} != 0:
                print("attestation verification failed", file=sys.stderr)
                raise SystemExit({exit_code})
            print(json.dumps({json.dumps(payload)}))
        """), encoding="utf-8")
        return stub

    def test_live_verifier_cmd_and_distinct_build_provenance_and_suite_tests_allow(self):
        cfg = self.write_trust_config()
        case = self.work / "release-case"
        self.run_cli(
            0, "init", "--out", case, "--subject", "demo-lib",
            "--snapshot", SNAPSHOT, "--as-of", AS_OF, "--trust-config", cfg, "--json",
        )
        stub = self.make_gh_stub(make_gh_verify_json(self.artifact.read_bytes()))
        ing = json.loads(self.run_cli(
            0, "ingest", "gh-attestation",
            "--artifact", self.artifact,
            "--source-repo", SOURCE_REPO,
            "--signer-workflow", SIGNER_WORKFLOW,
            "--signer-digest", SIGNER_DIGEST,
            "--verifier-cmd", sys.executable, "--verifier-cmd=-B", "--verifier-cmd", stub,
            "--issuer", "org-attestation", "--origin", "origin:gh-attestation",
            "--case", case, "--stage", "--append-bundle", case / "receipts.json",
            "--allow-advisory", "--json",
        ).stdout)
        self.assertEqual(ing["classification"], "advisory")
        receipt = ing["receipts"][0]
        self.assertEqual(receipt["body"]["profile"], "ci.gh_attestation@1")
        self.assertEqual(receipt["body"]["result"]["obligation"], "build_provenance")
        self.assertEqual(receipt["body"]["result"]["verification_source"], "gh_cli_verified")
        self.assertEqual(receipt["body"]["result"]["outcome"], "pass")
        self.assertIn(
            "build_provenance attests artifact build origin only, not suite_tests or DRIFT verification",
            receipt["body"]["limitations"],
        )

        # Unsigned provenance stays advisory -> DEFER.
        unauth = json.loads(self.run_cli(
            1, "review", "--case", case, "--trust-config", cfg, "--format", "json",
        ).stdout)
        self.assertEqual(unauth["decision"], "defer")
        self.assertEqual(sorted(unauth["open_obligations"]), ["build_provenance", "suite_tests"])

        # Sign provenance only:
        # - Without same_build_obligations: build_provenance closes, suite_tests STILL OPEN (never equated!).
        # - With same_build_obligations: join stays open (build_join_mismatch) until suite_tests binds same artifact.
        self.run_cli(0, "sign", "--case", case, "--issuer", "org-attestation", "--key", self.prov_key, "--json")
        cfg_no_join = self.write_trust_config("trust-config-no-join.json", same_build=False)
        prov_only_no_join = json.loads(self.run_cli(
            1, "review", "--case", case, "--trust-config", cfg_no_join, "--format", "json",
        ).stdout)
        self.assertEqual(prov_only_no_join["decision"], "defer")
        self.assertEqual(prov_only_no_join["open_obligations"], ["suite_tests"])

        prov_only_joined = json.loads(self.run_cli(
            1, "review", "--case", case, "--trust-config", cfg, "--format", "json",
        ).stdout)
        self.assertEqual(prov_only_joined["decision"], "defer")
        self.assertIn("build_join_mismatch", prov_only_joined["reasons"])
        self.assertIn("suite_tests", prov_only_joined["open_obligations"])

        # Add signed suite_tests receipt binding the SAME artifact -> ALLOW with verified certificate!
        junit = self.work / "results.xml"
        junit.write_bytes(JUNIT)
        self.run_cli(
            0, "ingest", "git-ci", junit,
            "--artifact-file", f"{self.artifact.name}={self.artifact}",
            "--issuer", "org-ci", "--origin", "origin:ci",
            "--case", case, "--stage", "--append-bundle", case / "receipts.json",
            "--allow-advisory", "--json",
        )
        self.run_cli(
            0, "sign", "--case", case, "--issuer", "org-ci", "--only-unsigned", "--key", self.ci_key, "--json",
        )
        verdict = json.loads(self.run_cli(
            0, "review", "--case", case, "--trust-config", cfg, "--format", "json",
        ).stdout)
        self.assertEqual(verdict["decision"], "allow")
        self.assertIs(verdict["certificate_verified"], True)
        self.assertEqual(verdict["open_obligations"], [])
        self.assertEqual(len(verdict["supports"]), 2)
        self.assertEqual(verdict["action_authority"], "none")
        self.assertIn(
            "build_provenance attests artifact build origin only, not suite_tests or DRIFT verification",
            verdict["limitations"],
        )

    def test_rejects_self_declared_json_and_predicate_spoofing(self):
        from assertide.adapters import AdapterError, ingest_gh_attestation

        base_opts = dict(
            artifact_path=self.artifact, source_repo=SOURCE_REPO, signer_workflow=SIGNER_WORKFLOW,
            signer_digest=SIGNER_DIGEST, subject_id="demo-lib", snapshot=SNAPSHOT,
            domain="release", environment="ci", quantifier="tested_cases",
            issuer="org-attestation", origins=["origin:gh-attestation"],
            policy_digest="sha256:" + "1" * 64, observed_at=AS_OF,
        )
        self_declared_samples = [
            {"verified": True, "artifact_digest": "sha256:" + hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
             "source_repo": SOURCE_REPO, "workflow": SIGNER_URI, "commit": HEAD},
            [],
            [{"verificationResult": {"statement": {"_type": "https://in-toto.io/Statement/v1"}}}],
            make_gh_verify_json(self.artifact.read_bytes(), timestamps=[]),
        ]
        for idx, sample in enumerate(self_declared_samples):
            with self.subTest(sample=idx):
                path = self.work / f"fake-{idx}.json"
                path.write_text(json.dumps(sample), encoding="utf-8")
                with self.assertRaises(AdapterError):
                    ingest_gh_attestation(path, **base_opts)

        # Predicate spoofing: statement.predicate claims legitimate repo/workflow/commit,
        # while OIDC-authenticated signature.certificate has attacker values -> must FAIL!
        spoofed = make_gh_verify_json(
            self.artifact.read_bytes(),
            source_repo_uri="https://github.com/attacker/fork",
            signer_uri="https://github.com/attacker/fork/.github/workflows/evil.yml@refs/heads/main",
            signer_digest=WRONG_SIGNER_DIGEST,
            predicate={
                "source_repo": SOURCE_REPO,
                "signer_workflow": SIGNER_URI,
                "signer_digest": SIGNER_DIGEST,
                "commit": HEAD,
            },
        )
        spoof_path = self.work / "spoofed.json"
        spoof_path.write_text(json.dumps(spoofed), encoding="utf-8")
        res = ingest_gh_attestation(spoof_path, **base_opts)
        body = res["receipts"][0]["body"]
        self.assertEqual(body["result"]["outcome"], "fail")
        self.assertIn("gh_attestation_source_repo_mismatch", body["limitations"])
        self.assertIn("gh_attestation_signer_workflow_mismatch", body["limitations"])
        self.assertIn("gh_attestation_signer_digest_mismatch", body["limitations"])

    def test_all_pins_and_verifier_failure_fail_closed(self):
        from assertide.adapters import AdapterError, ingest_gh_attestation

        base_opts = dict(
            artifact_path=self.artifact, source_repo=SOURCE_REPO, signer_workflow=SIGNER_WORKFLOW,
            signer_digest=SIGNER_DIGEST, subject_id="demo-lib", snapshot=SNAPSHOT,
            domain="release", environment="ci", quantifier="tested_cases",
            issuer="org-attestation", origins=["origin:gh-attestation"],
            policy_digest="sha256:" + "2" * 64, observed_at=AS_OF,
        )
        cases = [
            ("wrong_artifact", make_gh_verify_json(b"other-bytes"), "fail", "gh_attestation_artifact_digest_mismatch"),
            ("wrong_repo", make_gh_verify_json(self.artifact.read_bytes(), source_repo_uri="https://github.com/other/repo"),
             "fail", "gh_attestation_source_repo_mismatch"),
            ("wrong_workflow", make_gh_verify_json(self.artifact.read_bytes(),
             signer_uri="https://github.com/radoxv/.github/.github/workflows/v-library-release.yml@refs/tags/v0.0.1"),
             "fail", "gh_attestation_signer_workflow_mismatch"),
            ("wrong_signer_digest", make_gh_verify_json(self.artifact.read_bytes(), signer_digest=WRONG_SIGNER_DIGEST),
             "fail", "gh_attestation_signer_digest_mismatch"),
            ("stale_commit", make_gh_verify_json(self.artifact.read_bytes(), source_commit=OTHER_COMMIT),
             "stale_revision", "gh_attestation_commit_mismatch"),
            ("self_hosted", make_gh_verify_json(self.artifact.read_bytes(), runner_env="self-hosted"),
             "fail", "gh_attestation_self_hosted_runner_denied"),
        ]
        for label, payload, expected_outcome, expected_limit in cases:
            with self.subTest(pin=label):
                path = self.work / f"pin-{label}.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                res = ingest_gh_attestation(
                    path, deny_self_hosted_runners=(label == "self_hosted"), **base_opts,
                )
                body = res["receipts"][0]["body"]
                self.assertEqual(body["result"]["outcome"], expected_outcome)
                self.assertIn(expected_limit, body["limitations"])

        # Non-zero verifier exit fails closed before emitting any receipt.
        fail_stub = self.make_gh_stub([], exit_code=1)
        with self.assertRaisesRegex(AdapterError, "gh_attestation_verify_failed"):
            ingest_gh_attestation(
                verifier_cmd=[sys.executable, "-B", str(fail_stub)],
                verify_out=self.work / "never-written.json",
                **base_opts,
            )
        self.assertFalse((self.work / "never-written.json").exists())

    def test_never_equated_to_suite_tests_or_drift_and_policy_pins_enforced(self):
        from assertide.adapters import AdapterError, ingest_gh_attestation
        from assertide.envelope import validate_envelope
        from assertide.graph import _validate_policy
        from assertide.jcs import jcs_bytes

        valid_path = self.work / "valid.json"
        valid_path.write_text(json.dumps(make_gh_verify_json(self.artifact.read_bytes())), encoding="utf-8")
        for forbidden in ("suite_tests", "drift", "drift_gate", "dr2r:req1", "dr2b:beh1", "drift.challenge:x"):
            with self.subTest(obligation=forbidden):
                with self.assertRaisesRegex(AdapterError, "suite_tests or DRIFT"):
                    ingest_gh_attestation(
                        valid_path, artifact_path=self.artifact, source_repo=SOURCE_REPO,
                        signer_workflow=SIGNER_WORKFLOW, signer_digest=SIGNER_DIGEST,
                        obligation=forbidden, subject_id="demo-lib", snapshot=SNAPSHOT,
                        domain="release", environment="ci", quantifier="tested_cases",
                        issuer="org-attestation", origins=["origin:gh-attestation"],
                        policy_digest="sha256:" + "3" * 64, observed_at=AS_OF,
                    )
                bad_policy = {
                    "policy_id": "bad", "predicate": "tests_passed",
                    "required_obligations": [forbidden], "min_independent_origins": 1,
                    "allow_scope_inclusion": False, "required_status": "established",
                    "obligation_profiles": {forbidden: ["ci.gh_attestation@1"]},
                }
                with self.assertRaisesRegex(ValueError, "obligation_profiles"):
                    _validate_policy(jcs_bytes(bad_policy))

        # Raw forged envelope attempting obligation="suite_tests" is rejected by validate_envelope.
        good_res = ingest_gh_attestation(
            valid_path, artifact_path=self.artifact, source_repo=SOURCE_REPO,
            signer_workflow=SIGNER_WORKFLOW, signer_digest=SIGNER_DIGEST,
            subject_id="demo-lib", snapshot=SNAPSHOT, domain="release", environment="ci",
            quantifier="tested_cases", issuer="org-attestation", origins=["origin:gh-attestation"],
            policy_digest="sha256:" + "3" * 64, observed_at=AS_OF,
        )
        forged_body = json.loads(json.dumps(good_res["receipts"][0]["body"]))
        forged_body["result"]["obligation"] = "suite_tests"
        self.assertFalse(validate_envelope(forged_body).valid_envelope)

        # Pre-captured trusted_step_output: allowed when signed & policy permits trusted_step_output,
        # but rejected when consumer policy enforces require_cli_verified=True or a different signer_digest.
        cfg_step_ok = self.write_trust_config(
            "step-ok.json", require_cli_verified=False,
            required_obligations=["build_provenance"], min_origins=1, same_build=False,
            predicate="task_completed",
        )
        cfg_cli_req = self.write_trust_config(
            "cli-req.json", require_cli_verified=True,
            required_obligations=["build_provenance"], min_origins=1, same_build=False,
            predicate="task_completed",
        )
        cfg_wrong_pin = self.write_trust_config(
            "wrong-pin.json", require_cli_verified=False, signer_digest=WRONG_SIGNER_DIGEST,
            required_obligations=["build_provenance"], min_origins=1, same_build=False,
            predicate="task_completed",
        )
        case = self.work / "step-case"
        self.run_cli(
            0, "init", "--out", case, "--subject", "demo-lib",
            "--snapshot", SNAPSHOT, "--as-of", AS_OF, "--trust-config", cfg_step_ok, "--json",
        )
        self.run_cli(
            0, "ingest", "gh-attestation", valid_path,
            "--artifact", self.artifact, "--source-repo", SOURCE_REPO,
            "--signer-workflow", SIGNER_WORKFLOW, "--signer-digest", SIGNER_DIGEST,
            "--issuer", "org-attestation", "--origin", "origin:gh-attestation",
            "--case", case, "--stage", "--append-bundle", case / "receipts.json",
            "--allow-advisory", "--json",
        )
        self.run_cli(0, "sign", "--case", case, "--issuer", "org-attestation", "--key", self.prov_key, "--json")
        allow = json.loads(self.run_cli(
            0, "review", "--case", case, "--trust-config", cfg_step_ok, "--format", "json",
        ).stdout)
        self.assertEqual(allow["decision"], "allow")
        self.assertIs(allow["certificate_verified"], True)

        for strict_cfg in (cfg_cli_req, cfg_wrong_pin):
            with self.subTest(strict_cfg=strict_cfg.name):
                deferred = json.loads(self.run_cli(
                    1, "review", "--case", case, "--trust-config", strict_cfg, "--format", "json",
                ).stdout)
                self.assertEqual(deferred["decision"], "defer")
                self.assertIn("provenance_policy_mismatch", deferred["reasons"])

        # Signed stale_revision -> DEFER (with stale_snapshot + refresh_evidence guidance); signed fail -> DENY.
        for kind, payload, expected_code, expected_decision, expected_reason in (
            ("stale", make_gh_verify_json(self.artifact.read_bytes(), source_commit=OTHER_COMMIT),
             1, "defer", "stale_snapshot"),
            ("fail", make_gh_verify_json(b"wrong-artifact-bytes"),
             2, "deny", "obligation_failed"),
        ):
            with self.subTest(signed_negative=kind):
                neg_json = self.work / f"neg-{kind}.json"
                neg_json.write_text(json.dumps(payload), encoding="utf-8")
                neg_case = self.work / f"neg-case-{kind}"
                self.run_cli(
                    0, "init", "--out", neg_case, "--subject", "demo-lib",
                    "--snapshot", SNAPSHOT, "--as-of", AS_OF, "--trust-config", cfg_step_ok, "--json",
                )
                self.run_cli(
                    0, "ingest", "gh-attestation", neg_json,
                    "--artifact", self.artifact, "--source-repo", SOURCE_REPO,
                    "--signer-workflow", SIGNER_WORKFLOW, "--signer-digest", SIGNER_DIGEST,
                    "--issuer", "org-attestation", "--origin", "origin:gh-attestation",
                    "--case", neg_case, "--stage", "--append-bundle", neg_case / "receipts.json",
                    "--allow-advisory", "--json",
                )
                self.run_cli(0, "sign", "--case", neg_case, "--issuer", "org-attestation",
                             "--key", self.prov_key, "--json")
                out = json.loads(self.run_cli(
                    expected_code, "review", "--case", neg_case, "--trust-config", cfg_step_ok,
                    "--format", "json",
                ).stdout)
                self.assertEqual(out["decision"], expected_decision)
                self.assertIn(expected_reason, out["reasons"])
                self.assertEqual(out["action_authority"], "none")
                if expected_decision == "defer":
                    opt_ids = [o["id"] for o in out["defer_guidance"]["options"]]
                    self.assertIn("refresh_evidence", opt_ids)
                    self.assertIn("external_attestation", opt_ids)

    def test_disable_adapter_and_lazy_import_isolation(self):
        valid_path = self.work / "valid-disable.json"
        valid_path.write_text(json.dumps(make_gh_verify_json(self.artifact.read_bytes())), encoding="utf-8")
        err = json.loads(self.run_cli(
            3, "ingest", "gh-attestation", valid_path, "--artifact", self.artifact,
            "--source-repo", SOURCE_REPO, "--signer-workflow", SIGNER_WORKFLOW,
            "--signer-digest", SIGNER_DIGEST, "--subject", "demo-lib", "--snapshot", SNAPSHOT,
            "--domain", "release", "--environment", "ci", "--quantifier", "tested_cases",
            "--issuer", "org-attestation", "--origin", "origin:gh-attestation",
            "--policy-digest", "sha256:" + "4" * 64, "--observed-at", AS_OF,
            "--disable-adapter", "gh-attestation", "--json",
        ).stdout)["error"]
        self.assertIn("adapter_disabled", err)

        # Lazy import isolation: ingest gh-attestation loads only assertide.adapters.gh_attestation.
        probe = textwrap.dedent("""
            import sys
            from assertide.cli import main

            status = main(sys.argv[1:])
            loaded = {m for m in sys.modules if m.startswith("assertide.adapters.")}
            assert loaded == {"assertide.adapters.gh_attestation"}, loaded
            raise SystemExit(status)
        """)
        run = subprocess.run(
            [sys.executable, "-B", "-c", probe, "ingest", "gh-attestation", str(valid_path),
             "--artifact", str(self.artifact), "--source-repo", SOURCE_REPO,
             "--signer-workflow", SIGNER_WORKFLOW, "--signer-digest", SIGNER_DIGEST,
             "--subject", "demo-lib", "--snapshot", SNAPSHOT, "--domain", "release",
             "--environment", "ci", "--quantifier", "tested_cases", "--issuer", "org-attestation",
             "--origin", "origin:gh-attestation", "--policy-digest", "sha256:" + "4" * 64,
             "--observed-at", AS_OF, "--json"],
            cwd=ROOT, env=self.env, capture_output=True, timeout=20,
        )
        self.assertEqual(run.returncode, 1, (run.stdout, run.stderr))
        self.assertEqual(json.loads(run.stdout)["classification"], "advisory")


if __name__ == "__main__":
    unittest.main()
