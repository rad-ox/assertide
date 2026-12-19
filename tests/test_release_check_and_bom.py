"""Tests for Slice 3 & Slice 6: gh-actions workflow/state hardening, gh-attestation diagnostics,
offline BOM coherence (`ci.bom_coherence@1`), and one-shot `assertide release-check`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from test_gh_attestation import (
        AS_OF, HEAD, OIDC_ISSUER, OTHER_COMMIT, PREDICATE_TYPE, SIGNER_DIGEST,
        SIGNER_URI, SNAPSHOT, SOURCE_REPO, WRONG_SIGNER_DIGEST, make_gh_verify_json,
    )
except ImportError:
    from tests.test_gh_attestation import (
        AS_OF, HEAD, OIDC_ISSUER, OTHER_COMMIT, PREDICATE_TYPE, SIGNER_DIGEST,
        SIGNER_URI, SNAPSHOT, SOURCE_REPO, WRONG_SIGNER_DIGEST, make_gh_verify_json,
    )

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/assertide"


class ReleaseCheckAndBomTests(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required")
        tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-rel-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}

        self.keys: dict[str, tuple[Path, str]] = {}
        for name in ("ci", "prov", "bom"):
            key_path = self.work / f"{name}_key"
            subprocess.run([self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)], check=True)
            pub = " ".join(key_path.with_suffix(".pub").read_text(encoding="utf-8").strip().split()[:2])
            self.keys[name] = (key_path, pub)

        self.bundle = self.work / "bundle"
        self.bundle.mkdir()
        self.artifact = self.bundle / "demo-lib-0.1.0.tar.gz"
        self.artifact.write_bytes(b"deterministic-release-tarball-v010\n")
        self.art_hex = hashlib.sha256(self.artifact.read_bytes()).hexdigest()

        self.ci_run = {
            "databaseId": 1001,
            "headSha": HEAD,
            "path": ".github/workflows/ci.yml",
            "workflowName": "CI",
            "status": "completed",
            "conclusion": "success",
            "jobs": [{"name": "test", "status": "completed", "conclusion": "success"}],
        }
        self.release_run = {
            "databaseId": 1002,
            "headSha": HEAD,
            "path": ".github/workflows/release.yml",
            "workflowName": "Release",
            "status": "completed",
            "conclusion": "success",
            "jobs": [{"name": "package", "status": "completed", "conclusion": "success"}],
        }
        self.release_doc = {
            "repo": SOURCE_REPO,
            "tagName": "v0.1.0",
            "targetCommitish": "main",
            "isDraft": False,
            "isImmutable": True,
        }
        self.tag_proof = {
            "repo": SOURCE_REPO,
            "ref": "refs/tags/v0.1.0",
            "observed_oid": "e" * 40,
            "peeled_commit": HEAD,
        }
        self.bom_doc = {
            "schema_version": 1,
            "libraries": [
                {
                    "repo": SOURCE_REPO,
                    "tag": "v0.1.0",
                    "commit_sha": HEAD,
                    "tarball": self.artifact.name,
                    "tarball_sha256": self.art_hex,
                }
            ],
        }
        self.att_doc = make_gh_verify_json(self.artifact.read_bytes())

        self._write_json(self.bundle / "ci-run.json", self.ci_run)
        self._write_json(self.bundle / "release-run.json", self.release_run)
        self._write_json(self.bundle / "release.json", self.release_doc)
        self._write_json(self.bundle / "tag-proof.json", self.tag_proof)
        self._write_json(self.bundle / "att.json", self.att_doc)
        self._write_json(self.bundle / "bom.json", self.bom_doc)
        (self.bundle / "SHA256SUMS").write_text(f"{self.art_hex}  {self.artifact.name}\n", encoding="utf-8")

    def _write_json(self, path: Path, obj: object) -> Path:
        path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path

    def run_cli(self, expected_code: int, *args) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run(
            [sys.executable, "-B", str(CLI), *[str(a) for a in args]],
            cwd=self.work, env=self.env, capture_output=True, timeout=20,
        )
        self.assertEqual(proc.returncode, expected_code, (args, proc.stdout.decode(), proc.stderr.decode()))
        return proc

    def write_trust_config(self, path: Path) -> Path:
        doc = {
            "schema": "assertide.trust_config/1",
            "trust_root_id": "release-root",
            "scope_defaults": {"domain": "release", "environment": "ci", "quantifier": "tested_cases"},
            "policy": {
                "policy_id": "release-bundle-policy",
                "predicate": "task_completed",
                "required_obligations": ["ci_workflow", "release_workflow", "build_provenance", "bom_coherence"],
                "min_independent_origins": 3,
                "allow_scope_inclusion": False,
                "required_status": "established",
                "require_immutable_release": False,
                "obligation_profiles": {
                    "ci_workflow": ["ci.gh_actions@1"],
                    "release_workflow": ["ci.gh_actions@1"],
                    "build_provenance": ["ci.gh_attestation@1"],
                    "bom_coherence": ["ci.bom_coherence@1"],
                },
                "build_provenance_policy": {
                    "source_repo": SOURCE_REPO,
                    "signer_workflow": SIGNER_URI,
                    "signer_digest": SIGNER_DIGEST,
                    "predicate_type": PREDICATE_TYPE,
                    "oidc_issuer": OIDC_ISSUER,
                    "require_cli_verified": False,
                },
            },
            "trust": {
                "allowed_algorithms": ["ssh-ed25519"],
                "trusted_origins": ["origin:ci", "origin:gh-attestation", "origin:bom"],
                "issuers": {
                    "org-ci": {
                        "principals": ["ci@org.example"],
                        "public_keys": [{"key_id": "ci-1", "algorithm": "ssh-ed25519", "key": self.keys["ci"][1]}],
                        "allowed_profiles": ["ci.gh_actions@1"],
                        "allowed_origins": ["origin:ci"],
                    },
                    "org-prov": {
                        "principals": ["prov@org.example"],
                        "public_keys": [{"key_id": "prov-1", "algorithm": "ssh-ed25519", "key": self.keys["prov"][1]}],
                        "allowed_profiles": ["ci.gh_attestation@1"],
                        "allowed_origins": ["origin:gh-attestation"],
                    },
                    "org-bom": {
                        "principals": ["bom@org.example"],
                        "public_keys": [{"key_id": "bom-1", "algorithm": "ssh-ed25519", "key": self.keys["bom"][1]}],
                        "allowed_profiles": ["ci.bom_coherence@1"],
                        "allowed_origins": ["origin:bom"],
                    },
                },
            },
        }
        return self._write_json(path, doc)

    def write_release_profile(self, path: Path) -> Path:
        doc = {
            "schema": "assertide.release_profile/1",
            "repo": SOURCE_REPO,
            "tag": "v0.1.0",
            "snapshot": SNAPSHOT,
            "as_of": AS_OF,
            "workflows": [
                {
                    "obligation": "ci_workflow",
                    "run_file": "ci-run.json",
                    "expected_workflow": ".github/workflows/ci.yml",
                    "require_explicit_run_state": True,
                    "issuer": "org-ci",
                    "origins": ["origin:ci"],
                },
                {
                    "obligation": "release_workflow",
                    "run_file": "release-run.json",
                    "expected_workflow": ".github/workflows/release.yml",
                    "release_file": "release.json",
                    "release_tag_proof_file": "tag-proof.json",
                    "require_explicit_run_state": True,
                    "issuer": "org-ci",
                    "origins": ["origin:ci"],
                },
            ],
            "attestations": [
                {
                    "obligation": "build_provenance",
                    "artifact_file": self.artifact.name,
                    "attestation_file": "att.json",
                    "signer_workflow": SIGNER_URI,
                    "signer_digest": SIGNER_DIGEST,
                    "issuer": "org-prov",
                    "origins": ["origin:gh-attestation"],
                }
            ],
            "bom": {
                "obligation": "bom_coherence",
                "bom_file": "bom.json",
                "artifact_file": self.artifact.name,
                "checksums_file": "SHA256SUMS",
                "entries_key": "libraries",
                "artifact_name_field": "tarball",
                "artifact_digest_field": "tarball_sha256",
                "issuer": "org-bom",
                "origins": ["origin:bom"],
            },
        }
        return self._write_json(path, doc)

    def test_gh_actions_expected_workflow_and_strict_run_state(self):
        from assertide.adapters.gh_actions import ingest_gh_actions

        common = dict(
            subject_id=SOURCE_REPO, snapshot=SNAPSHOT, domain="release", environment="ci",
            quantifier="tested_cases", issuer="org-ci", origins=["origin:ci"],
            policy_digest="sha256:" + ("1" * 64), observed_at=AS_OF,
        )
        ok = ingest_gh_actions(self.bundle / "ci-run.json", expected_workflow=".github/workflows/ci.yml",
                               require_explicit_run_state=True, **common)
        self.assertEqual(ok["receipts"][0]["body"]["result"]["outcome"], "pass")

        wrong_wf = ingest_gh_actions(self.bundle / "ci-run.json", expected_workflow=".github/workflows/release.yml",
                                     require_explicit_run_state=True, **common)
        self.assertEqual(wrong_wf["receipts"][0]["body"]["result"]["outcome"], "fail")
        self.assertTrue(any("gh_actions_workflow_mismatch" in x for x in wrong_wf["receipts"][0]["body"]["limitations"]))

        omitted_state = self._write_json(self.work / "omitted.json", {
            "databaseId": 99, "headSha": HEAD, "path": ".github/workflows/ci.yml",
            "jobs": [{"name": "test", "status": "completed", "conclusion": "success"}],
        })
        strict = ingest_gh_actions(omitted_state, expected_workflow=".github/workflows/ci.yml",
                                   require_explicit_run_state=True, **common)
        self.assertEqual(strict["receipts"][0]["body"]["result"]["outcome"], "partial")
        self.assertIn("gh_actions_run_state_missing", strict["receipts"][0]["body"]["limitations"])

    def test_gh_attestation_emits_observed_vs_expected_diagnostics(self):
        from assertide.adapters.gh_attestation import ingest_gh_attestation

        bad_att = self._write_json(
            self.work / "wrong-signer.json",
            make_gh_verify_json(self.artifact.read_bytes(), signer_digest=WRONG_SIGNER_DIGEST,
                                signer_uri="https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main"),
        )
        res = ingest_gh_attestation(
            bad_att, artifact_path=self.artifact, source_repo=SOURCE_REPO,
            signer_workflow=SIGNER_URI, signer_digest=SIGNER_DIGEST,
            subject_id=SOURCE_REPO, snapshot=SNAPSHOT, domain="release", environment="ci",
            quantifier="tested_cases", issuer="org-prov", origins=["origin:gh-attestation"],
            policy_digest="sha256:" + ("2" * 64), observed_at=AS_OF,
        )
        limits = res["receipts"][0]["body"]["limitations"]
        self.assertEqual(res["receipts"][0]["body"]["result"]["outcome"], "fail")
        self.assertIn("gh_attestation_signer_workflow_mismatch", limits)
        self.assertIn("gh_attestation_signer_digest_mismatch", limits)
        self.assertTrue(any("gh_attestation_observed_signer:" in x and "evil/repo" in x for x in limits))
        self.assertTrue(any("gh_attestation_observed_signer_digest:" in x and WRONG_SIGNER_DIGEST in x for x in limits))

    def test_bom_coherence_adapter_pass_stale_mismatch_and_obligation_barrier(self):
        from assertide.adapters import AdapterError
        from assertide.adapters.bom import ingest_bom_coherence
        from assertide.envelope import validate_envelope

        common = dict(
            artifact_path=self.artifact, repo=SOURCE_REPO, tag="v0.1.0",
            subject_id=SOURCE_REPO, snapshot=SNAPSHOT, domain="release", environment="ci",
            quantifier="tested_cases", issuer="org-bom", origins=["origin:bom"],
            policy_digest="sha256:" + ("3" * 64), observed_at=AS_OF,
            entries_key="libraries", artifact_name_field="tarball", artifact_digest_field="tarball_sha256",
        )
        res = ingest_bom_coherence(self.bundle / "bom.json", checksums_path=self.bundle / "SHA256SUMS", **common)
        body = res["receipts"][0]["body"]
        self.assertTrue(validate_envelope(body).valid_envelope)
        self.assertEqual(body["result"]["outcome"], "pass")
        self.assertTrue(body["result"]["checksums_verified"])

        # Stale BOM commit yields stale_revision.
        stale_bom = self._write_json(self.work / "stale-bom.json", {
            "libraries": [{**self.bom_doc["libraries"][0], "commit_sha": OTHER_COMMIT}],
        })
        stale = ingest_bom_coherence(stale_bom, **common)
        self.assertEqual(stale["receipts"][0]["body"]["result"]["outcome"], "stale_revision")

        # Tampered checksums yields fail.
        bad_sums = self.work / "BADSUMS"
        bad_sums.write_text(f"{'0' * 64}  {self.artifact.name}\n", encoding="utf-8")
        bad = ingest_bom_coherence(self.bundle / "bom.json", checksums_path=bad_sums, **common)
        self.assertEqual(bad["receipts"][0]["body"]["result"]["outcome"], "fail")
        self.assertFalse(bad["receipts"][0]["body"]["result"]["checksums_verified"])

        # Obligation barrier: cannot pose as suite_tests or build_provenance.
        for forbidden in ("suite_tests", "drift_gate", "build_provenance"):
            with self.assertRaises(AdapterError):
                ingest_bom_coherence(self.bundle / "bom.json", obligation=forbidden, **common)

    def test_release_check_one_shot_allow_and_fail_closed_cases(self):
        cfg = self.write_trust_config(self.work / "trust-config.json")
        prof = self.write_release_profile(self.work / "release-profile.json")
        out_case = self.work / "case-ok"

        proc = self.run_cli(
            0, "release-check",
            "--profile", prof,
            "--bundle-dir", self.bundle,
            "--trust-config", cfg,
            "--out-case", out_case,
            "--sign-issuer-key", f"org-ci={self.keys['ci'][0]}",
            "--sign-issuer-key", f"org-prov={self.keys['prov'][0]}",
            "--sign-issuer-key", f"org-bom={self.keys['bom'][0]}",
            "--format", "json",
        )
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["decision"], "allow")
        self.assertIsNone(verdict.get("owner_decision"))
        self.assertEqual(verdict["action_authority"], "none")
        self.assertEqual(verdict["open_obligations"], [])

        # Without signing keys, receipts remain advisory -> defer (exit 1), never auto-generates keys.
        out_unsigned = self.work / "case-unsigned"
        proc_adv = self.run_cli(
            1, "release-check",
            "--profile", prof, "--bundle-dir", self.bundle,
            "--trust-config", cfg, "--out-case", out_unsigned, "--format", "json",
        )
        adv_verdict = json.loads(proc_adv.stdout)
        self.assertEqual(adv_verdict["decision"], "defer")
        self.assertEqual(len(adv_verdict["advisory"]), 4)

        # Wrong workflow in ci-run.json blocks allow -> deny/defer (non-zero, ci_workflow open/failed).
        bad_bundle = self.work / "bad-bundle"
        shutil.copytree(self.bundle, bad_bundle)
        wrong_ci = dict(self.ci_run, path=".github/workflows/docs.yml", workflowName="Docs")
        self._write_json(bad_bundle / "ci-run.json", wrong_ci)
        out_bad = self.work / "case-wrong-wf"
        proc_bad = self.run_cli(
            2, "release-check",
            "--profile", prof, "--bundle-dir", bad_bundle,
            "--trust-config", cfg, "--out-case", out_bad,
            "--sign-issuer-key", f"org-ci={self.keys['ci'][0]}",
            "--sign-issuer-key", f"org-prov={self.keys['prov'][0]}",
            "--sign-issuer-key", f"org-bom={self.keys['bom'][0]}",
            "--format", "json",
        )
        bad_verdict = json.loads(proc_bad.stdout)
        self.assertEqual(bad_verdict["decision"], "deny")

        # Profile stored inside bundle_dir (candidate input area) must be refused fail-closed (exit 3).
        inside_prof = self.write_release_profile(self.bundle / "inside-profile.json")
        self.run_cli(
            3, "release-check",
            "--profile", inside_prof, "--bundle-dir", self.bundle,
            "--trust-config", cfg, "--out-case", self.work / "case-refused",
            "--format", "json",
        )

    def test_batch_release_check_aggregates_independent_dossiers_without_merging_verdicts(self):
        cfg = self.write_trust_config(self.work / "trust-batch.json")
        prof = self.write_release_profile(self.work / "prof-batch.json")
        bad_bundle = self.work / "bad-bundle-batch"
        shutil.copytree(self.bundle, bad_bundle)
        self._write_json(bad_bundle / "ci-run.json", dict(self.ci_run, path=".github/workflows/docs.yml", workflowName="Docs"))
        batch = self._write_json(self.work / "batch.json", {
            "schema": "assertide.release_batch/1",
            "trust_config": str(cfg),
            "releases": [
                {"id": "repo-ok", "profile": str(prof), "bundle_dir": str(self.bundle)},
                {"id": "repo-bad", "profile": str(prof), "bundle_dir": str(bad_bundle)},
            ],
        })
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "examples/release-bundle/batch_release_check.py"),
                "--batch", str(batch), "--out-root", str(self.work / "batch-out"),
                "--sign-issuer-key", f"org-ci={self.keys['ci'][0]}",
                "--sign-issuer-key", f"org-prov={self.keys['prov'][0]}",
                "--sign-issuer-key", f"org-bom={self.keys['bom'][0]}",
                "--format", "json",
            ],
            cwd=self.work, env=self.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        rep = json.loads(proc.stdout)
        self.assertIsNone(rep["owner_decision"])
        self.assertEqual(rep["action_authority"], "none")
        self.assertEqual(rep["counts"], {"allow": 1, "defer": 0, "deny": 1, "error": 0})
        by_id = {r["id"]: r for r in rep["rows"]}
        self.assertEqual(by_id["repo-ok"]["decision"], "allow")
        self.assertEqual(by_id["repo-bad"]["decision"], "deny")
        self.assertNotEqual(by_id["repo-ok"]["verdict_id"], by_id["repo-bad"]["verdict_id"])


if __name__ == "__main__":
    unittest.main()
