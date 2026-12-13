"""Keelpin compatibility across the standalone and live producer paths."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from assertide import admit_dossier, evidence_id, jcs_bytes, judge_dossier, load_trust_policy, sha256_bytes
from assertide.keelpin import PREDICATE, PREDICATE_V2, PROFILE, PROFILE_V2, matrix_obligation, native_problem, vote
from assertide.trust import find_ssh_keygen


ROOT = Path(__file__).resolve().parents[1]
SIBLING = ROOT.parent / "keelpin"
EXAMPLE = SIBLING / "examples/python-pip-upgrade"
ENTRYPOINT = SIBLING / "scripts/keelpin"
NOW = "2026-12-11T12:00:00Z"
HEAD = "git:sha1:" + "1" * 40
LIMIT = "Applies only to the tested matrix."


def fixture(status="preservato", completion="completed", reason="property_preserved", mode="compare"):
    lock = {
        "schema": "keelpin.lock/1", "dependency": {"name": "invoice-calc"}, "ecosystem": "python",
        "package_manager": "pip", "pinned_versions": [{"version": v} for v in ("1.0.0", "1.0.2")],
    }
    ecosystem = {"dependency": "invoice-calc", "ecosystem": "python", "package_manager": "pip"}
    row = {"environment": "py3-any", "property_id": "vat-tie", "status": status, "reason": reason}
    if mode == "compare":
        version_scope = {"base_version": "1.0.0", "candidate_version": "1.0.2"}
        row.update(base={"version": "1.0.0"}, candidate={"version": "1.0.2"})
    else:
        version_scope = {"supported_versions": ["1.0.0"], "workarounds": ["rounding-fallback"]}
        row.update(version="1.0.0", workaround_id="rounding-fallback")
    counts = {name: int(name == status) for name in ("preservato", "modificato", "non verificato")}
    removable = (status == "preservato") if mode == "delete-check" else None
    lock_bytes = jcs_bytes(lock)
    lock_digest = sha256_bytes(lock_bytes)
    execution = {"runtime": "3.11"}
    report = {
        "schema": f"keelpin.{mode}/1", "mode": mode, "owner_decision": None, "action_authority": "none",
        "scope": dict(ecosystem, **version_scope, quantifier="tested_cases", environments=["py3-any"]),
        "consumer": {"candidate_snapshot" if mode == "compare" else "snapshot": HEAD, "lock_sha256": lock_digest},
        "execution_manifest": execution, "completion_state": completion, "limitations": [LIMIT],
        "matrix": [row], "summary": {
            "counts": counts, "total_cells": 1, "overall_status": status,
            "removable_on_tested_matrix": removable,
        },
        "verifier": {"checked": True, "ok": True, "errors": []},
    }
    report_bytes = jcs_bytes(report)
    body = {
        "schema": "evidence/1", "profile": PROFILE, "issuer": "keelpin-ci", "observed_at": NOW,
        "valid_until": None, "origins": ["runner:keelpin"], "assumptions": [], "deps": [],
        "subject": {"id": "invoice", "snapshot": HEAD, "scope": {
            "domain": "dependency_compatibility", "environment": "py3-any", "quantifier": "tested_cases"}},
        "context": {"policy": lock_digest, "execution": sha256_bytes(jcs_bytes(execution))},
        "native": [{"role": role, "media_type": "application/json", "digest": sha256_bytes(data)}
                   for role, data in (("lock", lock_bytes), ("report", report_bytes))],
        "limitations": [LIMIT],
        "result": dict(ecosystem, mode=mode, overall_status=status, completion_state=completion, counts=counts,
                       verified_cells=[] if status == "non verificato" else [row],
                       unverified_cells=[row] if status == "non verificato" else [],
                       removable_on_tested_matrix=removable, owner_decision=None, action_authority="none",
                       material_limits=[LIMIT]),
    }
    return body, lock_bytes, report_bytes


class KeelpinEvidenceInteropTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT, prefix=".keelpin-interop-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.env = os.environ | {name: str(self.root) for name in ("TMPDIR", "TMP", "TEMP")}

    def run_command(self, command, *args, **kwargs):
        return subprocess.run([sys.executable, "-B", str(command), *map(str, args)], cwd=ROOT, env=self.env,
                              capture_output=True, timeout=60, **kwargs)

    def key(self):
        key = self.root / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        return key

    def judge(self, data, *, signed=False, runner=True, marked_runner=True, obligation=None, **options):
        body, lock, report = data
        (self.root / "lock.json").write_bytes(lock)
        (self.root / "report.json").write_bytes(report)
        identifier = evidence_id(body)
        carrier = dict(id=identifier, body=body, artifact_paths={"lock": "lock.json", "report": "report.json"},
                       runner_attested=marked_runner)
        issuer = {"principals": ["keelpin-ci"], "public_keys": [], "allowed_profiles": [PROFILE],
                  "runner_attested_profiles": [PROFILE]}
        if signed:
            key = self.key()
            issuer["public_keys"] = [dict(key_id="interop", algorithm="ssh-ed25519",
                                          key=key.with_suffix(".pub").read_text().strip())]
            carrier["signature"] = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "evidence/1"],
                input=f"evidence/1:{identifier}".encode("ascii"), check=True, capture_output=True,
            ).stdout
        policy = dict(policy_id="p", predicate=PREDICATE, required_obligations=[obligation or matrix_obligation(body)],
                      min_independent_origins=1, allow_scope_inclusion=True, required_status="established")
        policy_bytes = jcs_bytes(policy)
        trust = load_trust_policy(jcs_bytes(dict(
            schema="assertide.trust/1", trust_root_id="test", allowed_algorithms=["ssh-ed25519"],
            trusted_origins=["runner:keelpin"], pinned_policy_digest=sha256_bytes(policy_bytes),
            issuers={"keelpin-ci": issuer},
        )))
        subject = deepcopy(body["subject"])
        subject["scope"]["quantifier"] = options.pop("quantifier", "tested_cases")
        subject["scope"]["environment"] = options.pop("environment", "py3-any")
        subject["snapshot"] = options.pop("snapshot", HEAD)
        claim = dict(claim_id="claim", as_of=NOW, subject=subject, predicate=PREDICATE, **options)
        # Pin the signature verifier's scratch directory inside this checkout.
        original_dir = tempfile.tempdir
        tempfile.tempdir = str(self.root)
        try:
            dossier = admit_dossier([carrier], trust, artifacts_dir=self.root, allow_runner_attested=runner,
                                    ssh_keygen_path=find_ssh_keygen())
            return judge_dossier(dossier, jcs_bytes(claim), policy_bytes, trust), dossier
        finally:
            tempfile.tempdir = original_dir

    @unittest.skipUnless(find_ssh_keygen(), "OpenSSH ssh-keygen not installed")
    def test_signed_preservation_allows_only_epistemic_claim(self):
        result, dossier = self.judge(fixture(), signed=True, runner=False)
        self.assertEqual(len(dossier.admissible), 1)
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["action_authority"], "none")
        self.assertEqual(result["verdict"]["subject"]["scope"]["quantifier"], "tested_cases")

    def test_exact_coverage_scope_and_mandate(self):
        for options, reason in (
            ({"quantifier": "universal"}, "scope_escalation"),
            ({"environment": "different"}, "missing_required_obligation"),
            ({"snapshot": "git:sha1:" + "2" * 40}, "stale_snapshot"),
            ({"requested_authority": "upgrade"}, "missing_mandate"),
            ({"obligation": "other-locked-matrix"}, "missing_run_evidence"),
        ):
            with self.subTest(reason=reason):
                result, _ = self.judge(fixture(), **options)
                self.assertEqual(result["decision"], "defer")
                self.assertIn(reason, result["reasons"])

    def test_completion_and_behavior_votes_fail_closed(self):
        for status, completion, native_reason, verdict, reason in (
            ("modificato", "completed", "property_regressed", "deny", "keelpin_behavior_modified"),
            ("non verificato", "completed", "probe_failed", "defer", "keelpin_not_verified"),
            ("non verificato", "completed", "baseline_not_demonstrated", "defer", "baseline_not_demonstrated"),
            ("non verificato", "completed", "unattributable_consumer_change", "defer",
             "unattributable_consumer_change"),
            ("preservato", "partial", "property_preserved", "defer", "keelpin_incomplete"),
            ("modificato", "failed", "property_regressed", "defer", "keelpin_incomplete"),
            ("preservato", "safely_aborted", "property_preserved", "defer", "keelpin_incomplete"),
        ):
            with self.subTest(status=status, reason=reason):
                result, _ = self.judge(fixture(status, completion, native_reason))
                self.assertEqual(result["decision"], verdict)
                self.assertIn(reason, result["reasons"])
                self.assertFalse(any(dep["rel"] == "supports" for dep in result["verdict"]["deps"]))
                self.assertEqual(any(dep["rel"] == "contradicts" for dep in result["verdict"]["deps"]), verdict == "deny")

    def test_unsigned_without_protected_runner_and_native_mismatch(self):
        data = fixture()
        for options in ({"runner": False}, {"marked_runner": False}):
            result, dossier = self.judge(data, **options)
            self.assertEqual(result["decision"], "defer")
            self.assertEqual(dossier.advisory, (evidence_id(data[0]),))
        data[0]["limitations"] = ["Not the producer's limitation."]
        result, dossier = self.judge(data)
        self.assertEqual(dossier.quarantined, (evidence_id(data[0]),))
        self.assertIn("keelpin_native_projection_mismatch", result["reasons"])

    def test_delete_check_support_does_not_authorize_deletion(self):
        data = fixture(mode="delete-check")
        result, _ = self.judge(data)
        self.assertEqual(result["decision"], "allow")
        self.assertIsNone(data[0]["result"]["owner_decision"])
        self.assertEqual(result["action_authority"], "none")
        result, _ = self.judge(data, requested_authority="delete")
        self.assertIn("missing_mandate", result["reasons"])
        self.assertEqual(result["decision"], "defer")

    def test_import_bare_jsonl_and_reject_wrong_declared_id(self):
        body, _, _ = fixture()
        identifier = evidence_id(body)
        source = self.root / "evidence.jsonl"
        source.write_bytes(jcs_bytes(body) + b"\n\n" + jcs_bytes(dict(id=identifier, body=body)) + b"\n")
        result = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", source, "--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["classification"], "advisory")
        self.assertEqual([row["id"] for row in out["receipts"]], [identifier, identifier])
        self.assertTrue(all(row["body"]["origins"] == body["origins"] and not row["runner_attested"]
                            for row in out["receipts"]))
        source.write_bytes(jcs_bytes(dict(id="sha256:" + "0" * 64, body=body)))
        result = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", source, "--json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout)["receipts"], [])

    def test_keelpin_v2_jcs_golden_from_node(self):
        path = ROOT / "evals/vectors/keelpin-v2/jcs-golden.json"
        fixture_path = SIBLING / "evals/fixtures/delete_v2/jcs-golden.json"
        vector = json.loads(path.read_bytes())
        if fixture_path.is_file():
            self.assertEqual(path.read_bytes(), fixture_path.read_bytes())
        self.assertEqual(jcs_bytes(vector["value"]), vector["canonical"].encode())
        self.assertEqual(sha256_bytes(jcs_bytes(vector["value"])), vector["digest"])

    @unittest.skipUnless((SIBLING / "keelpin_enterprise/compat_v2.py").is_file(), "requires sibling Keelpin Enterprise")
    def test_live_v2_exact_sets_and_external_plan(self):
        fixtures = SIBLING / "evals/fixtures"
        repo = self.root / "consumer"
        shutil.copytree(fixtures / "delete_v2/rounding", repo)
        reference = fixtures / "delete_check/case_02_still_needed_entrypoints"
        shutil.copyfile(reference / "pyproject.toml", repo / "pyproject.toml")
        lock_data = json.loads((reference / "behavior.lock.json").read_bytes())
        prop = lock_data["properties"][0]
        prop["fixture"] = {"path": "observe.py", "sha256": sha256_bytes((repo / "observe.py").read_bytes()),
                           "entrypoint": "observe"}
        prop["inputs"] = {"amount": "2.225", "variant": "redundant"}
        prop["comparison"]["expected"] = "2.23"
        lock_data["workarounds"] = [{
            "id": wid, "code_ref": "consumer_app.py:enabled", "protected_properties": [prop["id"]],
            "selectors": {"kind": "env_vars", "with_workaround": {key: "1"}, "without_workaround": {key: "0"}},
        } for wid, key in (("wa-a", "WA_A"), ("wa-b", "WA_B"))]
        lock = repo / "behavior.lock.json"
        lock.write_bytes(jcs_bytes(lock_data))
        outputs = []
        for i, members in enumerate((["wa-a"], ["wa-b"], ["wa-a", "wa-b"])):
            plan = self.root / f"plan-{i}.json"
            plan.write_bytes(jcs_bytes({"schema": "keelpin.removal-plan/1", "removal_sets": [{"members": members}]}))
            report = self.root / f"report-{i}.json"
            result = self.run_command(ENTRYPOINT, "delete-check", "--schema-version", "2", "--repo", repo,
                                      "--lock", lock.name, "--find-links", fixtures / "wheelhouse", "--removal-plan",
                                      plan, "--cache-dir", self.root / "cache", "--out", report, "--json")
            self.assertEqual(result.returncode, 2 if i == 2 else 0, result.stderr)
            source = self.root / f"carrier-{i}.json"
            opts = ("--issuer", "keelpin-ci", "--subject-id", "invoice", "--observed-at", NOW,
                    "--origin", "runner:keelpin", "--report", report, "--lock", lock)
            denied = self.run_command(ENTRYPOINT, "export-evidence", *opts)
            self.assertNotEqual(denied.returncode, 0)
            result = self.run_command(ENTRYPOINT, "export-evidence", *opts, "--plan", plan, "--out", source)
            self.assertEqual(result.returncode, 0, result.stderr)
            carrier = json.loads(source.read_bytes())
            body = carrier["body"]
            self.assertEqual(body["profile"], PROFILE_V2)
            self.assertEqual(carrier["id"], evidence_id(body))
            raw = {name: path.read_bytes() for name, path in (("lock", lock), ("plan", plan), ("report", report))}
            self.assertIsNone(native_problem(body, raw))
            self.assertIsNotNone(native_problem(body, {"lock": raw["lock"], "report": raw["report"]}))
            self.assertEqual(vote(body)[1], "keelpin_behavior_modified" if i == 2 else "supports")
            downgraded = {**body, "profile": PROFILE}
            self.assertIsNotNone(native_problem(downgraded, raw))
            tampered = deepcopy(body)
            tampered["limitations"] = ["less restrictive"]
            self.assertIsNotNone(native_problem(tampered, raw))
            outputs.append(carrier | {"artifact_paths": {"lock": lock.relative_to(self.root).as_posix(),
                                                         "report": report.name, "plan": plan.name},
                                      "runner_attested": True})
        joint = outputs[-1]["body"]
        keys = [matrix_obligation(c["body"]) for c in outputs]
        self.assertEqual(len(set(keys)), 3)
        policy = jcs_bytes(dict(policy_id="p", predicate=PREDICATE_V2, required_obligations=[keys[-1]],
                                min_independent_origins=1, allow_scope_inclusion=False, required_status="established"))
        trust = load_trust_policy(jcs_bytes({
            "schema": "assertide.trust/1", "trust_root_id": "test", "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": ["runner:keelpin"], "pinned_policy_digest": sha256_bytes(policy),
            "issuers": {"keelpin-ci": {"principals": ["keelpin-ci"], "public_keys": [],
                                      "allowed_profiles": [PROFILE_V2], "runner_attested_profiles": [PROFILE_V2]}},
        }))
        claim = jcs_bytes(dict(claim_id="claim", as_of=NOW, subject=joint["subject"], predicate=PREDICATE_V2))
        singles = admit_dossier(outputs[:2], trust, artifacts_dir=self.root, allow_runner_attested=True)
        self.assertEqual(set(singles.admissible), {o["id"] for o in outputs[:2]})
        self.assertEqual(judge_dossier(singles, claim, policy, trust)["decision"], "defer")
        all_cases = admit_dossier(outputs, trust, artifacts_dir=self.root, allow_runner_attested=True)
        verdict = judge_dossier(all_cases, claim, policy, trust)
        self.assertEqual(verdict["decision"], "deny")
        self.assertEqual(verdict["action_authority"], "none")

    @unittest.skipUnless(ENTRYPOINT.is_file() and (EXAMPLE / "wheelhouse").is_dir() and find_ssh_keygen(),
                         "requires sibling Keelpin offline fixtures and OpenSSH")
    def test_live_compare_export_sign_review(self):
        script = ROOT / "scripts/assertide"
        lock = EXAMPLE / "behavior.lock.json"
        key = self.key()
        for version, native_exit, native_verdict, review_exit, verdict in (
            ("1.0.2", 0, "preservato", 0, "allow"),
            ("1.0.1", 2, "modificato", 2, "deny"),
        ):
            with self.subTest(version=version):
                native = self.run_command(ENTRYPOINT, "compare", "--repo", EXAMPLE, "--lock", lock.name,
                                          "--find-links", EXAMPLE / "wheelhouse", "--base-version", "1.0.0",
                                          "--candidate-version", version, "--cache-dir", self.root / "cache",
                                          "--format", "json")
                self.assertEqual(native.returncode, native_exit, native.stderr)
                report, source = self.root / f"{version}-report.json", self.root / f"{version}-receipt.json"
                report.write_bytes(native.stdout)
                exported = self.run_command(ENTRYPOINT, "export-evidence", "--report", report, "--lock", lock,
                                            "--issuer", "keelpin-ci", "--subject-id", "invoice", "--observed-at",
                                            NOW, "--origin", "runner:keelpin", "--out", source)
                self.assertEqual(exported.returncode, 0, exported.stderr)
                producer = json.loads(source.read_bytes())
                body = producer["body"]
                self.assertEqual(body["result"]["overall_status"], native_verdict)
                self.assertEqual(body["result"]["verified_cells"], json.loads(native.stdout)["matrix"])
                self.assertEqual(producer["id"], evidence_id(body))
                imported = self.run_command(script, "ingest", "keelpin-evidence", source, "--json")
                self.assertEqual(imported.returncode, 1, imported.stderr)
                obligation = json.loads(imported.stdout)["matrix_obligations"][producer["id"]]
                case = self.root / version
                initialized = self.run_command(script, "init", "--out", case, "--subject", "invoice",
                                               "--snapshot", body["subject"]["snapshot"], "--as-of", NOW,
                                               "--domain", "dependency_compatibility", "--environment", "py3-any",
                                               "--predicate", PREDICATE, "--obligation", obligation,
                                               "--issuer", "keelpin-ci", "--origin", "runner:keelpin",
                                               "--pubkey", key.with_suffix(".pub"), "--principal", "keelpin-ci")
                self.assertEqual(initialized.returncode, 0, initialized.stderr)
                bundle = case / "receipts.json"
                signature_options = []
                if native_exit:
                    sig = self.root / "producer.sig"
                    sig.write_bytes(subprocess.run(
                        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "evidence/1"],
                        input=f"evidence/1:{producer['id']}".encode("ascii"), check=True, capture_output=True,
                    ).stdout)
                    signature_options = ["--sig", sig, "--principal", "keelpin-ci"]
                staged = self.run_command(script, "ingest", "keelpin-evidence", source, "--report", report,
                                          "--lock", lock, "--case", case, "--stage", "--append-bundle", bundle,
                                          "--allow-advisory", "--json", *signature_options)
                self.assertEqual(staged.returncode, 0, staged.stderr)
                self.assertEqual(json.loads(staged.stdout)["classification"], "advisory")
                carrier = json.loads(bundle.read_bytes())[0]
                self.assertEqual(carrier["id"], producer["id"])
                self.assertEqual(bool(carrier["signature_b64"]), bool(signature_options))
                if not signature_options:
                    signed = self.run_command(script, "sign", "--case", case, "--key", key)
                    self.assertEqual(signed.returncode, 0, signed.stderr)
                reviewed = self.run_command(script, "review", "--case", case, "--format", "json")
                self.assertEqual(reviewed.returncode, review_exit, reviewed.stderr + reviewed.stdout)
                result = json.loads(reviewed.stdout)
                self.assertEqual(result["decision"], verdict)
                self.assertEqual(result["action_authority"], "none")
