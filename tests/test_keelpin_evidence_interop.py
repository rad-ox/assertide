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


def _resolve_keelpin_repo() -> Path:
    if env := os.environ.get("KEELPIN_REPO"):
        return Path(env)
    return ROOT.parent / "keelpin"


SIBLING = _resolve_keelpin_repo()
EXAMPLE = SIBLING / "examples/python-pip-upgrade"
ENTRYPOINT = SIBLING / "scripts/keelpin"
NOW = "2026-12-11T12:00:00Z"
HEAD = "git:sha1:" + "1" * 40
LIMIT = "Applies only to the tested matrix."


def _keelpin_doctor(edition: str) -> dict | None:
    if not ENTRYPOINT.is_file():
        return None
    env = os.environ | {"KEELPIN_EDITION": edition, "PYTHONDONTWRITEBYTECODE": "1"}
    res = subprocess.run(
        [sys.executable, "-B", str(ENTRYPOINT), "doctor", "--json"],
        cwd=ROOT, env=env, capture_output=True, timeout=30, check=False,
    )
    if res.returncode != 0:
        return None
    try:
        return json.loads(res.stdout)
    except ValueError:
        return None


def fixture_v2_body(members: list[str], *, status: str = "preservato", completion: str = "completed") -> dict:
    """Build a standalone schema-valid keelpin.compat@2 body for an exact removal set."""
    members_sorted = sorted(members)
    lock_digest = sha256_bytes(jcs_bytes({"schema": "keelpin.lock/1", "members_pool": ["wa-a", "wa-b"]}))
    exec_digest = sha256_bytes(jcs_bytes({"runtime": "3.11"}))
    report_digest = sha256_bytes(jcs_bytes({"schema": "keelpin.delete-check/2", "members": members_sorted, "status": status}))
    plan_digest = sha256_bytes(jcs_bytes({"schema": "keelpin.removal-plan/1", "removal_sets": [{"members": members_sorted}]}))
    removal_set_id = sha256_bytes(jcs_bytes(["keelpin.removal-set/1", members_sorted]))
    plan_identity = sha256_bytes(jcs_bytes(["keelpin.plan/2", [removal_set_id]]))
    pair_digest = sha256_bytes(jcs_bytes(["pair", members_sorted]))
    comp_digest = sha256_bytes(jcs_bytes({"op": "eq", "expected": "2.23"}))
    inputs_digest = sha256_bytes(jcs_bytes({"amount": "2.225"}))
    coord = jcs_bytes([removal_set_id, "py3-any", "vat-tie", "1.0.0", pair_digest, comp_digest, inputs_digest]).decode("utf-8")
    question = [
        "keelpin.matrix-obligation/2", "delete-check", HEAD, sha256_bytes(b"tree"),
        lock_digest, sha256_bytes(b"support-policy"), plan_identity, sha256_bytes(b"coverage-plan"),
        sha256_bytes(b"activation-req"), sha256_bytes(b"controls"), exec_digest, [coord],
    ]
    matrix_ob = PROFILE_V2 + ":" + sha256_bytes(jcs_bytes(question))
    row = {
        "removal_set_id": removal_set_id, "version": "1.0.0", "environment": "py3-any",
        "property_id": "vat-tie", "status": status, "change_kind": "none" if status == "preservato" else "value_changed",
        "reason": "property_preserved" if status == "preservato" else "property_regressed",
        "with_observation_ref": sha256_bytes(b"with"), "without_observation_ref": sha256_bytes(b"without"),
        "with_attempted": True, "without_attempted": True, "with_observed": True, "without_observed": True,
        "with_holds": True, "without_holds": status == "preservato", "with_value": "2.23",
        "without_value": "2.23" if status == "preservato" else "2.22",
    }
    counts = {name: int(name == status) for name in ("preservato", "modificato", "non verificato")}
    verified = [] if status == "non verificato" else [row]
    unverified = [row] if status == "non verificato" else []
    body = {
        "schema": "evidence/1", "profile": PROFILE_V2, "issuer": "keelpin-ci", "observed_at": NOW,
        "valid_until": None, "origins": ["runner:keelpin"], "assumptions": [], "deps": [],
        "subject": {"id": "invoice", "snapshot": HEAD, "scope": {
            "domain": "dependency_compatibility", "environment": "py3-any", "quantifier": "tested_cases"}},
        "context": {"policy": lock_digest, "execution": exec_digest},
        "native": sorted([
            {"role": "lock", "media_type": "application/json", "digest": lock_digest},
            {"role": "plan", "media_type": "application/json", "digest": plan_digest},
            {"role": "report", "media_type": "application/json", "digest": report_digest},
        ], key=lambda item: (item["role"], item["digest"])),
        "limitations": [LIMIT],
        "result": {
            "mode": "delete-check", "predicate": PREDICATE_V2,
            "ecosystem": "python", "package_manager": "pip", "dependency": "invoice-calc",
            "plan_identity": plan_identity, "matrix_obligation": matrix_ob, "obligation_spec": question,
            "materialized_variant_manifest_digest": sha256_bytes(b"variants"),
            "coverage": {
                "declared": 1, "pinned": 1, "required": 1, "requested": 1, "excluded": 0,
                "executed": 1, "conclusive": len(verified), "unverified": len(unverified),
                "required_missing": 0, "policy_coverage": "complete",
            },
            "removal_sets": [{
                "removal_set_id": removal_set_id, "members": members_sorted,
                "activation": {"policy_satisfied": True, "assessment": "observed_activation"},
            }],
            "activation_summary": {"requirement_satisfied": True, "control_cells": 1, "unobserved_sets": []},
            "verified_cells": verified, "unverified_cells": unverified,
            "overall_status": status, "check_status": status, "counts": counts,
            "completion_state": completion, "material_limits": [LIMIT],
            "owner_decision": None, "action_authority": "none", "quantifier": "tested_cases",
        },
    }
    return body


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

    def run_command(self, command, *args, env_override=None, **kwargs):
        env = self.env | (env_override or {})
        return subprocess.run([sys.executable, "-B", str(command), *map(str, args)], cwd=ROOT, env=env,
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
        source.write_bytes(
            jcs_bytes(body) + b"\n\n"
            + jcs_bytes(dict(id=identifier, body=body)) + b"\n"
            + jcs_bytes(dict(id=identifier, body=body, advisory=True, custody="none")) + b"\n"
        )
        result = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", source, "--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["classification"], "advisory")
        self.assertEqual([row["id"] for row in out["receipts"]], [identifier, identifier, identifier])
        self.assertTrue(all(row["body"]["origins"] == body["origins"] and not row["runner_attested"]
                            for row in out["receipts"]))
        # Invalid carrier metadata (custody="none" claiming advisory=False) must be quarantined.
        source.write_bytes(jcs_bytes(dict(id=identifier, body=body, advisory=False, custody="none")))
        result = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", source, "--json")
        self.assertEqual(result.returncode, 2, result.stderr)
        source.write_bytes(jcs_bytes(dict(id="sha256:" + "0" * 64, body=body)))
        result = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", source, "--json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout)["receipts"], [])

    def test_standalone_v2_exact_removal_set_vs_different_set_without_sibling(self):
        """Edition matrix [absent]: public @2 fixtures enforce exact removal-set binding."""
        from assertide.envelope import validate_envelope

        body_a = fixture_v2_body(["wa-a"], status="preservato")
        body_b = fixture_v2_body(["wa-b"], status="preservato")
        body_ab = fixture_v2_body(["wa-a", "wa-b"], status="modificato")
        for label, body in (("set-a", body_a), ("set-b", body_b), ("set-ab", body_ab)):
            with self.subTest(fixture=label):
                checked = validate_envelope(body, declared_id=evidence_id(body))
                self.assertTrue(checked.valid_envelope and checked.known_profile, checked.errors)
        ob_a = matrix_obligation(body_a)
        ob_b = matrix_obligation(body_b)
        ob_ab = matrix_obligation(body_ab)
        self.assertEqual(len({ob_a, ob_b, ob_ab}), 3)
        self.assertEqual(vote(body_a), (ob_a, "supports"))
        self.assertEqual(vote(body_b), (ob_b, "supports"))
        self.assertEqual(vote(body_ab), (ob_ab, "keelpin_behavior_modified"))

        # Free advisory carrier wrapping @2 stays advisory at ingest and NEVER becomes admissible unsigned.
        carrier_a_path = self.root / "v2-a.json"
        carrier_a_path.write_bytes(jcs_bytes({
            "id": evidence_id(body_a), "body": body_a, "advisory": True, "custody": "none",
        }))
        imported = self.run_command(ROOT / "scripts/assertide", "ingest", "keelpin-evidence", carrier_a_path, "--json")
        self.assertEqual(imported.returncode, 1, imported.stderr)
        out = json.loads(imported.stdout)
        self.assertEqual(out["classification"], "advisory")
        self.assertEqual(out["matrix_obligations"][evidence_id(body_a)], ob_a)
        self.assertIsNone(out["owner_decision"])
        self.assertEqual(out["action_authority"], "none")

        # Valid receipt for set B cannot satisfy an obligation pinned to set A (nor set A+B satisfy {A,B}).
        for target_ob, supplied in ((ob_a, [body_b]), (ob_ab, [body_a, body_b])):
            with self.subTest(target=target_ob):
                policy = jcs_bytes(dict(
                    policy_id="p-v2", predicate=PREDICATE_V2, required_obligations=[target_ob],
                    min_independent_origins=1, allow_scope_inclusion=False, required_status="established",
                ))
                trust = load_trust_policy(jcs_bytes({
                    "schema": "assertide.trust/1", "trust_root_id": "test", "allowed_algorithms": [],
                    "trusted_origins": ["runner:keelpin"], "pinned_policy_digest": sha256_bytes(policy),
                    "issuers": {"keelpin-ci": {
                        "principals": ["keelpin-ci"], "public_keys": [],
                        "allowed_profiles": [PROFILE_V2], "runner_attested_profiles": [PROFILE_V2],
                    }},
                }))
                claim = jcs_bytes(dict(claim_id="claim", as_of=NOW, subject=body_a["subject"], predicate=PREDICATE_V2))
                # Unsigned advisory carriers without native bindings stay advisory -> defer.
                entries = [{"id": evidence_id(b), "body": b, "artifact_paths": {}, "runner_attested": False} for b in supplied]
                dossier = admit_dossier(entries, trust, artifacts_dir=self.root, allow_runner_attested=True)
                verdict = judge_dossier(dossier, claim, policy, trust)
                self.assertEqual(verdict["decision"], "defer")
                self.assertEqual(verdict["open_obligations"], [target_ob])

    def test_keelpin_v2_jcs_golden_from_node(self):
        path = ROOT / "evals/vectors/keelpin-v2/jcs-golden.json"
        fixture_path = SIBLING / "evals/fixtures/delete_v2/jcs-golden.json"
        vector = json.loads(path.read_bytes())
        if fixture_path.is_file():
            self.assertEqual(path.read_bytes(), fixture_path.read_bytes())
        self.assertEqual(jcs_bytes(vector["value"]), vector["canonical"].encode())
        self.assertEqual(sha256_bytes(jcs_bytes(vector["value"])), vector["digest"])

    @unittest.skipUnless(ENTRYPOINT.is_file() and (SIBLING / "evals/fixtures/delete_v2/rounding").is_dir(),
                         "requires sibling Keelpin delete_v2 fixtures (set KEELPIN_REPO=/path/to/keelpin)")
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
            outputs.append({"id": carrier["id"], "body": body,
                            "artifact_paths": {"lock": lock.relative_to(self.root).as_posix(),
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

    @unittest.skipUnless(ENTRYPOINT.is_file() and (EXAMPLE / "wheelhouse").is_dir(),
                         "requires sibling Keelpin offline fixtures (set KEELPIN_REPO=/path/to/keelpin)")
    def test_edition_matrix_free_advisory_and_kp_e004_guard(self):
        """Edition matrix [Free]: doctor capabilities, unsigned advisory @1/@2 export+verify, and KP-E004 on signing."""
        doctor = _keelpin_doctor("free")
        self.assertIsNotNone(doctor, "keelpin doctor --json failed in Free mode")
        self.assertEqual(doctor["edition"], "free")
        self.assertIn("export-evidence-advisory", doctor["capabilities"])
        self.assertIn("verify-evidence-advisory", doctor["capabilities"])
        self.assertNotIn("export-evidence-signed", doctor["capabilities"])

        free_env = {"KEELPIN_EDITION": "free"}
        script = ROOT / "scripts/assertide"
        lock = EXAMPLE / "behavior.lock.json"
        native = self.run_command(ENTRYPOINT, "compare", "--repo", EXAMPLE, "--lock", lock.name,
                                  "--find-links", EXAMPLE / "wheelhouse", "--base-version", "1.0.0",
                                  "--candidate-version", "1.0.2", "--cache-dir", self.root / "cache-free",
                                  "--format", "json", env_override=free_env)
        self.assertEqual(native.returncode, 0, native.stderr)
        report, source = self.root / "free-report.json", self.root / "free-receipt.json"
        report.write_bytes(native.stdout)

        # Free unsigned advisory export succeeds with advisory=true, custody="none".
        exported = self.run_command(
            ENTRYPOINT, "export-evidence", "--report", report, "--lock", lock,
            "--issuer", "keelpin-ci", "--subject-id", "invoice", "--observed-at", NOW,
            "--origin", "runner:keelpin", "--out", source, env_override=free_env,
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        producer = json.loads(source.read_bytes())
        self.assertTrue(producer["advisory"])
        self.assertEqual(producer["custody"], "none")
        self.assertEqual(producer["id"], evidence_id(producer["body"]))
        self.assertIsNone(producer["body"]["result"]["owner_decision"])
        self.assertEqual(producer["body"]["result"]["action_authority"], "none")

        # Free offline verify-evidence succeeds in advisory mode.
        verified = self.run_command(
            ENTRYPOINT, "verify-evidence", "--receipt", source, "--report", report, "--lock", lock,
            env_override=free_env,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        vdoc = json.loads(verified.stdout)
        self.assertTrue(vdoc["advisory"])
        self.assertEqual(vdoc["custody"], "none")

        # Requesting Enterprise signing or custody in Free MUST fail with KP-E004.
        dummy_key = self.root / "dummy.key"
        dummy_key.write_text("unused", encoding="utf-8")
        for extra_args in (
            ("export-evidence", "--report", report, "--lock", lock, "--issuer", "keelpin-ci",
             "--subject-id", "invoice", "--observed-at", NOW, "--origin", "runner:keelpin",
             "--sign-key", dummy_key, "--out", self.root / "denied1.json"),
            ("export-evidence", "--report", report, "--lock", lock, "--issuer", "keelpin-ci",
             "--subject-id", "invoice", "--observed-at", NOW, "--origin", "runner:keelpin",
             "--custody", "sshsig", "--out", self.root / "denied2.json"),
            ("verify-evidence", "--receipt", source, "--report", report, "--lock", lock, "--require-signed"),
        ):
            with self.subTest(enterprise_flag=extra_args[0] + ":" + str(extra_args[-1])):
                denied = self.run_command(ENTRYPOINT, *extra_args, env_override=free_env)
                self.assertEqual(denied.returncode, 2, denied.stderr)
                self.assertIn(b"KP-E004", denied.stderr)

        # Assertide ingests the Free carrier as advisory and never promotes it silently to signed trust.
        imported = self.run_command(script, "ingest", "keelpin-evidence", source, "--report", report, "--lock", lock, "--json")
        self.assertEqual(imported.returncode, 1, imported.stderr)
        out = json.loads(imported.stdout)
        self.assertEqual(out["classification"], "advisory")
        self.assertEqual(out["receipts"][0]["id"], producer["id"])
        self.assertIsNone(out["receipts"][0]["signature_b64"])
        self.assertFalse(out["receipts"][0]["runner_attested"])

    @unittest.skipUnless(ENTRYPOINT.is_file() and (EXAMPLE / "wheelhouse").is_dir() and find_ssh_keygen(),
                         "requires sibling Keelpin offline fixtures and OpenSSH (set KEELPIN_REPO=/path/to/keelpin)")
    def test_edition_matrix_enterprise_signed_export_and_review(self):
        """Edition matrix [Enterprise]: doctor capabilities, signed SSHSIG export, and Assertide allow/deny."""
        doctor = _keelpin_doctor("enterprise")
        if doctor is None or "export-evidence-signed" not in doctor.get("capabilities", ()):
            self.skipTest("Sibling Keelpin Enterprise signing capability not available")
        self.assertEqual(doctor["edition"], "enterprise")
        ent_env = {"KEELPIN_EDITION": "enterprise"}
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
                                          "--candidate-version", version, "--cache-dir", self.root / "cache-ent",
                                          "--format", "json", env_override=ent_env)
                self.assertEqual(native.returncode, native_exit, native.stderr)
                report = self.root / f"ent-{version}-report.json"
                source = self.root / f"ent-{version}-receipt.json"
                sig = self.root / f"ent-{version}-receipt.sig"
                report.write_bytes(native.stdout)
                exported = self.run_command(
                    ENTRYPOINT, "export-evidence", "--report", report, "--lock", lock,
                    "--issuer", "keelpin-ci", "--subject-id", "invoice", "--observed-at", NOW,
                    "--origin", "runner:keelpin", "--sign-key", key, "--sig-out", sig, "--out", source,
                    env_override=ent_env,
                )
                self.assertEqual(exported.returncode, 0, exported.stderr)
                producer = json.loads(source.read_bytes())
                self.assertFalse(producer["advisory"])
                self.assertEqual(producer["custody"], "sshsig")
                self.assertEqual(producer["body"]["result"]["overall_status"], native_verdict)

                imported = self.run_command(script, "ingest", "keelpin-evidence", source, "--json")
                self.assertEqual(imported.returncode, 1, imported.stderr)
                obligation = json.loads(imported.stdout)["matrix_obligations"][producer["id"]]
                case = self.root / f"ent-case-{version}"
                initialized = self.run_command(
                    script, "init", "--out", case, "--subject", "invoice",
                    "--snapshot", producer["body"]["subject"]["snapshot"], "--as-of", NOW,
                    "--domain", "dependency_compatibility", "--environment", "py3-any",
                    "--predicate", PREDICATE, "--obligation", obligation,
                    "--issuer", "keelpin-ci", "--origin", "runner:keelpin",
                    "--pubkey", key.with_suffix(".pub"), "--principal", "keelpin-ci",
                )
                self.assertEqual(initialized.returncode, 0, initialized.stderr)
                bundle = case / "receipts.json"
                staged = self.run_command(
                    script, "ingest", "keelpin-evidence", source, "--report", report, "--lock", lock,
                    "--sig", sig, "--principal", "keelpin-ci", "--case", case, "--stage",
                    "--append-bundle", bundle, "--allow-advisory", "--json",
                )
                self.assertEqual(staged.returncode, 0, staged.stderr)
                reviewed = self.run_command(script, "review", "--case", case, "--format", "json")
                self.assertEqual(reviewed.returncode, review_exit, reviewed.stderr + reviewed.stdout)
                result = json.loads(reviewed.stdout)
                self.assertEqual(result["decision"], verdict)
                self.assertEqual(result["action_authority"], "none")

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
