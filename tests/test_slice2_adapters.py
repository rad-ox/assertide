"""Slice 2 exit proofs at the native-file, CLI, and public kernel boundaries."""

import hashlib
import html
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from assertide.adapters import AdapterError, ingest_countergreen_replay, ingest_git_ci
from assertide.graph import Ledger, evaluate_claim
from assertide.trust import load_trust_policy


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "evals/vectors/slice2_composite"
CG_VERIFY = ROOT.parent / "countergreen" / "verifier" / "cg_verify.py"
HEAD = "git:sha1:" + "a" * 40
PREV = "git:sha1:" + "b" * 40
OBSERVED = "2031-02-03T10:00:00Z"
NOW = "2031-02-03T10:15:00Z"
SUBJECT = "synthetic-auth-service"
DECISION = "dec-enable-rollout"
SUITE = "suite_tests"
VERIFIED = "dr2r:auth-contract/token-expiry"
BOUND = "dr2r:auth-contract/issuer-known"
MISSING = "dr2r:audit-contract/audit-retention"
WAIVED = "dr2r:auth-contract/legacy-audit"
WAIVER_NOTE = 'unverified_surface: {"deferred_cases":[],"reviewed_cases":[],"waived_cases":["legacy-audit"]}'
GAP_NOTE = "gap_witness does not prove a defect on HEAD"
PARTIAL_NOTE = "incomplete replay does not establish semantics or policy"
BOUND_NOTE = "bound_not_verified: bound proof level does not establish verified"
SEPARATION = "Read-only shadow report; separate from CI gate, branch protection, and operational release authority."
PRODUCER_POLICY = "sha256:" + hashlib.sha256(b"synthetic producer policy").hexdigest()
ADAPTER = {"ci": "git-ci", "drift": "drift", "cg": "countergreen"}

# A test double for the argv/JSON/exit boundary, not a native semantics oracle.
# It requires the caller to supply all files and verifies exact byte bindings.
VERIFIER_STUB = """\
import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser()
for flag in ("--record", "--receipt", "--blob"):
    parser.add_argument(flag, type=Path, required=True)
parser.add_argument("--json", action="store_true", required=True)
args = parser.parse_args()
receipt = json.loads(args.receipt.read_bytes())
errors = []
if hashlib.sha256(args.record.read_bytes()).hexdigest() != receipt["record_sha256"]:
    errors.append("stub_record_sha256_mismatch")
if hashlib.sha256(args.blob.read_bytes()).hexdigest() != receipt["oracle"]["blob_sha256"]:
    errors.append("stub_blob_sha256_mismatch")
print(json.dumps({"ok": not errors, "errors": errors}))
raise SystemExit(bool(errors))
"""


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    return path


def tree_bytes(directory):
    return {path.relative_to(directory): None if path.is_dir() else path.read_bytes()
            for path in directory.rglob("*")}


class Slice2Adapters(unittest.TestCase):
    def setUp(self):
        ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh, "OpenSSH ssh-keygen is required")
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir="/tmp", prefix="assertide-slice2-")))
        self.keys = self.work / "keys"
        self.keys.mkdir()
        self.bindir = self.work / "bin"
        self.bindir.mkdir()
        (self.bindir / "ssh-keygen").symlink_to(ssh)
        (self.bindir / "python3").symlink_to(sys.executable)
        self.ssh = self.bindir / "ssh-keygen"
        # The installed copy has no checkout-relative sibling, .drift state or
        # discoverable producer binary; only the optional real test names one.
        shutil.copytree(ROOT / "assertide", self.work / "assertide",
                        ignore=shutil.ignore_patterns("__pycache__"))
        (self.work / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts/assertide", self.work / "scripts")
        self.artifacts = self.work / "inputs"
        shutil.copytree(VECTORS, self.artifacts)
        self.env = {
            "PATH": str(self.bindir), "HOME": str(self.work), "TMPDIR": str(self.work),
            "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C",
        }
        self.environment = "ci"
        self.config = read_json(self.artifacts / "trust-policy-public.json")
        self.trust = self.work / "trust.json"
        self.save_trust()
        self.stub = self.work / "verifier_stub.py"
        self.stub.write_text(VERIFIER_STUB, encoding="utf-8")
        self.ledger = self.work / "ledger.jsonl"

    def save_trust(self):
        return write_json(self.trust, self.config)

    def run_checked(self, code, *argv, data=None, env=None):
        run = subprocess.run(
            [str(arg) for arg in argv], input=data, stdin=subprocess.DEVNULL if data is None else None,
            capture_output=True, cwd=self.work, env=self.env | (env or {}), timeout=40,
        )
        self.assertEqual(run.returncode, code, (run.args, run.stdout, run.stderr))
        return run

    def cli(self, code, *args, env=None):
        run = self.run_checked(code, "./scripts/assertide", *args, env=env)
        self.assertEqual(run.stderr, b"", (run.args, run.stderr))
        return run.stdout

    def cli_json(self, code, *args, env=None):
        return json.loads(self.cli(code, *args, "--json", env=env))

    def principal(self, producer):
        return self.config["issuers"]["slice2-" + producer]["principals"][0]

    def sign(self, producer, carrier):
        key = self.keys / producer
        if not key.exists():
            self.run_checked(0, self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", key)
            algorithm, encoded, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
            self.config["issuers"]["slice2-" + producer]["public_keys"] = [
                {"key_id": "ephemeral-" + producer, "algorithm": algorithm, "key": f"{algorithm} {encoded}"},
            ]
            self.save_trust()
        payload = ("evidence/1:" + carrier["id"]).encode("ascii")
        signature = self.run_checked(0, self.ssh, "-Y", "sign", "-f", key, "-n", "evidence/1",
                                     data=payload).stdout
        path = self.keys / (carrier["id"].partition(":")[2] + ".sig")
        path.write_bytes(signature)
        return ["--sig", path, "--principal", self.principal(producer)]

    def ingest_flags(self, producer, *, snapshot=HEAD, domain="auth", origin=None):
        return ["--subject", SUBJECT, "--snapshot", snapshot, "--domain", domain,
                "--environment", self.environment, "--quantifier", "tested_cases",
                "--issuer", "slice2-" + producer, "--origin", origin or ("origin-" + producer),
                "--observed-at", OBSERVED, "--policy-digest", PRODUCER_POLICY, "--trust", self.trust]

    def ingest(self, code, producer, args, *, env=None, **scope):
        report = self.cli_json(code, "ingest", ADAPTER[producer], *args,
                               *self.ingest_flags(producer, **scope), env=env)
        if code != 3:
            self.assertEqual(report["classification"], ("admissible", "advisory", "quarantined")[code])
            self.assertEqual(report["action_authority"], "none")
        return report

    def signed(self, producer, args, *, append=False, **scope):
        draft = self.ingest(1, producer, args, **scope)
        self.assertEqual(len(draft["receipts"]), 1, "sign a single native case at a time")
        signature = self.sign(producer, draft["receipts"][0])
        append_args = ["--append-ledger", self.ledger] if append else []
        return self.ingest(0, producer, [*args, *signature, *append_args], **scope)

    def native_pair(self, case="gap"):
        return (self.artifacts / f"cg-record-{case}.json",
                self.artifacts / f"cg-receipt-{case}.json", self.artifacts / "cg-oracle-spec.md")

    def cg_args(self, case="gap", *, verifier="stub", target=None):
        record, receipt, blob = self.native_pair(case)
        args = ["--record", record, "--receipt", receipt, "--blob", blob]
        if verifier is not None:
            args += ["--verifier-cmd", "python3", "--verifier-cmd",
                     self.stub if verifier == "stub" else verifier]
        if target is not None:
            args += ["--target-ref", target]
        return args

    def case(self, predicate, obligations, *, minimum=1, name=None):
        name = name or predicate
        claim = write_json(self.work / (name + "-claim.json"), {
            "claim_id": name, "predicate": predicate, "as_of": NOW,
            "subject": {"id": SUBJECT, "snapshot": HEAD, "scope": {
                "domain": "auth", "environment": self.environment, "quantifier": "tested_cases"}},
        })
        policy = write_json(self.work / (name + "-policy.json"), {
            "policy_id": "protected-" + name, "predicate": predicate,
            "required_obligations": list(obligations), "min_independent_origins": minimum,
            "allow_scope_inclusion": False, "required_status": "established",
        })
        return claim, policy

    def evaluation_flags(self, case):
        claim, policy = case
        trust = write_json(policy.with_suffix(".trust.json"),
                           self.config | {"pinned_policy_digest": digest(policy.read_bytes())})
        return ["--claim", claim, "--policy", policy, "--trust", trust, "--artifacts-dir", self.artifacts]

    def bundle(self, receipts):
        return write_json(self.work / "bundle.json", receipts)

    def evaluate(self, code, case, receipts, *extra):
        return self.cli_json(code, "evaluate", *self.evaluation_flags(case),
                             "--receipts", self.bundle(receipts), *extra)

    def replay(self, code, case, *extra):
        return self.cli_json(code, "replay", *self.evaluation_flags(case), "--ledger", self.ledger, *extra)

    def assert_verdict(self, report, decision, status, *, supports=(), opened=(), reason=None):
        self.assertEqual((report["decision"], report["status"], report["action_authority"]),
                         (decision, status, "none"))
        self.assertEqual(report["supports"], sorted(supports))
        self.assertEqual(report["open_obligations"], sorted(opened))
        if reason is not None:
            self.assertIn(reason, report["reasons"])

    def assert_native(self, report, receipt, role, raw):
        self.assertEqual(report["native_digests"][role], digest(raw))
        native = {item["role"]: item["digest"] for item in receipt["body"]["native"]}
        self.assertEqual(native[role], digest(raw))

    def ci_receipt(self):
        return self.signed("ci", [self.artifacts / "junit-pass.xml"])["receipts"][0]

    def drift_case(self, case):
        return [self.artifacts / "drift-gate-composite.json", "--contract", "auth-contract", "--case", case]

    def test_standalone_junit_signed_pass_and_fail(self):
        self.assertFalse((self.work / ".drift").exists())
        self.assertEqual({p.name for p in self.bindir.iterdir()}, {"python3", "ssh-keygen"})
        case = self.case("tests_passed", (SUITE,))
        for filename, failed in (("junit-pass.xml", 0), ("junit-fail.xml", 1)):
            with self.subTest(filename=filename):
                path = self.artifacts / filename
                raw = path.read_bytes()
                report = self.signed("ci", [path])
                carrier, = report["receipts"]
                self.assertEqual(carrier["body"]["profile"], "ci.test_run@1")
                self.assertEqual(carrier["body"]["result"], {
                    "obligation": SUITE, "exit_code": failed, "collected": 12,
                    "passed": 12 - failed, "failed": failed, "outcome": "fail" if failed else "pass",
                })
                self.assert_native(report, carrier, "report", raw)
                self.assertEqual(path.read_bytes(), raw)
                if failed:
                    self.assert_verdict(self.evaluate(2, case, [carrier]), "deny", "refuted",
                                        opened=[SUITE], reason="test_assertion_failed")
                else:
                    self.assert_verdict(self.evaluate(0, case, [carrier]), "allow", "established",
                                        supports=[carrier["id"]])
                    args = ["handoff", *self.evaluation_flags(case), "--receipts", self.bundle([carrier])]
                    for fmt in ("text", "md"):
                        self.assertIn(b"action_authority: none", self.cli(0, *args, "--format", fmt))
                    report = json.loads(self.cli(0, *args, "--format", "json"))
                    self.assertEqual((report["decision"], report["action_authority"]), ("allow", "none"))

    def test_ci_json_parity_and_unsigned_junit_is_only_advisory(self):
        path = self.artifacts / "ci-pass.json"
        raw = path.read_bytes()
        report = self.signed("ci", [path])
        receipt, = report["receipts"]
        self.assert_native(report, receipt, "report", raw)
        self.assertEqual(path.read_bytes(), raw)
        case = self.case("tests_passed", (SUITE,))
        self.assert_verdict(self.evaluate(0, case, [receipt]), "allow", "established",
                            supports=[receipt["id"]])
        unsigned = self.ingest(1, "ci", [self.artifacts / "junit-pass.xml"])
        self.assertIn("unsigned_advisory", unsigned["reasons"])
        verdict = self.evaluate(1, case, unsigned["receipts"])
        self.assert_verdict(verdict, "defer", "unresolved", opened=[SUITE])
        self.assertEqual(verdict["advisory"], [unsigned["receipts"][0]["id"]])

    def test_junit_refuses_dtd_before_parsing(self):
        # An inert declaration: no entity expansion, external URI or file access.
        xml = '<!DOCTYPE testsuite><testsuite tests="1"><testcase name="example"/></testsuite>'
        path = self.artifacts / "dtd.xml"
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding):
                raw = xml.encode(encoding)
                path.write_bytes(raw)
                with self.assertRaisesRegex(AdapterError, "must not contain a DTD"):
                    ingest_git_ci(path, subject_id=SUBJECT, snapshot=HEAD, domain="auth", environment="ci",
                                  quantifier="tested_cases", issuer="slice2-ci", origins=["origin-ci"],
                                  policy_digest=PRODUCER_POLICY, observed_at=OBSERVED)
                self.assertIn("must not contain a DTD", self.ingest(3, "ci", [path])["error"])
                self.assertEqual(path.read_bytes(), raw)

    def test_drift_native_shape_waiver_and_unsigned_advisory(self):
        path = self.artifacts / "drift-gate-composite.json"
        raw = path.read_bytes()
        report = self.ingest(1, "drift", [path])
        self.assertIn("unsigned_advisory", report["reasons"])
        self.assertEqual(report["preserved"]["waived_cases"], ["legacy-audit"])
        self.assertEqual(report["preserved"]["exempt"], ["legacy-audit"])
        cases = {r["body"]["result"]["requirement"]: r for r in report["receipts"]}
        self.assertEqual(len(report["receipts"]), 3, "the native exempt case has no proof row")
        self.assertEqual({obligation: (r["body"]["result"]["gate"], r["body"]["result"]["proof"])
                          for obligation, r in cases.items()},
                         {VERIFIED: ("green", "verified"), BOUND: ("green", "bound"),
                          MISSING: ("not_green", "missing")})
        native_contracts = {contract["contract"]: contract for contract in json.loads(raw)["contracts"]}
        for obligation, receipt in cases.items():
            self.assertEqual(receipt["body"]["profile"], "drift.gate@1")
            contract = obligation.removeprefix("dr2r:").split("/", 1)[0]
            self.assertEqual(receipt["body"]["result"]["behavior"], native_contracts[contract]["digest"])
            self.assert_native(report, receipt, "verdict", raw)
        self.assertIn(WAIVER_NOTE, cases[VERIFIED]["body"]["limitations"])
        self.assertEqual(path.read_bytes(), raw)
        self.assertIn("no matching DRIFT", self.ingest(3, "drift", self.drift_case("legacy-audit"))["error"])
        verdict = self.evaluate(1, self.case("task_completed", (VERIFIED,)), report["receipts"])
        self.assert_verdict(verdict, "defer", "unresolved", opened=[VERIFIED])
        self.assertIn(cases[VERIFIED]["id"], verdict["advisory"])

    def test_signed_drift_verified_bound_and_exact_requirements(self):
        verified = self.signed("drift", self.drift_case("token-expiry"))["receipts"][0]
        bound = self.signed("drift", self.drift_case("issuer-known"))["receipts"][0]
        result = bound["body"]["result"]
        self.assertEqual((result["gate"], result["proof"], result["requirement"]), ("green", "bound", BOUND))
        self.assertIn(BOUND_NOTE, bound["body"]["limitations"])
        for obligation, code, reason in ((VERIFIED, 0, "requirements_met"), (BOUND, 1, "bound_not_verified"),
                                         (WAIVED, 1, "missing_run_evidence")):
            with self.subTest(obligation=obligation):
                verdict = self.evaluate(code, self.case("task_completed", (obligation,)), [verified, bound])
                if code == 0:
                    self.assert_verdict(verdict, "allow", "established", supports=[verified["id"]], reason=reason)
                else:
                    self.assert_verdict(verdict, "defer", "unresolved", opened=[obligation], reason=reason)
        self.assertIn(WAIVER_NOTE, verified["body"]["limitations"])

    def test_signed_drift_inconsistent_green_and_missing_does_not_support(self):
        # DRIFT 0.14.1 cannot emit this combination (Summary.ok requires all
        # rows verified or bound). Keep the native vector honest; vary the
        # aggregate independently here to exercise consumer non-escalation.
        native = read_json(self.artifacts / "drift-gate-composite.json")
        native["ok"] = native["contracts"][1]["ok"] = True
        native["contracts"][1]["reasons"] = []
        path = write_json(self.artifacts / "inconsistent-green.json", native)
        receipt, = self.signed("drift", [path, "--contract", "audit-contract"])["receipts"]
        result = receipt["body"]["result"]
        self.assertEqual((result["gate"], result["proof"], result["requirement"]), ("green", "missing", MISSING))
        verdict = self.evaluate(1, self.case("task_completed", (MISSING,)), [receipt])
        self.assert_verdict(verdict, "defer", "unresolved", opened=[MISSING], reason="missing_proof")

    def test_signed_drift_red_denies_and_truncated_digest_fails_closed(self):
        path = self.artifacts / "drift-gate-not-green.json"
        raw = path.read_bytes()
        report = self.signed("drift", [path])
        receipt, = report["receipts"]
        self.assert_native(report, receipt, "verdict", raw)
        self.assertEqual(path.read_bytes(), raw)
        result = receipt["body"]["result"]
        self.assertEqual((result["gate"], result["proof"], result["requirement"]), ("not_green", "red", VERIFIED))
        verdict = self.evaluate(2, self.case("task_completed", (VERIFIED,)), [receipt])
        self.assert_verdict(verdict, "deny", "refuted", opened=[VERIFIED], reason="obligation_failed")
        truncated = write_json(self.artifacts / "truncated.json", json.loads(raw) | {"digest": "dr2b:5d3d4dd3ac13"})
        error = self.ingest(3, "drift", [truncated, "--append-ledger", self.ledger])
        self.assertIn("requires a full dr2b digest", error["error"])
        self.assertFalse(self.ledger.exists())

    def assert_cg_pair(self, report, case, head, status, completion):
        record, receipt, blob = self.native_pair(case)
        source = read_json(receipt)
        carrier, = report["receipts"]
        self.assertIs(report["verifier_checked"], True)
        self.assertIs(report["verifier_ok"], True)
        self.assert_native(report, carrier, "record", record.read_bytes())
        self.assert_native(report, carrier, "receipt", receipt.read_bytes())
        self.assertEqual(source["oracle"]["blob_sha256"], digest(blob.read_bytes()).removeprefix("sha256:"))
        self.assertEqual(source["policy_sha256"],
                         digest((self.artifacts / "cg-policy.txt").read_bytes()).removeprefix("sha256:"))
        self.assertEqual(report["preserved"], {key: source[key] for key in
                         ("owner_decision", "oracle", "sandbox", "attribution", "attribution_evidence",
                          "rules_version")} |
                         {"native_policy_sha256": source["policy_sha256"], "receipt_schema": "countergreen.receipt/2"})
        self.assertIsNone(report["preserved"]["owner_decision"])
        body = carrier["body"]
        self.assertEqual(body["profile"], "countergreen.replay@1")
        self.assertEqual(body["subject"]["snapshot"], head)
        self.assertEqual(body["result"], {
            "base": "git:sha1:" + read_json(record)["revs"]["base"],
            "replay_status": "candidate_assert_fails" if status == "gap_witness" else "inconclusive",
            "semantic_status": status, "completion_state": completion,
        })

    def test_countergreen_standalone_and_optional_native_parity(self):
        before = tree_bytes(self.artifacts)
        for case, head, status, completion in (("gap", HEAD, "gap_witness", "completed"),
                                               ("stale", PREV, "gap_witness", "completed"),
                                               ("incomplete", HEAD, "inconclusive", "partial")):
            with self.subTest(case=case, verifier="standalone stub"):
                report = self.signed("cg", self.cg_args(case), snapshot=head)
                self.assert_cg_pair(report, case, head, status, completion)
        self.assertEqual(tree_bytes(self.artifacts), before)

    def test_countergreen_witness_v2_replay_v2_with_native_verifier_and_conflict(self):
        # Allow countergreen.replay@2 on slice2-cg issuer for this test.
        cg_issuer = self.config["issuers"]["slice2-cg"]
        cg_issuer["allowed_profiles"] = sorted(set(cg_issuer["allowed_profiles"]) | {"countergreen.replay@2"})
        self.save_trust()
        blob = self.artifacts / "cg-oracle-spec.md"
        blob_bytes = blob.read_bytes()
        quote = blob_bytes.decode("utf-8").splitlines()[0]
        base_sha = PREV.removeprefix("git:sha1:")
        head_sha = HEAD.removeprefix("git:sha1:")
        eff = {
            "adapter": "pytest_junit", "allow_candidate_paths": [], "expect_failure": "ZERO_BUG",
            "max_output_bytes": 16384, "network_denied": True, "repeats": 1,
            "require_base_attribution": False, "require_combined": False,
            "sandbox_backend": "bwrap", "sandbox_profile": "hermetic",
            "skip_base_candidate": False, "strict_witness": True,
            "timeout_ms": 5000, "whitespace_policy": "verbatim",
        }
        import runpy
        cg_mod = runpy.run_path(str(CG_VERIFY)) if CG_VERIFY.is_file() else None
        if cg_mod is None:
            self.skipTest("sibling countergreen/verifier/cg_verify.py unavailable")
        pol_sha = hashlib.sha256(cg_mod["canonical_json"](eff).encode("utf-8")).hexdigest()
        sb = {"profile": "hermetic", "backend": "bwrap", "network_denied": True, "cleanup_verified": True}
        def _ph(outcome, ids, fc=()):
            return {
                "adapter": "pytest_junit", "cached_observation": False, "sandbox": sb,
                "module_provenance": [],
                "attempts": [{
                    "exit_code": 0 if outcome == "PASS" else 1,
                    "timed_out": False, "signaled": False, "duration_ms": 12.0,
                    "outcome": outcome, "executed_ids": list(ids), "skipped_ids": [],
                    "failed_checks": list(fc), "error_detail": "",
                }],
            }
        witness = {
            "schema": "countergreen.witness/2", "rules_version": "2",
            "owner_decision": None, "semantic_fingerprint": "0" * 64, "disposition": "ephemeral",
            "subject": {
                "base_rev": base_sha, "head_rev": head_sha, "base_tree_sha": None, "head_tree_sha": None,
                "from_working_tree": False, "test_cmd": ["pytest"],
                "candidate": {"cmd": ["pytest", "test_cand.py"], "patch_sha256": None,
                              "summary": "checks zero discount", "touched_paths": [], "control_test_ids": ["ctrl_ok"]},
                "variant": {"present": False, "patch_sha256": None, "summary": None, "touched_paths": []},
                "combined_cmd": None,
            },
            "policy": {"profile_name": None, "source_sha256": None, "policy_sha256": pol_sha, "effective": eff},
            "oracle": {
                "kind": "spec", "ref": "cg-oracle-spec.md:1", "blob_rev": base_sha,
                "blob_path": "cg-oracle-spec.md", "blob_sha256": hashlib.sha256(blob_bytes).hexdigest(),
                "quote": quote, "quote_verified": True, "whitespace_policy": "verbatim",
                "selected_span": {"byte_start": 0, "byte_end": len(quote.encode("utf-8")),
                                  "line_start": 1, "line_end": 1},
                "source_relation": "unchanged_blob", "policy_question": None,
            },
            "phases": {
                "suite_on_head": _ph("PASS", ("t1",)),
                "candidate_on_head": _ph("ASSERT_FAIL", ("ctrl_ok", "c1"),
                                         [{"test_id": "c1", "kind": "assertion", "signature": "AssertionError: ZERO_BUG"}]),
                "suite_on_variant": None, "candidate_on_variant": None,
                "combined_on_head": None, "combined_on_variant": None,
                "candidate_on_base": _ph("ASSERT_FAIL", ("ctrl_ok", "c1"),
                                         [{"test_id": "c1", "kind": "assertion", "signature": "AssertionError: ROUND_BUG"}]),
            },
            "conclusion": {"sandbox": sb, "errors": []}, "attachments": [],
        }
        witness["conclusion"] = {**cg_mod["derive_witness_v2"](witness, []), "sandbox": sb, "errors": []}
        witness["semantic_fingerprint"] = cg_mod["witness_semantic_fingerprint"](witness)
        wpath = write_json(self.artifacts / "cg-witness-v2.json", witness)
        ci = self.ci_receipt()
        case = self.case("task_completed", (SUITE,))
        args = ["--witness", wpath, "--blob", blob,
                "--verifier-cmd", "python3", "--verifier-cmd", CG_VERIFY,
                "--target-ref", ci["id"]]
        report = self.signed("cg", args, snapshot=HEAD)
        carrier, = report["receipts"]
        self.assertIs(report["verifier_checked"], True)
        self.assertIs(report["verifier_ok"], True)
        self.assertEqual(carrier["body"]["profile"], "countergreen.replay@2")
        self.assertEqual(carrier["body"]["native"], [{
            "role": "witness", "media_type": "application/json", "digest": digest(wpath.read_bytes()),
        }])
        self.assertEqual(carrier["body"]["result"], {
            "base": PREV, "replay_status": "candidate_assert_fails", "semantic_status": "defect_witness",
            "head_result": "defect_observed", "base_relation": "different_check_or_signature",
            "positive_control": "passed", "completion_state": "completed",
        })
        self.assertIsNone(report["preserved"]["owner_decision"])
        self.assertIn(
            "base_property_mismatch: base failed on a different property; attribution remains unknown",
            carrier["body"]["limitations"],
        )
        verdict = self.evaluate(1, case, [ci, carrier])
        self.assert_verdict(verdict, "defer", "contested", supports=[ci["id"]],
                            reason="countergreen_defect_witness_conflict")

        # Non-null owner_decision fails closed.
        bad_w = write_json(self.artifacts / "cg-witness-bad.json", witness | {"owner_decision": "approved"})
        err = self.ingest(3, "cg", ["--witness", bad_w, "--blob", blob, "--append-ledger", self.ledger])
        self.assertIn("owner_decision_not_null", err["error"])

    def test_countergreen_quarantine_on_tamper_verifier_failure_and_head_mismatch(self):
        record, _, blob = self.native_pair()
        draft = self.ingest(1, "cg", self.cg_args())
        sig = self.sign("cg", draft["receipts"][0])
        for path, addition, reason in ((record, b"\n", "record_sha256_mismatch"),
                                       (blob, b"\n", "native_verifier_failed")):
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                path.write_bytes(raw + addition)  # same JSON meaning for record; different exact bytes
                failure = self.ingest(2, "cg", [*self.cg_args(), *sig, "--append-ledger", self.ledger])
                self.assertIn(reason, failure["reasons"])
                self.assertIs(failure["verifier_ok"], False)
                self.assertEqual(failure["receipts"], [])
                self.assertFalse(self.ledger.exists())
                path.write_bytes(raw)
        failure = self.ingest(2, "cg", self.cg_args("stale"), snapshot=HEAD)
        self.assertIn("replay_head_snapshot_mismatch", failure["reasons"])
        self.assertEqual(failure["receipts"], [])

    def test_countergreen_without_verifier_direct_carrier_cannot_contest(self):
        ci = self.ci_receipt()
        case = self.case("task_completed", (SUITE,))
        claim, policy = (path.read_bytes() for path in case)
        args = self.cg_args(verifier=None)
        draft = self.ingest(1, "cg", args)
        sig = self.sign("cg", draft["receipts"][0])
        advisory = self.ingest(1, "cg", [*args, *sig])
        self.assertIs(advisory["verifier_checked"], False)
        self.assertIsNone(advisory["verifier_ok"])
        self.assertIn("native_verifier_not_run", advisory["reasons"])
        trust_bytes = write_json(self.work / "kernel-trust.json",
                                 self.config | {"pinned_policy_digest": digest(policy)}).read_bytes()
        trust = load_trust_policy(trust_bytes)
        record, receipt, blob = self.native_pair()
        direct = ingest_countergreen_replay(
            record, receipt, blob_path=blob, subject_id=SUBJECT, snapshot=HEAD, domain="auth",
            environment=self.environment, quantifier="tested_cases", issuer="slice2-cg", origins=["origin-cg"],
            policy_digest=PRODUCER_POLICY, observed_at=OBSERVED, signature_path=sig[1],
            principal=self.principal("cg"), trust=trust,
        )
        self.assertEqual(direct["classification"], "advisory")
        for report in (advisory, direct):
            verdict = evaluate_claim(claim, [ci, *report["receipts"]], policy, trust,
                                     artifacts_dir=self.artifacts, ssh_keygen_path=str(self.ssh))
            self.assert_verdict(verdict, "allow", "established", supports=[ci["id"]])
            self.assertEqual(verdict["advisory"], [draft["receipts"][0]["id"]])
        rejected = self.ingest(2, "cg", [*self.cg_args(), *sig])
        self.assertIn("signature_verification_failed", rejected["reasons"])
        self.assertIs(rejected["verifier_ok"], True)
        self.assertEqual(rejected["receipts"], [])
        verified_id, = rejected["signing_payloads"]
        self.assertNotEqual(verified_id, draft["receipts"][0]["id"])
        self.assertEqual(rejected["signing_payloads"][verified_id], f"evidence/1:{verified_id}")
        verified = self.ingest(0, "cg", [*self.cg_args(), *self.sign("cg", {"id": verified_id})])
        self.assertEqual([entry["id"] for entry in verified["receipts"]], [verified_id])
        verdict = evaluate_claim(claim, [ci, *verified["receipts"]], policy, trust,
                                 artifacts_dir=self.artifacts, ssh_keygen_path=str(self.ssh))
        self.assert_verdict(verdict, "defer", "contested", supports=[ci["id"]],
                            reason="countergreen_gap_witness_conflict")

    def test_countergreen_missing_pin_is_advisory_even_when_signed_and_verified(self):
        _, receipt, _ = self.native_pair()
        write_json(receipt, read_json(receipt) | {"policy_sha256": None})
        draft = self.ingest(1, "cg", self.cg_args())
        sig = self.sign("cg", draft["receipts"][0])
        report = self.ingest(1, "cg", [*self.cg_args(), *sig])
        self.assertIs(report["verifier_ok"], True)
        self.assertIn("missing_native_policy_pin", report["reasons"])
        self.assertIsNone(report["receipts"][0]["signature_b64"])

    def test_countergreen_receipt_v2_ingestion_and_head_defect_conflict(self):
        # Build a valid countergreen.record/1 + countergreen.receipt/2 pair with
        # property-aware attribution (base_matches_property=False, attribution="unknown").
        blob = self.artifacts / "cg-oracle-spec.md"
        blob_bytes = blob.read_bytes()
        base_sha = PREV.removeprefix("git:sha1:")
        head_sha = HEAD.removeprefix("git:sha1:")
        policy_sha = digest((self.artifacts / "cg-policy.txt").read_bytes()).removeprefix("sha256:")
        run_pass = {"total": 1, "passed": 1, "failed": 0, "timed_out": 0, "consistent": True,
                    "exit_codes": [0], "duration_ms": [1], "output_tail": ""}
        run_fail = {"total": 1, "passed": 0, "failed": 1, "timed_out": 0, "consistent": True,
                    "exit_codes": [1], "duration_ms": [1], "output_tail": ""}
        record = write_json(self.artifacts / "cg-record-v2.json", {
            "schema": "countergreen.record/1", "record_kind": "witness_replay",
            "completion_state": "completed", "owner_decision": None, "disposition": "ephemeral", "errors": [],
            "revs": {"base": base_sha, "head": head_sha},
            "variant": {"present": False, "patch_sha256": None, "summary": None, "touched_paths": []},
            "test_cmd": ["pytest", "-q"],
            "candidate": {"cmd": ["pytest", "-q", "tests/test_candidate.py"], "patch_sha256": None,
                          "summary": "Check ZERO_BUG on HEAD", "touched_paths": ["tests/test_candidate.py"]},
            "expected_source": {"kind": "spec", "ref": "cg-oracle-spec.md",
                                "quote": blob_bytes.decode("utf-8").splitlines()[0], "quote_verified": True},
            "repeats": 1,
            "runs": {"suite_on_head": run_pass, "suite_on_variant": None,
                     "candidate_on_head": run_fail, "candidate_on_variant": None},
            "witness_class": "defect_witness", "reason": "candidate assertion failed on HEAD",
            "policy_question": None,
        })
        p_suite = {"total": 1, "passed": 1, "failed": 0, "timed_out": 0, "consistent": True,
                   "exit_codes": [0], "adapter": "pytest_junit", "outcome": "PASS",
                   "test_ids": ["t1"], "executed_test_ids": ["t1"], "skipped_test_ids": ["t_skip"],
                   "failed_test_ids": [], "attempt_inventories_stable": True, "failure_signature": ""}
        p_head = {"total": 1, "passed": 0, "failed": 1, "timed_out": 0, "consistent": True,
                  "exit_codes": [1], "adapter": "pytest_junit", "outcome": "ASSERT_FAIL",
                  "test_ids": ["c1"], "executed_test_ids": ["c1"], "skipped_test_ids": [],
                  "failed_test_ids": ["c1"], "attempt_inventories_stable": True,
                  "failure_signature": "AssertionError: ZERO_BUG"}
        p_base = dict(p_head, failure_signature="AssertionError: ROUND_BUG")
        attr_ev = {"expect_failure": "ZERO_BUG", "base_matches_property": False,
                   "head_failed_test_ids": ["c1"], "base_failed_test_ids": ["c1"]}
        receipt = write_json(self.artifacts / "cg-receipt-v2.json", {
            "schema": "countergreen.receipt/2", "record_sha256": digest(record.read_bytes()).removeprefix("sha256:"),
            "policy_sha256": policy_sha, "rules_version": "2", "owner_decision": None,
            "replay_status": "candidate_assert_fails", "semantic_status": "defect_witness",
            "attribution": "unknown", "attribution_evidence": attr_ev,
            "completion_state": "completed", "reason": "candidate assertion failed on HEAD",
            "oracle": {"kind": "spec", "ref": "cg-oracle-spec.md", "blob_rev": base_sha,
                       "blob_path": "cg-oracle-spec.md",
                       "blob_sha256": digest(blob_bytes).removeprefix("sha256:"),
                       "quote": blob_bytes.decode("utf-8").splitlines()[0], "quote_verified": True,
                       "whitespace_policy": "verbatim", "source_modified_by_head": False},
            "module_provenance": [],
            "phases": {"suite_on_head": p_suite, "suite_on_variant": None,
                       "candidate_on_head": p_head, "candidate_on_variant": None,
                       "combined_on_head": None, "combined_on_variant": None,
                       "candidate_on_base": p_base},
            "sandbox": {"profile": "hermetic", "backend": "bwrap",
                        "network_denied": True, "cleanup_verified": True},
            "errors": [],
        })
        verifiers = [("stub", self.stub)]
        ci = self.ci_receipt()
        case = self.case("task_completed", (SUITE,))
        for label, verifier in verifiers:
            with self.subTest(verifier=label):
                args = ["--record", record, "--receipt", receipt, "--blob", blob,
                        "--verifier-cmd", "python3", "--verifier-cmd", verifier,
                        "--target-ref", ci["id"]]
                report = self.signed("cg", args, snapshot=HEAD)
                carrier, = report["receipts"]
                self.assertEqual(carrier["body"]["profile"], "countergreen.replay@1")
                self.assertEqual(carrier["body"]["result"], {
                    "base": PREV, "replay_status": "candidate_assert_fails",
                    "semantic_status": "defect_witness", "completion_state": "completed",
                })
                self.assertEqual(report["preserved"]["receipt_schema"], "countergreen.receipt/2")
                self.assertEqual(report["preserved"]["rules_version"], "2")
                self.assertEqual(report["preserved"]["attribution_evidence"], attr_ev)
                self.assertIn(
                    "base_property_mismatch: base failed on a different property; attribution remains unknown",
                    carrier["body"]["limitations"],
                )
                self.assertTrue(any(note.startswith("attribution_evidence: ")
                                    for note in carrier["body"]["assumptions"]))
                verdict = self.evaluate(1, case, [ci, carrier])
                self.assert_verdict(verdict, "defer", "contested", supports=[ci["id"]],
                                    reason="countergreen_defect_witness_conflict")

    def test_countergreen_non_null_owner_decision_is_rejected(self):
        for path in self.native_pair()[:2]:
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                write_json(path, json.loads(raw) | {"owner_decision": "not-a-native-mandate"})
                error = self.ingest(3, "cg", [*self.cg_args(), "--append-ledger", self.ledger])
                self.assertIn("owner_decision_not_null", error["error"])
                self.assertFalse(self.ledger.exists())
                path.write_bytes(raw)

    def start_dossier(self):
        ci = self.ci_receipt()
        drift, = self.signed("drift", self.drift_case("token-expiry"))["receipts"]
        case = self.case("task_completed", (SUITE, VERIFIED), minimum=2)
        v1 = self.evaluate(0, case, [ci, drift], "--ledger", self.ledger, "--append")
        self.assert_verdict(v1, "allow", "established", supports=[ci["id"], drift["id"]])
        self.assertEqual(v1["verdict"]["origins"], ["origin-ci", "origin-drift"])
        Ledger.append(self.ledger, {"kind": "decision_ref", "decision_id": DECISION,
                      "verdict_ids": [v1["verdict_id"]], "decision_policy": "external-rollout-policy",
                      "mandate_ref": None, "recorded_at": NOW})
        return case, ci, drift, v1, self.ledger.read_bytes()

    def test_composite_policy_does_not_count_one_origin_twice(self):
        ci = self.ci_receipt()
        drift, = self.signed("drift", self.drift_case("token-expiry"), origin="origin-ci")["receipts"]
        case = self.case("task_completed", (SUITE, VERIFIED), minimum=2)
        verdict = self.evaluate(1, case, [ci, drift])
        self.assert_verdict(verdict, "defer", "unresolved", supports=[ci["id"], drift["id"]],
                            reason="insufficient_independent_origins")
        self.assertEqual(verdict["verdict"]["origins"], ["origin-ci"])

    def test_composite_replay_rejects_stale_ignores_partial_and_propagates_pertinent_conflict(self):
        case, ci, drift, v1, prefix_bytes = self.start_dossier()
        ids = [ci["id"], drift["id"]]
        stale, = self.signed("cg", self.cg_args("stale", target=drift["id"]), snapshot=PREV,
                             append=True)["receipts"]
        replay = self.replay(0, case)
        self.assert_verdict(replay, "allow", "established", supports=ids, reason="stale_countergreen_replay_rejected")
        self.assertEqual(replay["verdict_id"], v1["verdict_id"])
        self.assertNotIn(stale["id"], replay["references"])
        self.assertEqual(replay["decisions_needing_review"], [])

        partial, = self.signed("cg", self.cg_args("incomplete", target=drift["id"]), append=True)["receipts"]
        replay = self.replay(0, case)
        self.assert_verdict(replay, "allow", "established", supports=ids, reason="countergreen_incomplete_ignored")
        self.assertIn(PARTIAL_NOTE, replay["verdict"]["limitations"])
        self.assertIn({"rel": "qualifies", "ref": partial["id"]}, replay["verdict"]["deps"])
        self.assertEqual(replay["decisions_needing_review"], [])

        gap, = self.signed("cg", self.cg_args(target=drift["id"]), append=True)["receipts"]
        tests = self.replay(0, self.case("tests_passed", (SUITE,)))
        self.assert_verdict(tests, "allow", "established", supports=[ci["id"]], reason="countergreen_gap_witness_noted")
        self.assertIn(GAP_NOTE, tests["verdict"]["limitations"])
        self.assertIn({"rel": "qualifies", "ref": gap["id"]}, tests["verdict"]["deps"])

        out = self.replay(1, case, "--append")
        self.assert_verdict(out, "defer", "contested", supports=ids, reason="countergreen_gap_witness_conflict")
        self.assertIn({"rel": "contradicts", "ref": gap["id"]}, out["verdict"]["deps"])
        self.assertEqual(out["prior_verdict_id"], v1["verdict_id"])
        self.assertIn(v1["verdict_id"], out["impact"]["affected_verdicts"])
        self.assertEqual(out["decisions_needing_review"], [DECISION])
        self.assertTrue(self.ledger.read_bytes().startswith(prefix_bytes))
        entries = Ledger.load(self.ledger).entries
        self.assertEqual(entries[-1]["id"], out["verdict_id"])
        self.assertEqual(entries[-1]["decision"], "defer")

    def test_gap_witness_does_not_block_tests_passed_even_if_it_names_the_ci_receipt(self):
        ci = self.ci_receipt()
        gap, = self.signed("cg", self.cg_args(target=ci["id"]))["receipts"]
        case = self.case("tests_passed", (SUITE,))
        verdict = self.evaluate(0, case, [ci, gap])
        self.assert_verdict(verdict, "allow", "established", supports=[ci["id"]],
                            reason="countergreen_gap_witness_noted")
        self.assertIn(GAP_NOTE, verdict["verdict"]["limitations"])

    def test_foreign_domain_gap_and_defect_do_not_block(self):
        case, ci, drift, _, _ = self.start_dossier()
        record, receipt, _ = self.native_pair()
        defect = read_json(record)
        defect["variant"] = {"present": False, "patch_sha256": None, "summary": None, "touched_paths": []}
        defect["runs"].update(candidate_on_head=defect["runs"]["candidate_on_variant"],
                              suite_on_variant=None, candidate_on_variant=None)
        defect.update(witness_class="defect_witness", reason="Synthetic candidate assertion on HEAD.")
        changed_record, changed_receipt, _ = self.native_pair("defect")
        write_json(changed_record, defect)
        native = read_json(receipt)
        native["phases"].update(candidate_on_head=native["phases"]["candidate_on_variant"],
                                suite_on_variant=None, candidate_on_variant=None)
        native.update(record_sha256=digest(changed_record.read_bytes()).removeprefix("sha256:"),
                      semantic_status="defect_witness", replay_status="candidate_assert_fails",
                      reason=defect["reason"])
        write_json(changed_receipt, native)
        for name in ("gap", "defect"):
            with self.subTest(witness=name):
                args = self.cg_args(name, target=drift["id"])
                pertinent, = self.signed("cg", args)["receipts"]
                control = self.evaluate(1, case, [ci, drift, pertinent])
                self.assert_verdict(control, "defer", "contested", supports=[ci["id"], drift["id"]],
                                    reason=f"countergreen_{name}_witness_conflict")
                foreign, = self.signed("cg", args, domain="billing")["receipts"]
                verdict = self.evaluate(0, case, [ci, drift, foreign])
                self.assert_verdict(verdict, "allow", "established", supports=[ci["id"], drift["id"]],
                                    reason="out_of_scope_counterevidence_ignored")
                self.assertNotIn(foreign["id"], verdict["references"])
                self.assertEqual(verdict["quarantined"], [])

    def disabled_reports(self):
        for producer, args, flags, env in (
            ("drift", self.drift_case("token-expiry"), ["--disable-adapter", "drift"], {}),
            ("cg", self.cg_args(), [], {"ASSERTIDE_DISABLE_ADAPTERS": "countergreen"}),
        ):
            error = self.ingest(3, producer, [*args, *flags, "--append-ledger", self.ledger,
                                             "--out", self.artifacts / "blocked.json"], env=env)
            yield producer, error

    def test_disable_optional_adapters_is_read_only_and_git_ci_still_works(self):
        before = tree_bytes(self.artifacts)
        for producer, error in self.disabled_reports():
            with self.subTest(producer=producer):
                self.assertIn("disabled", error["error"])
        self.assertFalse(self.ledger.exists())
        self.assertEqual(tree_bytes(self.artifacts), before)
        path = self.artifacts / "junit-pass.xml"
        env = {"ASSERTIDE_DISABLE_ADAPTERS": "countergreen"}
        args = [path, "--disable-adapter", "drift"]
        draft = self.ingest(1, "ci", args, env=env)
        receipt, = self.ingest(0, "ci", [*args, *self.sign("ci", draft["receipts"][0])], env=env)["receipts"]
        flags = self.evaluation_flags(self.case("tests_passed", (SUITE,)))
        verdict = self.cli_json(0, "evaluate", *flags, "--receipts", self.bundle([receipt]), env=env)
        self.assert_verdict(verdict, "allow", "established", supports=[receipt["id"]])
        self.assertEqual(tree_bytes(self.artifacts), before)

    def test_disabled_ingest_exposes_stable_diagnostic(self):
        for producer, error in self.disabled_reports():
            with self.subTest(producer=producer):
                self.assertRegex(json.dumps(error), r"\badapter_disabled\b")

    def test_contested_handoff_escapes_text_and_is_deterministic_and_read_only(self):
        marker = "<script></script>"  # inert HTML marker: no executable content
        self.environment = "ci " + marker
        case, _, drift, v1, prefix_bytes = self.start_dossier()
        self.signed("drift", self.drift_case("issuer-known"), append=True)
        self.signed("cg", self.cg_args(target=drift["id"]), append=True)
        contested = self.replay(1, case)
        self.assertEqual(contested["prior_verdict_id"], v1["verdict_id"])
        self.assertEqual(contested["open_obligations"], [])

        # The original policy's two obligations were met. For handoff UX, use
        # a separately pinned policy requiring the bound (still open) case.
        claim, policy = case
        expanded = read_json(policy)
        expanded["required_obligations"].append(BOUND)
        expanded["policy_id"] = "protected-task-completed-with-issuer-review"
        policy = write_json(self.work / "expanded-policy.json", expanded)
        args = ["handoff", *self.evaluation_flags((claim, policy)), "--ledger", self.ledger]
        inputs = tree_bytes(self.artifacts)
        ledger_bytes = self.ledger.read_bytes()
        self.assertTrue(ledger_bytes.startswith(prefix_bytes))
        for fmt in ("text", "md"):
            with self.subTest(format=fmt):
                output = self.cli(1, *args, "--format", fmt).decode("utf-8")
                if fmt == "md":
                    self.assertNotIn("<script", output.lower())
                    self.assertNotIn("</script", output.lower())
                visible = html.unescape(output) if fmt == "md" else output
                for notice in ("Open Obligations", BOUND, WAIVER_NOTE, BOUND_NOTE, GAP_NOTE, DECISION,
                               "action_authority: none", SEPARATION, "DEFER", "contested", marker):
                    self.assertIn(notice, visible)

        reports = [self.cli(1, *args, "--format", "json", env={"PYTHONHASHSEED": str(seed)})
                   for seed in (1, 2, 3)]
        self.assertEqual(reports[1:], [reports[0], reports[0]])
        report = json.loads(reports[0])
        self.assertEqual((report["decision"], report["status"], report["mode"], report["action_authority"]),
                         ("defer", "contested", "shadow_read_only", "none"))
        self.assertEqual(report["open_obligations"], [BOUND])
        self.assertEqual(report["re_review_required"], [DECISION])
        self.assertEqual(report["gate_separation"], SEPARATION)
        for note in (WAIVER_NOTE, BOUND_NOTE, GAP_NOTE):
            self.assertIn(note, report["limitations"])
        self.assertEqual(tree_bytes(self.artifacts), inputs)
        self.assertEqual(self.ledger.read_bytes(), ledger_bytes)
