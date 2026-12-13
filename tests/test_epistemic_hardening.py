"""Regression tests for certificate lineage and load-bearing analysis."""

import unittest
from functools import partial
from itertools import combinations
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from assertide import epistemic, graph
from assertide.adapters import bind_build_artifacts
from assertide.envelope import validate_envelope
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes
from assertide.trust import load_trust_policy
from tests.test_epistemic_block import ARTIFACT, NOW, SUITE, T1, claim, event, policy, receipt, subject, trust_config


def _bodies(entries):
    return {entry["id"]: entry["body"] for entry in entries}


def _with_body(entry, **fields):
    body = entry["body"] | fields
    return entry | {"id": evidence_id(body), "body": body}


class CertificateHardening(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="assertide-epistemic-hardening-")))
        (self.work / "synthetic.json").write_bytes(ARTIFACT)
        self.claim = jcs_bytes(claim())
        self.options = dict(artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")

    def evaluate(self, entries, rules, *, handoff=False):
        trust = load_trust_policy(jcs_bytes(trust_config(rules)))
        run = graph.build_handoff_report if handoff else graph.evaluate_claim
        return run(self.claim, entries, jcs_bytes(rules), trust, **self.options), trust

    def assert_verified(self, entries, rules, supports, origins, *, witness=None):
        result, trust = self.evaluate(entries, rules)
        self.assertEqual((result["decision"], result["action_authority"]), ("allow", "none"), result["reasons"])
        self.assertCountEqual(result["supports"], [entry["id"] for entry in supports])
        self.assertEqual(result["verdict"]["origins"], origins)
        if witness is not None:
            self.assertEqual(result["independence_witness"], [entry["id"] for entry in witness])
        self.assertEqual(epistemic.check_verdict_certificate(result, _bodies(entries), rules, trust, NOW), (True, []))
        handoff, _ = self.evaluate(entries, rules, handoff=True)
        self.assertEqual((handoff["decision"], handoff["certificate_verified"], handoff["action_authority"]),
                         ("allow", True, "none"), handoff["certificate_errors"])
        return result, trust

    def cite(self, entries, rules, *, baseline=None):
        # A correctly hashed seal is not proof: replace its support references
        # without asking the graph to accept the deliberately ineligible inputs.
        if baseline is None:
            baseline = [receipt(obligation) for obligation in rules["required_obligations"]]
        result, trust = self.evaluate(baseline, rules)
        self.assertEqual(result["decision"], "allow", result["reasons"])
        seal = result["verdict"] | {
            "deps": [dict(rel="supports", ref=rid) for rid in sorted(_bodies(entries))]
        }
        witness = [entry["id"] for entry in entries[:rules["min_independent_origins"]]]
        return result | dict(verdict=seal, verdict_id=evidence_id(seal), independence_witness=witness), trust

    def test_child_sorts_before_voting_ancestor(self):
        ancestor = max((receipt(nonce=i) for i in range(8)), key=lambda entry: entry["id"])
        child = min((receipt(origins=("origin-b",), deps=[("derived_from", ancestor["id"])], nonce=i)
                     for i in range(8)), key=lambda entry: entry["id"])
        self.assertLess(child["id"], ancestor["id"])
        self.assert_verified([child, ancestor], policy(), [child, ancestor], ["origin-a"], witness=[child])

    def test_only_child_votes(self):
        ancestor = receipt("uncited")
        child = receipt(origins=("origin-b",), deps=[("derived_from", ancestor["id"])])
        self.assert_verified([child, ancestor], policy(), [child], ["origin-a"], witness=[child])

    def test_multihop_inherits_union_but_not_qualifying_roots(self):
        left, right = receipt("uncited"), receipt("uncited", origins=("origin-b",))
        child = receipt("uncited", origins=("d",),
                        deps=[("derived_from", entry["id"]) for entry in (left, right)])
        other = receipt("lint", origins=("c",))
        grandchild = receipt(origins=("e",), deps=[("derived_from", child["id"]), ("qualifies", other["id"])])
        overlapping = [receipt("lint", origins=(origin,)) for origin in ("origin-a", "origin-b")]
        entries = [grandchild, other, child, left, right, *overlapping]
        rules = policy(2, (SUITE, "lint"))
        result, trust = self.assert_verified(
            entries, rules, [grandchild, other, *overlapping], ["c", "origin-a", "origin-b"])
        for entry in overlapping:
            forged = result | {"independence_witness": [grandchild["id"], entry["id"]]}
            self.assertEqual(epistemic.check_verdict_certificate(forged, _bodies(entries), rules, trust, NOW),
                             (False, ["overlapping_independence_witness"]))
        forged = result | {"independence_witness": [grandchild["id"], left["id"]]}
        self.assertEqual(epistemic.check_verdict_certificate(forged, _bodies(entries), rules, trust, NOW),
                         (False, ["invalid_independence_witness"]))

    def test_bad_lineage_rejected_even_without_an_independence_witness(self):
        current = receipt("uncited")
        stale = subject() | {"snapshot": "git:sha1:" + "2" * 40}
        rules = policy(0)
        for case, ref, body in (
            ("missing", current["id"], None),
            ("invalid digest", current["id"], current["body"] | {"limitations": ["changed"]}),
            ("expired at boundary", (expired := receipt("uncited", until=NOW))["id"], expired["body"]),
            ("future", (future := receipt("uncited", observed=T1))["id"], future["body"]),
            ("stale snapshot", (old := receipt("uncited", scope=stale))["id"], old["body"]),
            ("untrusted", (untrusted := receipt("uncited", origins=("untrusted",)))["id"], untrusted["body"]),
            ("empty roots", (empty := receipt("uncited", origins=()))["id"], empty["body"]),
            ("change event", (change := event("revoke", current))["id"], change["body"]),
            ("advisory", (unknown := _with_body(current, profile="unknown.lineage@1"))["id"], unknown["body"]),
            ("claim cycle", sha256_bytes(self.claim), current["body"]),
        ):
            for rel in ("derived_from", "supports", "qualifies"):
                with self.subTest(case=case, rel=rel):
                    deps = [(rel, ref)]
                    if rel != "derived_from":
                        parent = receipt("other", origins=("origin-b",))
                        deps.append(("derived_from", parent["id"]))
                    child = receipt(deps=deps)
                    result, trust = self.cite([child], rules)
                    bodies = _bodies([child, current] if rel == "derived_from" else [child, current, parent])
                    bodies.pop(ref, None)
                    if body is not None:
                        bodies[ref] = body
                    ok, errors = epistemic.check_verdict_certificate(result, bodies, rules, trust, NOW)
                    self.assertFalse(ok)
                    self.assertIn(f"ineligible_support:{child['id']}", errors)

    def test_self_loop_is_rejected(self):
        # A content-addressed self-loop cannot be constructed normally. Bypass
        # only the declared-ID check for this one synthetic ancestor.
        ref = sha256_bytes(b"synthetic self-reference")
        ancestor = receipt("uncited", deps=[("supports", ref)])
        child = receipt(deps=[("derived_from", ref)])
        rules = policy(0)
        result, trust = self.cite([child], rules)
        bodies = _bodies([child]) | {ref: ancestor["body"]}

        def verify(body, *, declared_id=None):
            return validate_envelope(body, declared_id=None if declared_id == ref else declared_id)

        with patch.object(epistemic, "validate_envelope", side_effect=verify):
            ok, errors = epistemic.check_verdict_certificate(result, bodies, rules, trust, NOW)
        self.assertFalse(ok)
        self.assertIn(f"ineligible_support:{child['id']}", errors)

    def test_skip_allowance_requires_at_least_one_pass(self):
        rules = policy(max_skipped=1)
        base = receipt()
        for passed, vote, decision in ((0, "tests_skipped_or_not_run", "defer"), (1, "supports", "allow")):
            with self.subTest(passed=passed):
                counts = base["body"]["result"] | dict(collected=passed + 1, passed=passed, outcome="partial")
                entry = _with_body(base, result=counts)
                self.assertEqual(epistemic._ci_run_vote(
                    entry["body"] | {"result": counts | {"skipped": 1}}, max_skipped=1, quantifier="bounded"), vote)
                report, trust = self.evaluate([entry], rules, handoff=True)
                self.assertEqual(report["decision"], decision, report["reasons"])
                if passed:
                    self.assertIs(report["certificate_verified"], True)
                else:
                    self.assertIn(vote, report["reasons"])
                    forged, _ = self.cite([entry], rules)
                    ok, errors = epistemic.check_verdict_certificate(forged, _bodies([entry]), rules, trust, NOW)
                    self.assertFalse(ok)
                    self.assertIn(f"ineligible_support:{entry['id']}", errors)

    def test_same_build_needs_artifact_or_independent_digest(self):
        obligations = (SUITE, "lint")
        binary = self.work / "app"
        binary.write_bytes(b"synthetic binary")
        explicit = sha256_bytes(b"independent build ID")
        label_digest = sha256_bytes(jcs_bytes({"artifacts": {}, "build_profile": "release"}))
        for case, profile, digest, files, decision in (
            ("no digest", None, None, None, "defer"),
            ("label only", "release", None, None, "defer"),
            ("bound artifact", "release", None, {"app": binary}, "allow"),
            ("bound artifact with label digest", "release", label_digest, {"app": binary}, "allow"),
            ("explicit digest", "release", explicit, None, "allow"),
            ("explicit digest without label", None, explicit, None, "allow"),
        ):
            with self.subTest(case=case):
                profile_only = policy(obligations=obligations)
                if profile is not None:
                    profile_only["required_build_profile"] = profile
                rules = profile_only | {"same_build_obligations": list(obligations)}
                extras, native, paths, _ = bind_build_artifacts(profile, digest, files, base_dir=self.work)
                entries = []
                for obligation in obligations:
                    base = receipt(obligation)
                    body = base["body"]
                    entry = _with_body(base, result=body["result"] | extras, native=native + body["native"])
                    entries.append(entry | {"artifact_paths": base["artifact_paths"] | paths})
                report, trust = self.evaluate(entries, rules, handoff=True)
                self.assertEqual(report["decision"], decision, report["reasons"])
                if decision == "allow":
                    self.assertIs(report["certificate_verified"], True)
                else:
                    self.assertIn("build_join_mismatch", report["reasons"])
                    other, _ = self.evaluate(entries, profile_only, handoff=True)
                    self.assertEqual((other["decision"], other["certificate_verified"]), ("allow", True))
                    baseline = [_with_body(e, result=e["body"]["result"] | {"build_digest": explicit})
                                for e in entries]
                    forged, _ = self.cite(entries, rules, baseline=baseline)
                    self.assertEqual(epistemic.check_verdict_certificate(forged, _bodies(entries), rules, trust, NOW),
                                     (False, ["build_join_mismatch"]))


class ProfileCapabilityAndPredicateParity(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="assertide-p01-")))
        (self.work / "synthetic.json").write_bytes(ARTIFACT)
        self.options = dict(artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")

    def _run_cli(self, *args):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from assertide import cli

        buf = io.BytesIO()
        out = io.TextIOWrapper(buf, encoding="utf-8")
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main([str(a) for a in args])
        out.flush()
        return code, buf.getvalue().decode("utf-8"), err.getvalue()

    def test_q4_q5_q6_ingest_case_does_not_inherit_claim_quantifier_and_is_question_invariant(self):
        xml = self.work / "junit.xml"
        xml.write_text(
            '<testsuite tests="1" failures="0">'
            '<testcase classname="Billing" name="cosmetic"/>'
            '</testsuite>',
            encoding="ascii",
        )
        observed_receipt_ids = set()
        for claim_q, expected_decision, expected_reason in (
            ("single", "defer", "missing_required_obligation"),
            ("tested_cases", "allow", None),
            ("bounded", "defer", "scope_escalation"),
            ("statistical", "defer", "scope_escalation"),
            ("universal", "defer", "scope_escalation"),
        ):
            with self.subTest(claim_quantifier=claim_q):
                case = self.work / f"case-{claim_q}"
                code, out, err = self._run_cli(
                    "init", "--out", case, "--subject", "billing", "--snapshot", "git:sha1:" + "1" * 40,
                    "--as-of", NOW, "--domain", "billing", "--environment", "ci",
                    "--quantifier", claim_q, "--issuer", "ci", "--origin", "origin:ci",
                    "--principal", "ci@example.invalid", "--runner-attested", "--json",
                )
                self.assertEqual(code, 0, (out, err))
                code, out, err = self._run_cli(
                    "ingest", "git-ci", xml, "--case", case, "--stage", "--runner-attested",
                    "--append-bundle", case / "receipts.json", "--allow-advisory", "--json",
                )
                self.assertEqual(code, 0, (out, err))
                rec = epistemic.load_strict_json(out.encode("utf-8"))["receipts"][0]
                self.assertEqual(rec["body"]["subject"]["scope"]["quantifier"], "tested_cases")
                observed_receipt_ids.add(rec["id"])

                expected_code = 0 if expected_decision == "allow" else 1
                code, out, err = self._run_cli(
                    "review", "--case", case, "--allow-runner-attested", "--format", "json",
                )
                self.assertEqual(code, expected_code, (out, err))
                verdict = epistemic.load_strict_json(out.encode("utf-8"))
                self.assertEqual(verdict["decision"], expected_decision)
                if expected_reason:
                    self.assertIn(expected_reason, verdict["reasons"])
                else:
                    self.assertIs(verdict["certificate_verified"], True)
        # Same XML, context and policy digest across questions -> invariant observed receipt identity.
        self.assertEqual(len(observed_receipt_ids), 1)

    def test_adapters_reject_overclaimed_quantifiers_before_signing(self):
        xml = self.work / "single.xml"
        xml.write_text('<testsuite tests="1"><testcase name="a"/></testsuite>', encoding="ascii")
        report_json = self.work / "ci.json"
        report_json.write_text(
            '{"obligation":"suite_tests","exit_code":0,"collected":1,"passed":1,"failed":0}',
            encoding="ascii",
        )
        base = [
            "--subject", "billing", "--snapshot", "git:sha1:" + "1" * 40, "--domain", "billing",
            "--environment", "ci", "--issuer", "ci", "--origin", "origin:ci",
            "--policy-digest", "sha256:" + "2" * 64, "--observed-at", NOW, "--json",
        ]
        for path, bad_quantifiers in (
            (xml, ("bounded", "statistical", "universal")),
            (report_json, ("statistical", "universal")),
        ):
            for q in bad_quantifiers:
                with self.subTest(path=path.name, quantifier=q):
                    code, out, _ = self._run_cli("ingest", "git-ci", path, *base, "--quantifier", q)
                    self.assertEqual(code, 3, out)
                    self.assertIn("cannot establish quantifier", out)
        # JSON ci.test_run@1 still allows bounded.
        code, out, _ = self._run_cli("ingest", "git-ci", report_json, *base, "--quantifier", "bounded")
        self.assertEqual(code, 1, out)  # advisory unsigned

    def test_legacy_signed_overclaimed_receipt_is_rejected_for_support_but_keeps_refutation(self):
        xml_bytes = b'<testsuite tests="1"><testcase classname="Billing" name="cosmetic"/></testsuite>'
        (self.work / "junit.xml").write_bytes(xml_bytes)
        xml_digest = sha256_bytes(xml_bytes)
        base_xml = receipt(scope=subject("universal"))
        xml_body = base_xml["body"] | {
            "native": [{"role": "report", "media_type": "application/xml", "digest": xml_digest}],
        }
        overclaimed_xml = base_xml | {
            "id": evidence_id(xml_body), "body": xml_body, "artifact_paths": {"report": "junit.xml"},
        }
        self.assertTrue(validate_envelope(xml_body).valid_envelope)

        # Positive overclaimed JUnit receipt cannot establish universal OR silently downgrade to tested_cases.
        for claim_q, inclusion in (("universal", False), ("tested_cases", True)):
            with self.subTest(claim_q=claim_q, inclusion=inclusion):
                rules = policy(allow_scope_inclusion=inclusion)
                trust = load_trust_policy(jcs_bytes(trust_config(rules)))
                wanted = jcs_bytes(claim(subject(claim_q)))
                report = graph.build_handoff_report(wanted, [overclaimed_xml], jcs_bytes(rules), trust, **self.options)
                self.assertEqual(report["decision"], "defer")
                self.assertIn("profile_quantifier_unsupported", report["reasons"])
                self.assertEqual(report["supports"], [])

                # Forged allow certificate citing the overclaimed XML receipt must fail the checker.
                good = receipt(scope=subject("tested_cases"))
                good_res = graph.evaluate_claim(
                    jcs_bytes(claim(subject("tested_cases"))), [good], jcs_bytes(rules), trust, **self.options,
                )
                forged_verdict = good_res["verdict"] | {
                    "subject": subject(claim_q),
                    "deps": [{"rel": "supports", "ref": overclaimed_xml["id"]}],
                }
                forged = good_res | {
                    "verdict": forged_verdict,
                    "verdict_id": evidence_id(forged_verdict),
                    "independence_witness": [overclaimed_xml["id"]],
                }
                ok, errors = epistemic.check_verdict_certificate(
                    forged, _bodies([overclaimed_xml]), rules, trust, NOW, policy_bytes=jcs_bytes(rules),
                )
                self.assertFalse(ok)
                self.assertIn(f"ineligible_support:{overclaimed_xml['id']}", errors)

        # Failing legacy overclaimed JUnit receipt MUST still refute (capability cap never erases counterevidence).
        failing_body = xml_body | {
            "result": xml_body["result"] | {"passed": 0, "failed": 1, "exit_code": 1, "outcome": "fail"},
        }
        failing_xml = overclaimed_xml | {"id": evidence_id(failing_body), "body": failing_body}
        rules = policy()
        trust = load_trust_policy(jcs_bytes(trust_config(rules)))
        denied = graph.evaluate_claim(
            jcs_bytes(claim(subject("universal"))), [failing_xml], jcs_bytes(rules), trust, **self.options,
        )
        self.assertEqual(denied["decision"], "deny")
        self.assertIn("test_assertion_failed", denied["reasons"])

    def test_constitutive_predicate_rules_reject_provenance_only_and_ci_obligation_under_tests_passed(self):
        # B1: tests_passed cannot be satisfied by provenance/SARIF/workflow-only policies.
        for ob, prof in (
            ("build_provenance", "ci.gh_attestation@1"),
            ("security_scan", "ci.sarif@1"),
            ("ci_workflow", "ci.gh_actions@1"),
        ):
            with self.subTest(non_test_only=prof):
                bad = policy(obligations=(ob,), obligation_profiles={ob: [prof]})
                with self.assertRaisesRegex(ValueError, "tests_passed requires at least one test execution"):
                    graph._validate_policy(jcs_bytes(bad))

        # B2: ci.obligation@1 is rejected for tests_passed at policy validation, judge, and certificate checker.
        bad_ob = policy(obligation_profiles={SUITE: ["ci.obligation@1"]})
        with self.assertRaisesRegex(ValueError, "ci.obligation@1 is not allowed"):
            graph._validate_policy(jcs_bytes(bad_ob))

        # Mixed profile list allowing ci.test_run@1 OR ci.sarif@1: policy is valid,
        # but supplying ONLY ci.sarif@1 cannot establish tests_passed (missing constitutive test proof).
        sarif_bytes = b'{"version":"2.1.0","runs":[]}'
        (self.work / "scan.sarif").write_bytes(sarif_bytes)
        sarif_body = {
            "schema": "evidence/1", "profile": "ci.sarif@1", "issuer": "ci",
            "subject": subject("tested_cases"),
            "context": {"policy": sha256_bytes(b"p"), "execution": sha256_bytes(b"e")},
            "observed_at": NOW, "valid_until": None, "origins": ["origin-a"], "deps": [],
            "native": [{"role": "sarif", "media_type": "application/sarif+json", "digest": sha256_bytes(sarif_bytes)}],
            "result": {
                "obligation": SUITE, "tool": "codeql", "revision_id": "1" * 40,
                "errors": 0, "warnings": 0, "notes": 0, "runs_checked": 1, "outcome": "pass",
            },
            "assumptions": [], "limitations": [],
        }
        sarif_entry = {
            "id": evidence_id(sarif_body), "body": sarif_body, "runner_attested": True,
            "artifact_paths": {"sarif": "scan.sarif"},
        }
        mixed_rules = policy(obligation_profiles={SUITE: ["ci.test_run@1", "ci.sarif@1"]})
        cfg = trust_config(mixed_rules)
        cfg["issuers"]["ci"]["allowed_profiles"].append("ci.sarif@1")
        cfg["issuers"]["ci"]["runner_attested_profiles"].append("ci.sarif@1")
        trust = load_trust_policy(jcs_bytes(cfg))
        wanted = jcs_bytes(claim(subject("tested_cases")))
        out = graph.evaluate_claim(wanted, [sarif_entry], jcs_bytes(mixed_rules), trust, **self.options)
        self.assertEqual(out["decision"], "defer")
        self.assertIn("missing_constitutive_test_evidence", out["reasons"])

        # Checker also rejects forged allow citing only ci.sarif@1 under tests_passed.
        good_run = receipt(scope=subject("tested_cases"))
        allow_res = graph.evaluate_claim(wanted, [good_run], jcs_bytes(mixed_rules), trust, **self.options)
        self.assertEqual(allow_res["decision"], "allow")
        forged_seal = allow_res["verdict"] | {"deps": [{"rel": "supports", "ref": sarif_entry["id"]}]}
        forged = allow_res | {
            "verdict": forged_seal, "verdict_id": evidence_id(forged_seal),
            "independence_witness": [sarif_entry["id"]],
        }
        ok, errors = epistemic.check_verdict_certificate(
            forged, _bodies([sarif_entry]), mixed_rules, trust, NOW, policy_bytes=jcs_bytes(mixed_rules),
        )
        self.assertFalse(ok)
        self.assertIn("missing_constitutive_test_evidence", errors)

    def test_certificate_enforced_on_evaluate_and_replay_and_policy_bytes_verified(self):
        import shutil
        import subprocess
        from assertide.trust import signing_payload

        verifier = shutil.which("ssh-keygen")
        self.assertIsNotNone(verifier)
        key = self.work / "p01-key"
        subprocess.run([verifier, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], cwd=self.work,
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
        algorithm, encoded, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
        rules = policy()
        raw_rules = jcs_bytes(rules)
        cfg = trust_config(rules)
        cfg["issuers"]["ci"]["public_keys"] = [
            dict(key_id="p01-key", algorithm=algorithm, key=f"{algorithm} {encoded}")
        ]
        trust = load_trust_policy(jcs_bytes(cfg))
        wanted = jcs_bytes(claim())
        base = receipt()
        sig = subprocess.run([verifier, "-Y", "sign", "-f", str(key), "-n", "evidence/1"],
                             input=signing_payload(base["id"]), cwd=self.work,
                             capture_output=True, check=True, timeout=10).stdout.decode("ascii")
        entry = base | {"signature": sig, "runner_attested": False}
        ssh_opts = dict(artifacts_dir=self.work, ssh_keygen_path=verifier)

        ok_res, stored = graph._evaluate(wanted, [entry], raw_rules, trust, **ssh_opts)
        self.assertEqual(ok_res["decision"], "allow")
        self.assertEqual(
            epistemic.check_verdict_certificate(ok_res, _bodies([entry]), rules, trust, NOW, policy_bytes=raw_rules),
            (True, []),
        )
        # Tampered policy_bytes fails pin check even when deserialized dict is unchanged.
        self.assertEqual(
            epistemic.check_verdict_certificate(
                ok_res, _bodies([entry]), rules, trust, NOW, policy_bytes=raw_rules + b" ",
            ),
            (False, ["policy_pin_mismatch"]),
        )
        # If certificate check fails, evaluate_claim and replay_from_ledger return error and NEVER append allow.
        ledger_path = self.work / "ledger.jsonl"
        graph._append_evaluation(ledger_path, None, ok_res, stored)
        before = ledger_path.read_bytes()
        with patch.object(epistemic, "check_verdict_certificate", return_value=(False, ["synthetic_divergence"])):
            failed_eval = graph.evaluate_claim(wanted, [entry], raw_rules, trust, **ssh_opts)
            self.assertEqual(failed_eval["decision"], "error")
            self.assertIn("certificate_check_failed", failed_eval["reasons"])
            failed_replay = graph.replay_from_ledger(
                ledger_path, wanted, raw_rules, trust, append_verdict=True, **ssh_opts,
            )
            self.assertEqual(failed_replay["decision"], "error")
            self.assertIn("certificate_check_failed", failed_replay["reasons"])
        self.assertEqual(ledger_path.read_bytes(), before)


class TestRunV2AndJUnitHardening(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="assertide-p02-")))
        self.options = dict(artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")

    def _ingest_xml(self, name: str, xml_text: str, *, version: int = 2, record_case_ids: bool = True):
        from assertide.adapters.git_ci import ingest_git_ci

        path = self.work / name
        path.write_text(xml_text, encoding="ascii")
        res = ingest_git_ci(
            path, subject_id="checkout", snapshot="git:sha1:" + "1" * 40,
            domain="ci", environment="staging", quantifier="tested_cases",
            issuer="ci", origins=["origin-a"], policy_digest=sha256_bytes(b"producer"),
            observed_at=NOW, runner_attested=True, record_case_ids=record_case_ids,
            profile_version=version,
        )
        return res["receipts"][0]

    def _review(self, entries, rules, *, claim_q="tested_cases"):
        cfg = trust_config(rules)
        cfg["issuers"]["ci"]["allowed_profiles"].append("ci.test_run@2")
        cfg["issuers"]["ci"]["runner_attested_profiles"].append("ci.test_run@2")
        trust = load_trust_policy(jcs_bytes(cfg))
        wanted = jcs_bytes(claim(subject(claim_q)))
        return graph.build_handoff_report(wanted, entries, jcs_bytes(rules), trust, **self.options), trust

    def test_b3_junit_never_positive_by_subtraction_for_v1_and_v2(self):
        cases = (
            ("anonymous", '<testsuite tests="1"><testcase/></testsuite>', "defer", "unknown_test_outcomes_present"),
            ("status-failed", '<testsuite tests="1" failures="0"><testcase name="a" status="failed"/></testsuite>',
             "deny", "test_assertion_failed"),
            ("status-unknown", '<testsuite tests="1"><testcase name="a" status="mystery"/></testsuite>',
             "defer", "unknown_test_outcomes_present"),
            ("flaky-child", '<testsuite tests="1"><testcase name="a"><flakyFailure/></testcase></testsuite>',
             "defer", "flaky_tests_present"),
            ("fail-then-pass", '<testsuite tests="2" failures="1"><testcase name="a"><failure/></testcase>'
                               '<testcase name="a"/></testsuite>', "deny", "test_assertion_failed"),
        )
        for version in (1, 2):
            for label, xml_text, decision, reason in cases:
                with self.subTest(version=version, case=label):
                    entry = self._ingest_xml(f"{label}-v{version}.xml", xml_text, version=version)
                    report, _ = self._review([entry], policy(max_skipped=1))
                    self.assertEqual(report["decision"], decision, (label, version, report["reasons"]))
                    self.assertIn(reason, report["reasons"])

    def test_v2_flaky_retry_policy_distinct_execution_conflicts_and_collisions(self):
        # Flaky test: denied by default ("forbid"), allowed under "allow_flaky_pass",
        # but still NEVER satisfies required_passed_case_ids (clean first-try pass only).
        flaky = self._ingest_xml(
            "flaky.xml",
            '<testsuite tests="1"><testcase classname="Billing" name="refund"><flakyFailure/></testcase></testsuite>',
            version=2,
        )
        self.assertEqual((flaky["body"]["result"]["flaky"], flaky["body"]["result"]["passed"]), (1, 0))
        self.assertEqual(flaky["body"]["result"]["passed_case_ids"], [])
        self.assertEqual(flaky["body"]["result"]["collected_case_ids"], ["Billing::refund"])

        rep_allow, _ = self._review([flaky], policy(retry_policy="allow_flaky_pass"))
        self.assertEqual((rep_allow["decision"], rep_allow["certificate_verified"]), ("allow", True))

        rep_req_passed, _ = self._review(
            [flaky],
            policy(retry_policy="allow_flaky_pass",
                   required_passed_case_ids={SUITE: ["Billing::refund"]}),
        )
        self.assertEqual(rep_req_passed["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", rep_req_passed["reasons"])

        # Same ID pass + skip is conflicting (flaky), never closes required_passed_case_ids.
        pass_skip = self._ingest_xml(
            "pass-skip.xml",
            '<testsuite tests="2" skipped="1"><testcase name="refund"/><testcase name="refund"><skipped/></testcase></testsuite>',
            version=2,
        )
        self.assertIn("conflicting_case_outcomes", pass_skip["body"]["limitations"])
        self.assertEqual(pass_skip["body"]["result"]["passed_case_ids"], [])
        rep_ps, _ = self._review([pass_skip], policy(max_skipped=1, required_passed_case_ids={SUITE: ["refund"]}))
        self.assertEqual(rep_ps["decision"], "defer")

        # Duplicate passes of the same ID count as ONE distinct executed case.
        dup = self._ingest_xml(
            "dup.xml",
            '<testsuite tests="2"><testcase name="A"/><testcase name="A"/></testsuite>',
            version=2,
        )
        self.assertEqual((dup["body"]["result"]["collected"], dup["body"]["result"]["executed"],
                          dup["body"]["result"]["passed"]), (1, 1, 1))
        self.assertEqual(len(dup["body"]["result"]["attempts"]), 2)
        rep_dup, _ = self._review([dup], policy(min_distinct_executed={SUITE: 2}))
        self.assertEqual(rep_dup["decision"], "defer")
        self.assertIn("insufficient_executed_tests", rep_dup["reasons"])

        # classname="A", name="B" colliding with classname=None, name="A::B" is excluded from passed_case_ids.
        col = self._ingest_xml(
            "collision.xml",
            '<testsuite tests="2"><testcase classname="A" name="B"/><testcase name="A::B"/></testsuite>',
            version=2,
        )
        self.assertIn("case_id_collision", col["body"]["limitations"])
        self.assertEqual(col["body"]["result"]["passed_case_ids"], [])
        rep_col, _ = self._review([col], policy(required_passed_case_ids={SUITE: ["A::B"]}))
        self.assertEqual(rep_col["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", rep_col["reasons"])

    def test_b4_legacy_v1_fails_closed_on_ambiguous_json_census_and_v2_policy_fields(self):
        # Legacy JSON @1 with 2 collected, 1 passed, 1 skipped, case_ids=["refund"] (len == passed):
        # ambiguous whether "refund" was the passed test or the skipped test -> must NOT allow!
        (self.work / "synthetic.json").write_bytes(ARTIFACT)
        base = receipt(scope=subject("tested_cases"))
        ambiguous_body = base["body"] | {
            "result": {
                "obligation": SUITE, "exit_code": 0, "collected": 2, "passed": 1,
                "failed": 0, "outcome": "partial", "case_ids": ["refund"],
            },
        }
        ambiguous = base | {"id": evidence_id(ambiguous_body), "body": ambiguous_body}
        rules = policy(max_skipped=1, required_case_ids={SUITE: ["refund"]})
        rep, trust = self._review([ambiguous], rules)
        self.assertEqual(rep["decision"], "defer")
        self.assertIn("ambiguous_legacy_case_ids", rep["reasons"])

        # Checker also rejects a forged allow citing ambiguous_body.
        clean_v2 = self._ingest_xml("clean.xml", '<testsuite tests="1"><testcase name="refund"/></testsuite>', version=2)
        ok_rep, _ = self._review([clean_v2], rules)
        self.assertEqual((ok_rep["decision"], ok_rep["certificate_verified"]), ("allow", True))
        forged_seal = ok_rep["verdict"] | {"deps": [{"rel": "supports", "ref": ambiguous["id"]}]}
        forged = ok_rep | {
            "verdict": forged_seal, "verdict_id": evidence_id(forged_seal),
            "independence_witness": [ambiguous["id"]],
        }
        ok, errors = epistemic.check_verdict_certificate(
            forged, _bodies([ambiguous]), rules, trust, NOW, policy_bytes=jcs_bytes(rules),
        )
        self.assertFalse(ok)
        self.assertIn(f"ineligible_support:{ambiguous['id']}", errors)

        # Legacy @1 JUnit XML fails closed under new @2-only policy requirements.
        v1_xml = self._ingest_xml("v1.xml", '<testsuite tests="1"><testcase name="refund"/></testsuite>', version=1)
        for extra_policy, expected_reason in (
            ({"required_passed_case_ids": {SUITE: ["refund"]}}, "legacy_profile_lacks_per_case_outcomes"),
            ({"required_collected_case_ids": {SUITE: ["refund"]}}, "legacy_profile_lacks_per_case_outcomes"),
            ({"min_distinct_executed": {SUITE: 1}}, "legacy_profile_lacks_distinct_execution_counts"),
        ):
            with self.subTest(extra_policy=extra_policy):
                rep_leg, _ = self._review([v1_xml], policy(**extra_policy))
                self.assertEqual(rep_leg["decision"], "defer")
                self.assertIn(expected_reason, rep_leg["reasons"])

    def test_v2_end_to_end_cli_profile_version_2_and_j1_j2_j3_matrix(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from assertide import cli

        def run_cli(*args):
            buf = io.BytesIO()
            out = io.TextIOWrapper(buf, encoding="utf-8")
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main([str(a) for a in args])
            out.flush()
            return code, buf.getvalue().decode("utf-8"), err.getvalue()

        for label, xml_text, expected_code, expected_decision, expected_reason in (
            ("J1-refund-passed-cosmetic-skipped",
             '<testsuite tests="2" skipped="1"><testcase classname="Billing" name="refund"/>'
             '<testcase classname="Billing" name="cosmetic"><skipped/></testcase></testsuite>',
             0, "allow", None),
            ("J2-refund-skipped-cosmetic-passed",
             '<testsuite tests="2" skipped="1"><testcase classname="Billing" name="refund"><skipped/></testcase>'
             '<testcase classname="Billing" name="cosmetic"/></testsuite>',
             1, "defer", "missing_required_passed_case_ids"),
            ("J3-all-skipped-zero-passed",
             '<testsuite tests="1" skipped="1"><testcase classname="Billing" name="refund"><skipped/></testcase></testsuite>',
             1, "defer", "tests_skipped_or_not_run"),
        ):
            with self.subTest(case=label):
                case = self.work / f"cli-{label}"
                xml = self.work / f"{label}.xml"
                xml.write_text(xml_text, encoding="ascii")
                code, out, err = run_cli(
                    "init", "--out", case, "--subject", "billing", "--snapshot", "git:sha1:" + "1" * 40,
                    "--as-of", NOW, "--domain", "billing", "--environment", "ci",
                    "--quantifier", "tested_cases", "--issuer", "ci", "--origin", "origin:ci",
                    "--principal", "ci@example.invalid", "--runner-attested", "--json",
                )
                self.assertEqual(code, 0, (out, err))
                # Pin v2 policy requiring collected + passed refund with max_skipped=1.
                pol_path, trust_path = case / "policy.json", case / "trust_policy.json"
                pol = epistemic.load_strict_json(pol_path.read_bytes()) | {
                    "max_skipped": 1,
                    "required_collected_case_ids": {SUITE: ["Billing::refund"]},
                    "required_passed_case_ids": {SUITE: ["Billing::refund"]},
                    "min_distinct_executed": {SUITE: 1},
                }
                pol_bytes = jcs_bytes(pol)
                pol_path.write_bytes(pol_bytes)
                tp = epistemic.load_strict_json(trust_path.read_bytes()) | {
                    "pinned_policy_digest": sha256_bytes(pol_bytes),
                }
                trust_path.write_bytes(jcs_bytes(tp))

                code, out, err = run_cli(
                    "ingest", "git-ci", xml, "--profile-version", "2", "--case", case, "--stage",
                    "--runner-attested", "--append-bundle", case / "receipts.json", "--allow-advisory", "--json",
                )
                self.assertEqual(code, 0, (out, err))
                rec = epistemic.load_strict_json(out.encode("utf-8"))["receipts"][0]
                self.assertEqual(rec["body"]["profile"], "ci.test_run@2")

                code, out, err = run_cli(
                    "review", "--case", case, "--allow-runner-attested", "--format", "json",
                )
                self.assertEqual(code, expected_code, (out, err))
                verdict = epistemic.load_strict_json(out.encode("utf-8"))
                self.assertEqual(verdict["decision"], expected_decision)
                if expected_reason:
                    self.assertIn(expected_reason, verdict["reasons"])
                else:
                    self.assertIs(verdict["certificate_verified"], True)

    def test_v2_envelope_rejects_inconsistent_counts_and_overlapping_id_sets(self):
        good = self._ingest_xml(
            "good-v2.xml",
            '<testsuite tests="2" skipped="1"><testcase name="ok"/><testcase name="sk"><skipped/></testcase></testsuite>',
            version=2,
        )["body"]
        self.assertTrue(validate_envelope(good).valid_envelope)
        for label, mutated_result in (
            ("bad-sum", good["result"] | {"passed": 2}),
            ("overlapping-ids", good["result"] | {"passed_case_ids": ["ok", "sk"]}),
            ("pass-with-skip", good["result"] | {"outcome": "pass"}),
            ("bad-plan-digest", good["result"] | {"plan_digest": "not-a-digest"}),
        ):
            with self.subTest(tampered=label):
                self.assertFalse(validate_envelope(good | {"result": mutated_result}).valid_envelope)


class VerifiedAlternativesGapAndHorizons(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="assertide-p1-")))
        (self.work / "synthetic.json").write_bytes(ARTIFACT)
        self.options = dict(artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")

    def _judge(self, entries, rules, wanted, *, as_of=None, **extra):
        trust = load_trust_policy(jcs_bytes(trust_config(rules)))
        dossier = graph.admit_dossier(entries, trust, **self.options)
        res = graph.judge_dossier(dossier, jcs_bytes(wanted), jcs_bytes(rules), trust, as_of=as_of, **extra)
        return res, dossier, trust

    def test_q1_q2_q3_verified_alternatives_reevaluation_and_certificate(self):
        wanted = claim(subject("universal"))

        # Q1: 1 origin required, single + tested_cases -> verified_alternatives returns ONLY tested_cases (allow + cert).
        r_single = receipt(scope=subject("single"), origins=("origin-a",), nonce="q1-s")
        r_tc = receipt(scope=subject("tested_cases"), origins=("origin-a",), nonce="q1-tc")
        rules_q1 = policy(minimum=1, allow_scope_inclusion=True)
        res_q1, _, _ = self._judge([r_single, r_tc], rules_q1, wanted)
        self.assertEqual(res_q1["decision"], "defer")
        self.assertEqual([row["subject"]["scope"]["quantifier"] for row in res_q1["verified_alternatives"]],
                         ["tested_cases"])
        self.assertIs(res_q1["verified_alternatives"][0]["certificate_verified"], True)
        self.assertEqual(res_q1["verified_alternatives"][0]["action_authority"], "none")
        self.assertTrue(res_q1["alternatives_search_complete"])

        # Q2: 2 origins required, only 1 origin at tested_cases -> NO verified alternative even though open==[].
        rules_q2 = policy(minimum=2, allow_scope_inclusion=True)
        res_q2, _, _ = self._judge([r_tc], rules_q2, wanted)
        self.assertEqual(res_q2["decision"], "defer")
        self.assertEqual(res_q2["verified_alternatives"], [])
        self.assertEqual(res_q2["first_gap"]["code"], "insufficient_independent_origins")
        self.assertIn("0/2", res_q2["first_gap"]["summary"])

        # Q3: 2 origins required, origin-a at tested_cases + origin-b at single -> ONLY single reaches allow!
        r_single_b = receipt(scope=subject("single"), origins=("origin-b",), nonce="q3-sb")
        res_q3, _, _ = self._judge([r_tc, r_single_b], rules_q2, wanted)
        self.assertEqual(res_q3["decision"], "defer")
        self.assertEqual([row["subject"]["scope"]["quantifier"] for row in res_q3["verified_alternatives"]],
                         ["single"])
        self.assertEqual(len(res_q3["verified_alternatives"][0]["independence_witness"]), 2)

        # Budget exhaustion sets alternatives_search_complete=False.
        res_budget, _, _ = self._judge([r_single, r_tc], rules_q1, wanted, max_alternative_candidates=1)
        self.assertFalse(res_budget["alternatives_search_complete"])

    def test_appeal_challenge_on_parent_claim_blocks_narrower_alternatives_and_revoke_restores(self):
        wanted = claim(subject("universal"))
        parent_cid = sha256_bytes(jcs_bytes(wanted))
        r_tc = receipt(scope=subject("tested_cases"), origins=("origin-a",), nonce="app-tc")
        # Direct challenge targeting the parent universal claim CID.
        challenge = {
            "id": "",
            "body": {
                "schema": "evidence/1", "profile": "evidence.change@1", "issuer": "ci",
                "subject": wanted["subject"],
                "context": {"policy": sha256_bytes(b"p"), "execution": sha256_bytes(b"ch")},
                "observed_at": NOW, "valid_until": None, "origins": ["origin-b"],
                "deps": [{"rel": "contradicts", "ref": parent_cid}],
                "native": [{"role": "notice", "media_type": "application/json", "digest": sha256_bytes(ARTIFACT)}],
                "result": {"event": "challenge"}, "assumptions": [], "limitations": [],
            },
            "runner_attested": True,
            "artifact_paths": {"notice": "synthetic.json"},
        }
        challenge["id"] = evidence_id(challenge["body"])
        rules = policy(minimum=1, allow_scope_inclusion=True)

        contested, _, _ = self._judge([r_tc, challenge], rules, wanted)
        self.assertEqual((contested["decision"], contested["status"]), ("defer", "contested"))
        self.assertEqual(contested["verified_alternatives"], [])

        # Revoking the challenge restores the verified narrower alternative.
        revoke_ch = event("revoke", challenge, observed=NOW)
        restored, _, _ = self._judge([r_tc, challenge, revoke_ch], rules, wanted)
        self.assertEqual(restored["decision"], "defer")
        self.assertEqual([row["subject"]["scope"]["quantifier"] for row in restored["verified_alternatives"]],
                         ["tested_cases"])

    def test_cross_environment_receipt_never_enters_verified_alternatives(self):
        wanted = claim(subject("universal", environment="production"))
        fixture_rec = receipt(scope=subject("tested_cases", environment="fixture"), origins=("origin-a",))
        rules = policy(minimum=1, allow_scope_inclusion=True)
        res, _, _ = self._judge([fixture_rec], rules, wanted)
        self.assertEqual(res["decision"], "defer")
        self.assertEqual(res["verified_alternatives"], [])

    def test_t1_and_t2_multi_horizons_and_clock_mode(self):
        d10 = "2026-12-10T12:00:00Z"
        d11 = "2026-12-11T12:00:00Z"
        d12 = "2026-12-12T12:00:00Z"

        # T1: bounded expires Dec 11, tested_cases expires Dec 12 -> claim_stable_until=Dec 11, stable_until=Dec 12.
        wanted_t1 = claim(subject("universal"), as_of=d10)
        r_bounded = receipt(scope=subject("bounded"), origins=("origin-a",), observed=d10, until=d11, nonce="t1-b")
        r_tc = receipt(scope=subject("tested_cases"), origins=("origin-b",), observed=d10, until=d12, nonce="t1-tc")
        rules_t1 = policy(minimum=1, allow_scope_inclusion=True)
        res_t1, _, _ = self._judge([r_bounded, r_tc], rules_t1, wanted_t1)
        self.assertEqual(res_t1["clock_mode"], "historical_replay")
        self.assertEqual(res_t1["as_of"], d10)
        self.assertEqual(res_t1["stable_until"], d12)
        self.assertEqual(res_t1["claim_stable_until"], d11)
        self.assertEqual((res_t1["review_by"], res_t1["review_by_reason"]), (d11, "claim_narrowed"))
        self.assertEqual([row["subject"]["scope"]["quantifier"] for row in res_t1["verified_alternatives"]],
                         ["bounded"])
        self.assertEqual([s["quantifier"] for s in res_t1["claim_next_change"]["verified_scopes"]],
                         ["tested_cases"])

        # T2: 2 supports (A expires Dec 11, B expires Dec 12), min=1 -> SPOF onset Dec 11, verdict expires Dec 12.
        wanted_t2 = claim(subject("tested_cases"), as_of=d10)
        r_a = receipt(scope=subject("tested_cases"), origins=("origin-a",), observed=d10, until=d11, nonce="t2-a")
        r_b = receipt(scope=subject("tested_cases"), origins=("origin-b",), observed=d10, until=d12, nonce="t2-b")
        rules_t2 = policy(minimum=1, allow_scope_inclusion=False)
        res_t2, _, _ = self._judge([r_a, r_b], rules_t2, wanted_t2, as_of=d10)
        self.assertEqual(res_t2["clock_mode"], "caller_pinned")
        self.assertEqual(res_t2["decision"], "allow")
        self.assertEqual(res_t2["critical_origins"], [])
        self.assertEqual(res_t2["stable_until"], d12)
        self.assertEqual(res_t2["resilience_stable_until"], d11)
        self.assertTrue(res_t2["resilience_next_change"]["spof_onset"])
        self.assertEqual(res_t2["resilience_next_change"]["critical_origins"], ["origin-b"])
        self.assertEqual((res_t2["review_by"], res_t2["review_by_reason"]), (d11, "spof_onset"))

    def test_brief_and_markdown_cards_surface_verified_say_first_gap_clock_and_details(self):
        import io
        from contextlib import redirect_stdout
        from assertide import cli

        d10, d11, d12 = "2026-12-10T12:00:00Z", "2026-12-11T12:00:00Z", "2026-12-12T12:00:00Z"
        wanted = claim(subject("universal"), as_of=d10)
        r_b = receipt(scope=subject("bounded"), origins=("origin-a",), observed=d10, until=d11, nonce="ux-b")
        r_tc = receipt(scope=subject("tested_cases"), origins=("origin-b",), observed=d10, until=d12, nonce="ux-tc")
        rules = policy(minimum=1, allow_scope_inclusion=True)
        trust = load_trust_policy(jcs_bytes(trust_config(rules)))
        report = graph.build_handoff_report(
            jcs_bytes(wanted), [r_b, r_tc], jcs_bytes(rules), trust, **self.options,
        )
        brief = cli._brief_card(report)
        self.assertLessEqual(len(brief.encode("utf-8")) + 1, 1536)
        self.assertIn("as_of: 2026-12-10T12:00:00Z (replay)", brief)
        self.assertIn("review_by: 2026-12-11T12:00:00Z (claim_narrowed)", brief)
        self.assertIn("say [verified allow]:", brief)
        self.assertIn("bounded", brief)
        self.assertIn("first_gap:", brief)
        self.assertNotIn("accept_advisory", brief)

        import html
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._handoff_card(report, markdown=True, color=False)
        md = html.unescape(buf.getvalue())
        self.assertIn("**Decision: DEFER**", md)
        self.assertIn("**Verified Statement:**", md)
        self.assertIn("**First Gap:** evidence does not cover staging/universal; verified narrower: bounded", md)
        self.assertIn("<details>", md)
        self.assertIn("claim_stable_until", md)


class ExecutionPlanAndAttestedReplication(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="assertide-p2-")))
        self.options = dict(artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")

    def _run_cli(self, *args):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from assertide import cli

        buf = io.BytesIO()
        out = io.TextIOWrapper(buf, encoding="utf-8")
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main([str(a) for a in args])
        out.flush()
        return code, buf.getvalue().decode("utf-8"), err.getvalue()

    def _review(self, entries, rules, *, claim_q="tested_cases"):
        cfg = trust_config(rules)
        for prof in ("ci.test_run@2", "ci.execution_plan@1"):
            cfg["issuers"]["ci"]["allowed_profiles"].append(prof)
            cfg["issuers"]["ci"]["runner_attested_profiles"].append(prof)
        trust = load_trust_policy(jcs_bytes(cfg))
        wanted = jcs_bytes(claim(subject(claim_q)))
        return graph.build_handoff_report(wanted, entries, jcs_bytes(rules), trust, **self.options), trust

    def test_p21_execution_plan_silent_omission_vs_authorized_exclusion_and_opt_in(self):
        from assertide.adapters.execution_plan import ingest_execution_plan
        from assertide.adapters.git_ci import ingest_git_ci

        plan_time = "2026-12-06T11:30:00Z"
        run_time = "2026-12-06T11:45:00Z"
        plan_missing = self.work / "plan-strict.json"
        plan_missing.write_text(
            '{"plan_id":"tia-1","obligation":"suite_tests","expected_groups":["billing"],'
            '"expected_cases":["Billing::cosmetic","Billing::refund"],"authorized_exclusions":[],"anchor_ref":null}',
            encoding="ascii",
        )
        plan_excluded = self.work / "plan-excluded.json"
        plan_excluded.write_text(
            '{"plan_id":"tia-2","obligation":"suite_tests","expected_groups":["billing"],'
            '"expected_cases":["Billing::cosmetic","Billing::refund"],'
            '"authorized_exclusions":[{"case_id":"Billing::cosmetic","reason":"TIA: untouched UI"}],'
            '"anchor_ref":"rekor:log-entry-42"}',
            encoding="ascii",
        )
        xml = self.work / "refund-only.xml"
        xml.write_text(
            '<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>',
            encoding="ascii",
        )
        common = dict(
            subject_id="checkout", snapshot="git:sha1:" + "1" * 40,
            domain="ci", environment="staging", quantifier="tested_cases",
            issuer="ci", origins=["origin-a"], policy_digest=sha256_bytes(b"producer"),
            runner_attested=True,
        )
        p_strict = ingest_execution_plan(plan_missing, observed_at=plan_time, **common)["receipts"][0]
        self.assertIn("plan_anteriority_unanchored", p_strict["body"]["limitations"])
        p_excl = ingest_execution_plan(plan_excluded, observed_at=plan_time, **common)["receipts"][0]
        self.assertNotIn("plan_anteriority_unanchored", p_excl["body"]["limitations"])

        # Plan alone NEVER discharges tests_passed.
        rep_plan_only, _ = self._review([p_strict], policy(require_execution_plan=True))
        self.assertEqual(rep_plan_only["decision"], "defer")

        eid_billing = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-1", "attempt": 1, "group": "billing",
        }

        # Silent omission: run bound to strict plan omits Billing::cosmetic -> defer under require_execution_plan=True,
        # while default require_execution_plan=False stays allow (opt-in zero drift) and still reports plan_completeness!
        run_strict = ingest_git_ci(
            xml, profile_version=2, plan_digest=p_strict["id"], execution_identity=eid_billing,
            observed_at=run_time, **common,
        )["receipts"][0]
        rep_default, _ = self._review([p_strict, run_strict], policy())
        self.assertEqual((rep_default["decision"], rep_default["certificate_verified"]), ("allow", True))
        self.assertEqual(rep_default["plan_completeness"]["status"], "incomplete")
        self.assertEqual(rep_default["plan_completeness"]["missing_cases"], ["Billing::cosmetic"])
        self.assertEqual(rep_default["plan_completeness"]["missing_expected_groups"], [])

        rep_enforced, trust_enforced = self._review([p_strict, run_strict], policy(require_execution_plan=True))
        self.assertEqual(rep_enforced["decision"], "defer")
        self.assertIn("plan_cases_missing", rep_enforced["reasons"])
        self.assertIn("Billing::cosmetic", rep_enforced["first_gap"]["summary"])

        # Authorized exclusion: same XML bound to p_excl -> allow + certificate verified + exclusion disclosed!
        run_excl = ingest_git_ci(
            xml, profile_version=2, plan_digest=p_excl["id"], execution_identity=eid_billing,
            observed_at=run_time, **common,
        )["receipts"][0]
        rules_excl = policy(require_execution_plan=True)
        rep_ok, trust_ok = self._review([p_excl, run_excl], rules_excl)
        self.assertEqual((rep_ok["decision"], rep_ok["certificate_verified"]), ("allow", True))
        self.assertEqual(rep_ok["plan_completeness"]["status"], "complete")
        self.assertEqual(rep_ok["plan_completeness"]["missing_expected_groups"], [])
        self.assertEqual(rep_ok["plan_completeness"]["excluded_cases"][0]["case_id"], "Billing::cosmetic")
        self.assertIn("plan_authorized_exclusions: Billing::cosmetic", rep_ok["limitations"])

        # Post-execution plan (observed_at AFTER run_time) fails closed with plan_binding_mismatch.
        p_late = ingest_execution_plan(plan_excluded, observed_at=NOW, **common)["receipts"][0]
        run_late = ingest_git_ci(
            xml, profile_version=2, plan_digest=p_late["id"], execution_identity=eid_billing,
            observed_at=run_time, **common,
        )["receipts"][0]
        rep_late, _ = self._review([p_late, run_late], rules_excl)
        self.assertEqual(rep_late["decision"], "defer")
        self.assertIn("plan_binding_mismatch", rep_late["reasons"])

        # Certificate checker rejects forged allow missing required execution plan.
        forged_verdict = rep_ok["verdict"] | {
            "deps": [dep for dep in rep_ok["verdict"]["deps"] if dep["rel"] != "qualifies"],
        }
        forged = rep_ok | {"verdict": forged_verdict, "verdict_id": evidence_id(forged_verdict)}
        ok, errors = epistemic.check_verdict_certificate(
            forged, _bodies([p_excl, run_excl]), rules_excl, trust_ok, NOW, policy_bytes=jcs_bytes(rules_excl),
        )
        self.assertFalse(ok)
        self.assertIn("execution_plan_incomplete", errors)

    def test_p21_execution_plan_expected_groups_completeness_and_certificate(self):
        from assertide.adapters.execution_plan import ingest_execution_plan
        from assertide.adapters.git_ci import ingest_git_ci

        plan_time = "2026-12-06T11:30:00Z"
        run_time = "2026-12-06T11:45:00Z"
        plan_groups = self.work / "plan-groups.json"
        plan_groups.write_text(
            '{"plan_id":"tia-groups","obligation":"suite_tests",'
            '"expected_groups":["billing","payments"],"expected_cases":[],'
            '"authorized_exclusions":[],"anchor_ref":"rekor:log-entry-99"}',
            encoding="ascii",
        )
        xml_billing = self.work / "billing.xml"
        xml_billing.write_text(
            '<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>',
            encoding="ascii",
        )
        xml_payments = self.work / "payments.xml"
        xml_payments.write_text(
            '<testsuite tests="1"><testcase classname="Payments" name="capture"/></testsuite>',
            encoding="ascii",
        )
        common = dict(
            subject_id="checkout", snapshot="git:sha1:" + "1" * 40,
            domain="ci", environment="staging", quantifier="tested_cases",
            issuer="ci", origins=["origin-a"], policy_digest=sha256_bytes(b"producer"),
            runner_attested=True,
        )
        plan_rec = ingest_execution_plan(plan_groups, observed_at=plan_time, **common)["receipts"][0]
        eid_billing = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-200", "attempt": 1, "group": "billing",
        }
        eid_payments = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-200", "attempt": 1, "group": "payments",
        }

        # Run without execution_identity cannot satisfy expected_groups.
        run_no_eid = ingest_git_ci(
            xml_billing, profile_version=2, plan_digest=plan_rec["id"], observed_at=run_time, **common,
        )["receipts"][0]
        rep_no_eid, _ = self._review([plan_rec, run_no_eid], policy(require_execution_plan=True))
        self.assertEqual(rep_no_eid["decision"], "defer")
        self.assertEqual(rep_no_eid["plan_completeness"]["status"], "incomplete")
        self.assertEqual(rep_no_eid["plan_completeness"]["missing_expected_groups"], ["billing", "payments"])
        self.assertIn("missing_expected_groups", rep_no_eid["reasons"])
        self.assertEqual(rep_no_eid["first_gap"]["code"], "missing_expected_groups")

        # Only "billing" executed: default policy allows with incomplete plan disclosure; enforced policy defers.
        run_billing = ingest_git_ci(
            xml_billing, profile_version=2, plan_digest=plan_rec["id"], execution_identity=eid_billing,
            observed_at=run_time, **common,
        )["receipts"][0]
        rep_optin_off, _ = self._review([plan_rec, run_billing], policy())
        self.assertEqual((rep_optin_off["decision"], rep_optin_off["certificate_verified"]), ("allow", True))
        self.assertEqual(rep_optin_off["plan_completeness"]["status"], "incomplete")
        self.assertEqual(rep_optin_off["plan_completeness"]["missing_expected_groups"], ["payments"])

        rules_req = policy(require_execution_plan=True)
        rep_missing_grp, _ = self._review([plan_rec, run_billing], rules_req)
        self.assertEqual(rep_missing_grp["decision"], "defer")
        self.assertIn("missing_expected_groups", rep_missing_grp["reasons"])
        self.assertEqual(rep_missing_grp["first_gap"]["code"], "missing_expected_groups")
        self.assertIn("payments", rep_missing_grp["first_gap"]["summary"])
        self.assertEqual(rep_missing_grp["first_gap"]["detail"]["missing_expected_groups"], ["payments"])

        # Executing both expected groups satisfies completeness and passes check_verdict_certificate.
        run_payments = ingest_git_ci(
            xml_payments, profile_version=2, plan_digest=plan_rec["id"], execution_identity=eid_payments,
            observed_at=run_time, **common,
        )["receipts"][0]
        rep_complete, trust_req = self._review([plan_rec, run_billing, run_payments], rules_req)
        self.assertEqual((rep_complete["decision"], rep_complete["certificate_verified"]), ("allow", True))
        self.assertEqual(rep_complete["plan_completeness"]["status"], "complete")
        self.assertEqual(rep_complete["plan_completeness"]["missing_expected_groups"], [])

        # Forged verdict omitting the "payments" support receipt fails check_verdict_certificate.
        forged_verdict = rep_complete["verdict"] | {
            "deps": [dep for dep in rep_complete["verdict"]["deps"] if dep["ref"] != run_payments["id"]],
        }
        forged = rep_complete | {
            "verdict": forged_verdict,
            "verdict_id": evidence_id(forged_verdict),
            "independence_witness": [run_billing["id"]],
        }
        ok, errors = epistemic.check_verdict_certificate(
            forged, _bodies([plan_rec, run_billing, run_payments]), rules_req, trust_req, NOW,
            policy_bytes=jcs_bytes(rules_req),
        )
        self.assertFalse(ok)
        self.assertIn("execution_plan_incomplete", errors)

    def test_p23_reverse_index_and_impact_for_plan_and_oracle_changes(self):
        from assertide.adapters.execution_plan import ingest_execution_plan
        from assertide.adapters.git_ci import ingest_git_ci

        plan_time = "2026-12-06T11:30:00Z"
        run_time = "2026-12-06T11:45:00Z"
        plan_v1 = self.work / "plan-v1.json"
        plan_v1.write_text(
            '{"plan_id":"tia-billing","obligation":"suite_tests","expected_groups":["billing"],'
            '"expected_cases":["Billing::refund"],"authorized_exclusions":[],"anchor_ref":"rekor:1"}',
            encoding="ascii",
        )
        plan_v2 = self.work / "plan-v2.json"
        plan_v2.write_text(
            '{"plan_id":"tia-billing","obligation":"suite_tests","expected_groups":["billing","payments"],'
            '"expected_cases":["Billing::refund","Payments::capture"],"authorized_exclusions":[],"anchor_ref":"rekor:2"}',
            encoding="ascii",
        )
        plan_other_id = self.work / "plan-other-id.json"
        plan_other_id.write_text(
            '{"plan_id":"tia-billing-alt","obligation":"suite_tests","expected_groups":["billing"],'
            '"expected_cases":["Billing::refund"],"authorized_exclusions":[],"anchor_ref":"rekor:3"}',
            encoding="ascii",
        )
        xml = self.work / "refund.xml"
        xml.write_text('<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>', encoding="ascii")
        common = dict(
            subject_id="checkout", snapshot="git:sha1:" + "1" * 40,
            domain="ci", environment="staging", quantifier="tested_cases",
            issuer="ci", origins=["origin-a"], policy_digest=sha256_bytes(b"producer"),
            runner_attested=True,
        )
        eid_billing = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-300", "attempt": 1, "group": "billing",
        }
        p1 = ingest_execution_plan(plan_v1, observed_at=plan_time, **common)["receipts"][0]
        native_plan_digest = p1["body"]["native"][0]["digest"]
        r1 = ingest_git_ci(
            xml, profile_version=2, plan_digest=native_plan_digest, execution_identity=eid_billing,
            oracle_id="oracle:billing-v1", observed_at=run_time, **common,
        )["receipts"][0]

        rules = policy(require_execution_plan=True)
        cfg = trust_config(rules)
        for prof in ("ci.test_run@2", "ci.execution_plan@1"):
            cfg["issuers"]["ci"]["allowed_profiles"].append(prof)
            cfg["issuers"]["ci"]["runner_attested_profiles"].append(prof)
        trust = load_trust_policy(jcs_bytes(cfg))
        ledger_path = self.work / "impact-ledger.jsonl"
        out, stored = graph._evaluate(
            jcs_bytes(claim(subject("tested_cases"))), [p1, r1], jcs_bytes(rules), trust,
            verify_certificate=True, **self.options,
        )
        self.assertEqual(out["decision"], "allow")
        graph._append_evaluation(ledger_path, None, out, stored)
        vid = out["verdict_id"]
        graph.Ledger.append(ledger_path, dict(
            kind="decision_ref", decision_id="release-42", verdict_ids=[vid],
            decision_policy="external-policy", mandate_ref=None, recorded_at=NOW,
        ))

        index = graph.ReverseIndex(graph.Ledger.load(ledger_path))

        # Changed oracle_id (full selector and alias) hits run, verdict, and decision.
        for trigger in ("input:oracle:oracle:billing-v1", "oracle:billing-v1"):
            rep = index.impact([trigger])
            self.assertIn(r1["id"], rep.affected_receipts)
            self.assertEqual(rep.affected_verdicts, [vid])
            self.assertEqual(rep.decisions_needing_review, ["release-42"])

        # Changed plan_id and plan_digest (receipt ID or native plan digest) hit plan, run, verdict, and decision.
        for trigger in ("input:plan:tia-billing", "tia-billing",
                        "input:plan_digest:" + p1["id"], "input:plan_digest:" + native_plan_digest):
            rep = index.impact([trigger])
            self.assertEqual(rep.affected_verdicts, [vid], trigger)
            self.assertEqual(rep.decisions_needing_review, ["release-42"], trigger)

        # Incoming revised ci.execution_plan@1 with same plan_id on a NEW snapshot hits prior verdict via input:plan.
        p2 = ingest_execution_plan(
            plan_v2, observed_at=NOW, **(common | {"snapshot": "git:sha1:" + "2" * 40}),
        )["receipts"][0]
        rep_plan_receipt = index.impact_for_receipt(p2["body"])
        self.assertEqual(rep_plan_receipt.affected_verdicts, [vid])
        self.assertEqual(rep_plan_receipt.decisions_needing_review, ["release-42"])

        # Incoming ci.execution_plan@1 with a DIFFERENT plan_id on same subject/domain/obligation hits via obligation selector.
        p_alt = ingest_execution_plan(
            plan_other_id, observed_at=NOW, **(common | {"snapshot": "git:sha1:" + "3" * 40}),
        )["receipts"][0]
        rep_alt_plan = index.impact_for_receipt(p_alt["body"])
        self.assertEqual(rep_alt_plan.affected_verdicts, [vid])

        # Incoming ci.test_run@2 on a different subject/snapshot sharing oracle_id hits via input:oracle.
        r_shared_oracle = ingest_git_ci(
            xml, profile_version=2, oracle_id="oracle:billing-v1", observed_at=NOW,
            **(common | {"subject_id": "other-svc", "snapshot": "git:sha1:" + "4" * 40, "domain": "other"}),
        )["receipts"][0]
        rep_oracle_receipt = index.impact_for_receipt(r_shared_oracle["body"])
        self.assertEqual(rep_oracle_receipt.affected_verdicts, [vid])

        # CLI impact --changed and --receipt end-to-end checks.
        p2_file = self.work / "incoming-plan.json"
        p2_file.write_bytes(jcs_bytes(p2))
        for cli_args in (
            ("impact", "--ledger", ledger_path, "--changed", "input:oracle:oracle:billing-v1", "--json"),
            ("impact", "--ledger", ledger_path, "--changed", "input:plan:tia-billing", "--json"),
            ("impact", "--ledger", ledger_path, "--receipt", p2_file, "--json"),
        ):
            code, stdout, stderr = self._run_cli(*cli_args)
            self.assertEqual(code, 1, (cli_args, stdout, stderr))
            parsed = epistemic.load_strict_json(stdout.encode("utf-8"))
            self.assertEqual(parsed["affected_verdicts"], [vid], cli_args)
            self.assertEqual(parsed["decisions_needing_review"], ["release-42"], cli_args)

    def test_p22_attested_replication_same_run_two_labels_vs_two_runs_identical_xml_and_shared_oracle(self):
        from assertide.adapters.git_ci import ingest_git_ci

        xml = self.work / "same.xml"
        xml.write_text('<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>', encoding="ascii")
        xml_cosmetic = self.work / "cosmetic.xml"
        xml_cosmetic.write_text(
            '<testsuite tests="1"><testcase classname="Billing" name="cosmetic"/></testsuite>', encoding="ascii",
        )
        common = dict(
            subject_id="checkout", snapshot="git:sha1:" + "1" * 40,
            domain="ci", environment="staging", quantifier="tested_cases",
            issuer="ci", policy_digest=sha256_bytes(b"producer"),
            observed_at=NOW, runner_attested=True, profile_version=2,
        )
        eid_run1 = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-100", "attempt": 1, "group": "unit",
        }
        eid_run2 = {
            "provider": "github", "repository": "acme/billing", "workflow_ref": "ci.yml@v1",
            "run_id": "run-101", "attempt": 1, "group": "unit",
        }

        # Same physical run with 2 distinct origin labels: declared_roots allows (with disclosure!),
        # attested_replication defers (only 1 physical replica!).
        r1_a = ingest_git_ci(xml, origins=["origin-a"], execution_identity=eid_run1, oracle_id="oracle:v1",
                             **common)["receipts"][0]
        r1_b = ingest_git_ci(xml, origins=["origin-b"], execution_identity=eid_run1, oracle_id="oracle:v1",
                             **common)["receipts"][0]
        rep_decl, _ = self._review([r1_a, r1_b], policy(minimum=2))
        self.assertEqual((rep_decl["decision"], rep_decl["certificate_verified"]), ("allow", True))
        self.assertIn("shared_execution_digest_across_origins", rep_decl["limitations"])
        self.assertIn("shared_oracle_across_origins: oracle:v1", rep_decl["limitations"])

        rules_att = policy(minimum=2, independence_mode="attested_replication")
        rep_same_run, trust_att = self._review([r1_a, r1_b], rules_att)
        self.assertEqual(rep_same_run["decision"], "defer")
        self.assertIn("insufficient_independent_origins", rep_same_run["reasons"])

        # Two distinct runs producing IDENTICAL XML bytes -> 2 valid replicas under attested_replication!
        r2_b = ingest_git_ci(xml, origins=["origin-b"], execution_identity=eid_run2, oracle_id="oracle:v1",
                             **common)["receipts"][0]
        rep_two_runs, _ = self._review([r1_a, r2_b], rules_att)
        self.assertEqual((rep_two_runs["decision"], rep_two_runs["certificate_verified"]), ("allow", True))
        self.assertIn("shared_oracle_across_origins: oracle:v1", rep_two_runs["limitations"])

        # Shared oracle blocked when policy sets require_distinct_oracles=True; distinct oracles allow!
        rules_oracle = policy(minimum=2, independence_mode="attested_replication", require_distinct_oracles=True)
        rep_shared_oracle, _ = self._review([r1_a, r2_b], rules_oracle)
        self.assertEqual(rep_shared_oracle["decision"], "defer")
        self.assertIn("insufficient_independent_origins", rep_shared_oracle["reasons"])

        r2_b_oracle2 = ingest_git_ci(xml, origins=["origin-b"], execution_identity=eid_run2, oracle_id="oracle:v2",
                                     **common)["receipts"][0]
        rep_distinct_oracle, _ = self._review([r1_a, r2_b_oracle2], rules_oracle)
        self.assertEqual((rep_distinct_oracle["decision"], rep_distinct_oracle["certificate_verified"]), ("allow", True))

        # Complementary cases (refund on run1, cosmetic on run2) do NOT satisfy replicated refund requirement.
        r2_cosmetic = ingest_git_ci(xml_cosmetic, origins=["origin-b"], execution_identity=eid_run2,
                                    **common)["receipts"][0]
        rep_comp, _ = self._review(
            [r1_a, r2_cosmetic],
            policy(minimum=2, independence_mode="attested_replication",
                   required_passed_case_ids={SUITE: ["Billing::refund"]}),
        )
        self.assertEqual(rep_comp["decision"], "defer")

        # Receipt missing execution_identity under attested_replication fails closed.
        r_no_eid = ingest_git_ci(xml, origins=["origin-b"], **common)["receipts"][0]
        rep_no_eid, _ = self._review([r1_a, r_no_eid], rules_att)
        self.assertEqual(rep_no_eid["decision"], "defer")
        self.assertIn("missing_execution_identity", rep_no_eid["reasons"])

        # Checker rejects forged witness pairing same-run receipts under attested_replication.
        forged_seal = rep_two_runs["verdict"] | {
            "deps": [{"rel": "supports", "ref": rid} for rid in sorted((r1_a["id"], r1_b["id"]))],
        }
        forged = rep_two_runs | {
            "verdict": forged_seal, "verdict_id": evidence_id(forged_seal),
            "independence_witness": sorted((r1_a["id"], r1_b["id"])),
        }
        ok, errors = epistemic.check_verdict_certificate(
            forged, _bodies([r1_a, r1_b]), rules_att, trust_att, NOW, policy_bytes=jcs_bytes(rules_att),
        )
        self.assertFalse(ok)
        self.assertIn("overlapping_independence_witness", errors)

    def test_p2_cli_execution_plan_and_exec_identity_flags(self):
        case = self.work / "cli-p2"
        plan = self.work / "plan.json"
        plan.write_text('{"plan_id":"p1","expected_cases":["Billing::refund"],"anchor_ref":"log:1"}', encoding="ascii")
        xml = self.work / "run.xml"
        xml.write_text('<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>', encoding="ascii")
        code, out, err = self._run_cli(
            "init", "--out", case, "--subject", "billing", "--snapshot", "git:sha1:" + "1" * 40,
            "--as-of", NOW, "--domain", "billing", "--environment", "ci", "--quantifier", "tested_cases",
            "--issuer", "ci", "--origin", "origin:ci", "--principal", "ci@example.invalid",
            "--runner-attested", "--json",
        )
        self.assertEqual(code, 0, (out, err))
        code, out, err = self._run_cli(
            "ingest", "execution-plan", plan, "--case", case, "--stage", "--runner-attested",
            "--observed-at", "2026-12-06T11:30:00Z", "--append-bundle", case / "receipts.json",
            "--allow-advisory", "--json",
        )
        self.assertEqual(code, 0, (out, err))
        plan_rid = epistemic.load_strict_json(out.encode("utf-8"))["receipts"][0]["id"]
        # Partial --exec-* flags fail closed with exit 3.
        code, out, _ = self._run_cli(
            "ingest", "git-ci", xml, "--profile-version", "2", "--exec-provider", "github",
            "--case", case, "--json",
        )
        self.assertEqual(code, 3, out)
        # Complete --plan-digest + --exec-* + --oracle-id succeeds.
        code, out, err = self._run_cli(
            "ingest", "git-ci", xml, "--profile-version", "2", "--plan-digest", plan_rid,
            "--exec-provider", "github", "--exec-repo", "acme/billing", "--exec-workflow", "ci.yml@v1",
            "--exec-run-id", "run-1", "--exec-attempt", "1", "--exec-group", "unit", "--oracle-id", "ora:1",
            "--case", case, "--stage", "--runner-attested", "--append-bundle", case / "receipts.json",
            "--allow-advisory", "--json",
        )
        self.assertEqual(code, 0, (out, err))
        rec = epistemic.load_strict_json(out.encode("utf-8"))["receipts"][0]
        self.assertEqual(rec["body"]["result"]["plan_digest"], plan_rid)
        self.assertEqual(rec["body"]["result"]["oracle_id"], "ora:1")
        self.assertEqual(rec["body"]["result"]["execution_identity"]["run_id"], "run-1")


def _reference(accepted, obligations, roots, required, minimum, per_obligation):
    def packable(group):
        for combo in combinations([roots[r] for r in group if roots.get(r)], max(0, minimum)):
            if len(frozenset().union(*combo)) == sum(map(len, combo)):
                return True
        return False

    def satisfies(subset):
        return required <= {obligations.get(r) for r in subset} and (
            all(packable([r for r in subset if obligations.get(r) == ob]) for ob in required)
            if per_obligation else packable(subset))

    if not satisfies(accepted):
        return (), (), ()
    ordered = sorted(accepted)
    core = accepted.copy()
    for rid in ordered:
        if satisfies(core - {rid}):
            core.remove(rid)
    origins = frozenset().union(*(roots.get(r, ()) for r in accepted))
    return (tuple(sorted(core)), tuple(r for r in ordered if not satisfies(accepted - {r})),
            tuple(o for o in sorted(origins) if not satisfies({r for r in accepted if o not in roots.get(r, ())})))


class LoadBearingAnalysis(unittest.TestCase):
    def test_exact_results_match_exhaustive_reference(self):
        rng = Random(20261211)
        for single_origin in (True, False):
            for case in range(150):
                accepted = {f"r{i}" for i in range(rng.randrange(9))}
                ordered = sorted(accepted)
                obligations = {r: rng.choice("abc") for r in ordered if rng.randrange(5)}
                roots = {r: frozenset(rng.sample("ABCDE", 1 if single_origin else rng.randrange(4)))
                         for r in ordered if single_origin or rng.randrange(5)}
                required = set(rng.sample("abc", rng.randrange(4)))
                minimum = rng.randrange(5)
                for per_obligation in (False, True):
                    with self.subTest(single_origin=single_origin, per_obligation=per_obligation, case=case):
                        expected = _reference(accepted, obligations, roots, required, minimum, per_obligation)
                        actual = epistemic.compute_load_bearing_core(
                            reversed(ordered), obligations, roots, required, minimum, per_obligation=per_obligation)
                        self.assertEqual((actual.core_receipts, actual.critical_receipts, actual.critical_origins),
                                         expected)
                        self.assertFalse(getattr(actual, "inconclusive", False))

    def test_general_path_tests_cuts_only_for_core_members(self):
        accepted = [f"r{i}" for i in range(10)]
        roots = {r: frozenset({r + "a", r + "b"}) for r in accepted}
        obligations = dict.fromkeys(accepted, "suite")
        for per_obligation in (False, True):
            with self.subTest(per_obligation=per_obligation):
                with patch.object(epistemic, "pack_independent_supports",
                                  wraps=epistemic.pack_independent_supports) as pack:
                    result = epistemic.compute_load_bearing_core(
                        accepted, obligations, roots, {"suite"}, 1, per_obligation=per_obligation)
                self.assertEqual(result.core_receipts, ("r9",))
                self.assertEqual((result.critical_receipts, result.critical_origins), ((), ()))
                self.assertLessEqual(pack.call_count, len(accepted) + 3)

    def test_packing_bound_during_shrink_propagates_uncertainty(self):
        roots = {r: frozenset(origins) for r, origins in (("a", "x"), ("b", "ab"), ("c", "ac"))}
        obligations = dict.fromkeys(roots, "suite")
        bounded = partial(epistemic.pack_independent_supports, max_nodes=1)
        for per_obligation in (False, True):
            with self.subTest(per_obligation=per_obligation):
                with patch.object(epistemic, "pack_independent_supports", new=bounded):
                    result = epistemic.compute_load_bearing_core(
                        roots, obligations, roots, {"suite"}, 2, per_obligation=per_obligation)
                    insufficient = epistemic.compute_load_bearing_core(
                        ("b", "c"), obligations, roots, {"suite"}, 2, per_obligation=per_obligation)
                self.assertTrue(result.inconclusive)
                self.assertEqual(result.core_receipts, ("a", "c"))
                self.assertNotIn("a", result.critical_receipts)
                self.assertNotIn("x", result.critical_origins)
                self.assertTrue(insufficient.inconclusive)
                self.assertEqual(insufficient.core_receipts, ())

    def test_single_origin_core_scales_to_a_thousand_receipts(self):
        accepted = [f"r{i:04}" for i in range(1000)]
        roots = {r: frozenset({r}) for r in accepted}
        obligations = dict.fromkeys(accepted, "suite")
        started = perf_counter()
        result = epistemic.compute_load_bearing_core(accepted, obligations, roots, {"suite"}, 2)
        elapsed = perf_counter() - started
        self.assertEqual(result.core_receipts, ("r0998", "r0999"))
        self.assertEqual((result.critical_receipts, result.critical_origins), ((), ()))
        self.assertLess(elapsed, 0.2, f"single-origin analysis took {elapsed:.3f}s")

    def test_build_policy_rejection_rejects_case_ids_exceeding_passed_count(self):
        body = {
            "profile": "ci.test_run@1",
            "result": {
                "obligation": "suite_tests", "exit_code": 0, "collected": 2, "passed": 1, "failed": 0,
                "outcome": "partial", "case_ids": ["security-boundary", "smoke"],
            },
        }
        policy = {"max_skipped": 1, "required_case_ids": {"suite_tests": ["smoke", "security-boundary"]}}
        self.assertEqual(epistemic._build_policy_rejection(body, policy, "suite_tests", positive=True),
                         "missing_required_case_ids")
        valid_body = {
            "profile": "ci.test_run@1",
            "result": {
                "obligation": "suite_tests", "exit_code": 0, "collected": 2, "passed": 2, "failed": 0,
                "outcome": "pass", "case_ids": ["security-boundary", "smoke"],
            },
        }
        self.assertIsNone(epistemic._build_policy_rejection(valid_body, policy, "suite_tests", positive=True))
