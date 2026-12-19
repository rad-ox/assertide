"""2C-3 tests: named J1-J11 matrix (judge + certificate checker), init-policy, and JUnit cards."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import (
    admit_dossier,
    check_verdict_certificate,
    cli,
    evidence_id,
    ingest_git_ci,
    jcs_bytes,
    judge_dossier,
    load_trust_policy,
    sha256_bytes,
)
from assertide.adapters import AdapterError
from assertide.cards import build_junit_card, build_review_card, render_card_markdown, render_card_text
from assertide.trust import find_ssh_keygen

HEAD = "git:sha1:" + "1" * 40
NOW = "2026-12-17T12:00:00Z"
UNTIL = "2026-12-24T12:00:00Z"
SUITE = "suite_tests"


def _run_cli(*args) -> tuple[int, str, str]:
    buf = io.BytesIO()
    out = io.TextIOWrapper(buf, encoding="utf-8")
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    out.flush()
    return code, buf.getvalue().decode("utf-8"), err.getvalue()


class NamedJ1ToJ11MatrixTests(unittest.TestCase):
    """Explicit J1-J11 verification on BOTH judge_dossier and check_verdict_certificate."""

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-j11-")))

    def _ingest_v2(self, name: str, xml_text: str) -> dict:
        path = self.work / name
        path.write_text(xml_text, encoding="utf-8")
        res = ingest_git_ci(
            path,
            subject_id="billing",
            snapshot=HEAD,
            domain="billing",
            environment="ci",
            quantifier="tested_cases",
            issuer="ci",
            origins=["origin-a"],
            policy_digest=sha256_bytes(b"producer"),
            observed_at=NOW,
            runner_attested=True,
            record_case_ids=True,
            profile_version=2,
        )
        return res["receipts"][0]

    def _judge_and_check(self, entries: list[dict], policy_overrides: dict | None = None):
        pol = {
            "policy_id": "j11-policy",
            "predicate": "tests_passed",
            "required_obligations": [SUITE],
            "min_independent_origins": 1,
            "allow_scope_inclusion": False,
            "required_status": "established",
        }
        if policy_overrides:
            pol.update(policy_overrides)
        pol_bytes = jcs_bytes(pol)
        trust = load_trust_policy(jcs_bytes({
            "schema": "assertide.trust/1",
            "trust_root_id": "j11-root",
            "allowed_algorithms": [],
            "trusted_origins": ["origin-a"],
            "pinned_policy_digest": sha256_bytes(pol_bytes),
            "issuers": {
                "ci": {
                    "principals": [],
                    "public_keys": [],
                    "allowed_profiles": ["ci.test_run@2"],
                    "runner_attested_profiles": ["ci.test_run@2"],
                }
            },
        }))
        claim = {
            "claim_id": "j11-claim",
            "predicate": "tests_passed",
            "as_of": NOW,
            "subject": {
                "id": "billing",
                "snapshot": HEAD,
                "scope": {"domain": "billing", "environment": "ci", "quantifier": "tested_cases"},
            },
        }
        dossier = admit_dossier(
            entries, trust, artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="",
        )
        verdict = judge_dossier(dossier, jcs_bytes(claim), pol_bytes, trust, as_of=NOW)
        return verdict, dossier, pol, pol_bytes, trust

    def _assert_forged_allow_rejected(self, entry: dict, pol: dict, pol_bytes: bytes, trust) -> None:
        # Obtain a structurally valid allow envelope from a clean pass, then swap its support to `entry`.
        clean = self._ingest_v2("clean-ref.xml", '<testsuite tests="1"><testcase classname="Billing" name="refund"/></testsuite>')
        clean_pol = {
            "policy_id": pol["policy_id"], "predicate": "tests_passed",
            "required_obligations": [SUITE], "min_independent_origins": 1,
            "allow_scope_inclusion": False, "required_status": "established",
        }
        clean_bytes = jcs_bytes(clean_pol)
        clean_trust = load_trust_policy(jcs_bytes({
            "schema": "assertide.trust/1", "trust_root_id": "j11-root", "allowed_algorithms": [],
            "trusted_origins": ["origin-a"], "pinned_policy_digest": sha256_bytes(clean_bytes),
            "issuers": {"ci": {"principals": [], "public_keys": [],
                               "allowed_profiles": ["ci.test_run@2"], "runner_attested_profiles": ["ci.test_run@2"]}},
        }))
        claim = {
            "claim_id": "j11-claim", "predicate": "tests_passed", "as_of": NOW,
            "subject": {"id": "billing", "snapshot": HEAD,
                        "scope": {"domain": "billing", "environment": "ci", "quantifier": "tested_cases"}},
        }
        clean_dossier = admit_dossier([clean], clean_trust, artifacts_dir=self.work, allow_runner_attested=True, ssh_keygen_path="")
        base = judge_dossier(clean_dossier, jcs_bytes(claim), clean_bytes, clean_trust, as_of=NOW)
        self.assertEqual(base["decision"], "allow")
        forged_seal = base["verdict"] | {
            "context": {"policy": sha256_bytes(pol_bytes), "execution": None},
            "deps": [{"rel": "supports", "ref": entry["id"]}],
        }
        forged = base | {
            "verdict": forged_seal,
            "verdict_id": evidence_id(forged_seal),
            "policy_digest": sha256_bytes(pol_bytes),
            "independence_witness": [entry["id"]],
        }
        ok, _ = check_verdict_certificate(forged, {entry["id"]: entry["body"]}, pol, trust, NOW, policy_bytes=pol_bytes)
        self.assertFalse(ok, "check_verdict_certificate must reject forged allow for non-supporting J-case")

    def test_named_j1_to_j11_matrix_judge_and_certificate_parity(self):
        # J1: required case passed, cosmetic skipped (max_skipped=1) -> ALLOW + cert verified.
        j1 = self._ingest_v2(
            "J1.xml",
            '<testsuite tests="2" skipped="1"><testcase classname="Billing" name="refund"/>'
            '<testcase classname="Billing" name="cosmetic"><skipped/></testcase></testsuite>',
        )
        j1_pol = {"max_skipped": 1, "required_passed_case_ids": {SUITE: ["Billing::refund"]}}
        v1, d1, p1, pb1, t1 = self._judge_and_check([j1], j1_pol)
        self.assertEqual(v1["decision"], "allow")
        self.assertEqual(check_verdict_certificate(v1, d1.bodies, p1, t1, NOW, policy_bytes=pb1), (True, []))

        # J2: required case skipped, cosmetic passed -> DEFER + checker rejects forged allow.
        j2 = self._ingest_v2(
            "J2.xml",
            '<testsuite tests="2" skipped="1"><testcase classname="Billing" name="refund"><skipped/></testcase>'
            '<testcase classname="Billing" name="cosmetic"/></testsuite>',
        )
        v2, _, p2, pb2, t2 = self._judge_and_check([j2], j1_pol)
        self.assertEqual(v2["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", v2["reasons"])
        self._assert_forged_allow_rejected(j2, p2, pb2, t2)

        # J3: all skipped (0 executed/passed) -> DEFER + checker rejects forged allow.
        j3 = self._ingest_v2(
            "J3.xml",
            '<testsuite tests="1" skipped="1"><testcase classname="Billing" name="refund"><skipped/></testcase></testsuite>',
        )
        v3, _, p3, pb3, t3 = self._judge_and_check([j3], {"max_skipped": 1})
        self.assertEqual(v3["decision"], "defer")
        self.assertIn("tests_skipped_or_not_run", v3["reasons"])
        self._assert_forged_allow_rejected(j3, p3, pb3, t3)

        # J4: empty suite (tests="0", exit 0) -> DENY + checker rejects forged allow.
        j4 = self._ingest_v2("J4.xml", '<testsuite tests="0" failures="0"/>')
        v4, _, p4, pb4, t4 = self._judge_and_check([j4])
        self.assertEqual(v4["decision"], "deny")
        self.assertIn("zero_tests_collected", v4["reasons"])
        self._assert_forged_allow_rejected(j4, p4, pb4, t4)

        # J5: summary-only JUnit XML without <testcase> elements -> rejected at ingest.
        with self.assertRaisesRegex(AdapterError, "summary-only JUnit XML"):
            self._ingest_v2("J5.xml", '<testsuite tests="5" failures="0"/>')

        # J6: anonymous <testcase/> -> DEFER (unknown_test_outcomes_present) + checker rejects forged allow.
        j6 = self._ingest_v2("J6.xml", '<testsuite tests="1"><testcase/></testsuite>')
        v6, _, p6, pb6, t6 = self._judge_and_check([j6], {"max_skipped": 1})
        self.assertEqual(v6["decision"], "defer")
        self.assertIn("unknown_test_outcomes_present", v6["reasons"])
        self._assert_forged_allow_rejected(j6, p6, pb6, t6)

        # J7: unknown status="mystery" -> DEFER (never positive by subtraction) + checker rejects forged allow.
        j7 = self._ingest_v2("J7.xml", '<testsuite tests="1"><testcase name="a" status="mystery"/></testsuite>')
        v7, _, p7, pb7, t7 = self._judge_and_check([j7], {"max_skipped": 1})
        self.assertEqual(v7["decision"], "defer")
        self.assertIn("unknown_test_outcomes_present", v7["reasons"])
        self._assert_forged_allow_rejected(j7, p7, pb7, t7)

        # J8: attribute-only failure (failures="0" on suite, status="failed" on testcase) -> DENY + checker rejects.
        j8 = self._ingest_v2("J8.xml", '<testsuite tests="1" failures="0"><testcase name="a" status="failed"/></testsuite>')
        v8, _, p8, pb8, t8 = self._judge_and_check([j8])
        self.assertEqual(v8["decision"], "deny")
        self.assertIn("test_assertion_failed", v8["reasons"])
        self._assert_forged_allow_rejected(j8, p8, pb8, t8)

        # J9: flaky retry (<flakyFailure/>) — forbid -> DEFER; allow_flaky_pass -> ALLOW;
        # allow_flaky_pass + required_passed_case_ids -> DEFER (clean pass only).
        j9 = self._ingest_v2(
            "J9.xml",
            '<testsuite tests="1"><testcase classname="Billing" name="refund"><flakyFailure/></testcase></testsuite>',
        )
        v9_forbid, _, p9f, pb9f, t9f = self._judge_and_check([j9])
        self.assertEqual(v9_forbid["decision"], "defer")
        self.assertIn("flaky_tests_present", v9_forbid["reasons"])
        self._assert_forged_allow_rejected(j9, p9f, pb9f, t9f)

        v9_allow, d9a, p9a, pb9a, t9a = self._judge_and_check([j9], {"retry_policy": "allow_flaky_pass"})
        self.assertEqual(v9_allow["decision"], "allow")
        self.assertEqual(check_verdict_certificate(v9_allow, d9a.bodies, p9a, t9a, NOW, policy_bytes=pb9a), (True, []))

        v9_req, _, p9r, pb9r, t9r = self._judge_and_check(
            [j9], {"retry_policy": "allow_flaky_pass", "required_passed_case_ids": {SUITE: ["Billing::refund"]}},
        )
        self.assertEqual(v9_req["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", v9_req["reasons"])
        self._assert_forged_allow_rejected(j9, p9r, pb9r, t9r)

        # J10: fail-then-pass retry of same testcase -> DENY + checker rejects forged allow.
        j10 = self._ingest_v2(
            "J10.xml",
            '<testsuite tests="2" failures="1"><testcase name="a"><failure/></testcase><testcase name="a"/></testsuite>',
        )
        v10, _, p10, pb10, t10 = self._judge_and_check([j10], {"retry_policy": "allow_flaky_pass"})
        self.assertEqual(v10["decision"], "deny")
        self.assertIn("test_assertion_failed", v10["reasons"])
        self._assert_forged_allow_rejected(j10, p10, pb10, t10)

        # J11: duplicate passes (1 distinct executed), classname::name collision, and pass+skip conflict.
        j11_dup = self._ingest_v2("J11a.xml", '<testsuite tests="2"><testcase name="A"/><testcase name="A"/></testsuite>')
        v11a, _, p11a, pb11a, t11a = self._judge_and_check([j11_dup], {"min_distinct_executed": {SUITE: 2}})
        self.assertEqual(v11a["decision"], "defer")
        self.assertIn("insufficient_executed_tests", v11a["reasons"])
        self._assert_forged_allow_rejected(j11_dup, p11a, pb11a, t11a)

        j11_col = self._ingest_v2(
            "J11b.xml",
            '<testsuite tests="2"><testcase classname="A" name="B"/><testcase name="A::B"/></testsuite>',
        )
        v11b, _, p11b, pb11b, t11b = self._judge_and_check([j11_col], {"required_passed_case_ids": {SUITE: ["A::B"]}})
        self.assertEqual(v11b["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", v11b["reasons"])
        self._assert_forged_allow_rejected(j11_col, p11b, pb11b, t11b)

        j11_ps = self._ingest_v2(
            "J11c.xml",
            '<testsuite tests="2" skipped="1"><testcase name="refund"/><testcase name="refund"><skipped/></testcase></testsuite>',
        )
        v11c_forbid, _, p11cf, pb11cf, t11cf = self._judge_and_check(
            [j11_ps], {"max_skipped": 1, "required_passed_case_ids": {SUITE: ["refund"]}},
        )
        self.assertEqual(v11c_forbid["decision"], "defer")
        self.assertIn("flaky_tests_present", v11c_forbid["reasons"])
        self._assert_forged_allow_rejected(j11_ps, p11cf, pb11cf, t11cf)

        v11c_allow, _, p11ca, pb11ca, t11ca = self._judge_and_check(
            [j11_ps],
            {"max_skipped": 1, "retry_policy": "allow_flaky_pass",
             "required_passed_case_ids": {SUITE: ["refund"]}},
        )
        self.assertEqual(v11c_allow["decision"], "defer")
        self.assertIn("missing_required_passed_case_ids", v11c_allow["reasons"])
        self._assert_forged_allow_rejected(j11_ps, p11ca, pb11ca, t11ca)


class InitPolicyAndJUnitCardTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-2c3-")))

    def test_init_policy_creates_external_trust_config_and_drives_init_review(self):
        # Place external trust config outside the dossier and outside this git checkout.
        ext_dir = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-ext-tc-")))
        tc_path = ext_dir / "trust-config.json"

        code, out, err = _run_cli(
            "init-policy", "--out", tc_path,
            "--policy-id", "billing-v2", "--trust-root-id", "billing-root",
            "--predicate", "tests_passed", "--obligation", SUITE,
            "--domain", "billing", "--environment", "ci", "--quantifier", "tested_cases",
            "--min-distinct-executed", f"{SUITE}=2",
            "--required-passed-case-id", f"{SUITE}=Billing::refund",
            "--max-skipped", "1", "--retry-policy", "forbid",
            "--issuer", "ci-runner", "--origin", "origin:ci", "--runner-attested", "--json",
        )
        self.assertEqual(code, 0, (out, err))
        info = json.loads(out)
        self.assertEqual(info["mode"], "trust_config")
        self.assertIsNone(info["owner_decision"])
        self.assertEqual(info["action_authority"], "none")
        self.assertTrue(tc_path.is_file())

        # Refuses to overwrite without --force.
        code_dup, _, _ = _run_cli(
            "init-policy", "--out", tc_path, "--issuer", "ci-runner", "--origin", "origin:ci", "--runner-attested",
        )
        self.assertEqual(code_dup, 3)

        # Round-trip: use generated trust-config with `init` + `ingest` + `review --format card`.
        case = self.work / "dossier"
        code, out, err = _run_cli(
            "init", "--out", case, "--subject", "billing", "--snapshot", HEAD, "--as-of", NOW,
            "--trust-config", tc_path, "--json",
        )
        self.assertEqual(code, 0, (out, err))
        xml = self.work / "suite.xml"
        xml.write_text(
            '<testsuite tests="2"><testcase classname="Billing" name="refund"/>'
            '<testcase classname="Billing" name="tax"/></testsuite>',
            encoding="utf-8",
        )
        code, out, err = _run_cli(
            "ingest", "git-ci", xml, "--profile-version", "2", "--case", case, "--stage",
            "--runner-attested", "--append-bundle", case / "receipts.json", "--allow-advisory", "--json",
        )
        self.assertEqual(code, 0, (out, err))
        code, card_md, err = _run_cli(
            "review", "--case", case, "--trust-config", tc_path, "--allow-runner-attested", "--format", "card",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("| Puoi dichiarare | Per dichiarare di più manca |", card_md)
        self.assertIn("Frase copiabile per le release notes", card_md)
        self.assertIn("action_authority: none", card_md)
        self.assertIn("piano dei casi attesi", card_md)

    def test_init_policy_case_pair_with_ssh_key_and_invalid_predicate_fails_closed(self):
        if ssh := find_ssh_keygen():
            key = self.work / "k"
            subprocess.run([ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=30)
            case = self.work / "pair-case"
            code, out, err = _run_cli(
                "init-policy", "--case", case,
                "--issuer", "ci", "--origin", "origin:ci",
                "--pubkey", key.with_suffix(".pub"), "--principal", "ci@example.invalid", "--json",
            )
            self.assertEqual(code, 0, (out, err))
            info = json.loads(out)
            self.assertEqual(info["mode"], "case_pair")
            self.assertTrue((case / "policy.json").is_file())
            self.assertTrue((case / "trust_policy.json").is_file())

        # Invalid policy predicate (tests_passed with ci.obligation@1) fails closed.
        code, out, _ = _run_cli(
            "init-policy", "--out", self.work / "bad.json",
            "--predicate", "tests_passed", "--obligation-profile", f"{SUITE}=ci.obligation@1",
            "--issuer", "ci", "--origin", "origin:ci", "--runner-attested", "--json",
        )
        self.assertEqual(code, 3, out)

    def test_junit_card_cli_and_api_columns_release_notes_and_edge_cases(self):
        # 12/12 passing JUnit XML without plan.
        xml12 = self.work / "twelve.xml"
        cases_xml = "".join(f'<testcase classname="Checkout" name="case_{i}"/>' for i in range(1, 13))
        xml12.write_text(f'<testsuite tests="12" failures="0">{cases_xml}</testsuite>', encoding="utf-8")

        card = build_junit_card(
            xml12, snapshot=HEAD, origins=["ci:gh-actions"], valid_until=UNTIL,
            evidence_url="https://example.invalid/runs/42",
        )
        self.assertTrue(card["advisory"])
        self.assertIsNone(card["owner_decision"])
        self.assertEqual(card["action_authority"], "none")
        self.assertEqual(card["counts"]["executed"], 12)
        self.assertIn("12 casi eseguiti su questo commit", card["release_notes_sentence"])
        self.assertIn("per dichiarare completa la suite manca il piano dei casi attesi", card["release_notes_sentence"])
        self.assertIn("https://example.invalid/runs/42", card["release_notes_sentence"])
        self.assertIn("ci:gh-actions", card["release_notes_sentence"])
        self.assertIn(UNTIL, card["release_notes_sentence"])

        md = render_card_markdown(card)
        self.assertIn("| Puoi dichiarare | Per dichiarare di più manca |", md)
        self.assertIn("`action_authority: none`", md)
        txt = render_card_text(card)
        self.assertIn("Puoi dichiarare:", txt)
        self.assertIn("Per dichiarare di più manca:", txt)

        # CLI `junit-card` with plan missing one case.
        plan = self.work / "plan.json"
        plan.write_bytes(jcs_bytes({
            "plan_id": "checkout-plan",
            "expected_cases": [f"Checkout::case_{i}" for i in range(1, 14)],
        }))
        code, out, err = _run_cli(
            "junit-card", xml12, "--snapshot", HEAD, "--origin", "ci:gh-actions",
            "--valid-until", UNTIL, "--plan", plan, "--format", "json",
        )
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["plan_status"], "incomplete")
        self.assertEqual(parsed["missing_plan_cases"], ["Checkout::case_13"])
        self.assertIn("mancano 1 casi del piano atteso", parsed["release_notes_sentence"])

        # Summary-only JUnit (J5) -> exit 2 quarantined!
        bad_xml = self.work / "summary-only.xml"
        bad_xml.write_text('<testsuite tests="12" failures="0"/>', encoding="utf-8")
        code, out, err = _run_cli("junit-card", bad_xml, "--format", "md")
        self.assertEqual(code, 2, err)
        self.assertIn("Nessuna dichiarazione ammissibile", out)

        # Failing JUnit -> never claims green.
        fail_xml = self.work / "fail.xml"
        fail_xml.write_text(
            '<testsuite tests="1" failures="1"><testcase name="a|pipe"><failure/></testcase></testsuite>',
            encoding="utf-8",
        )
        code, out, err = _run_cli("junit-card", fail_xml, "--format", "md")
        self.assertEqual(code, 0, err)
        self.assertIn("Nessuna dichiarazione di suite verde", out)


if __name__ == "__main__":
    unittest.main()
