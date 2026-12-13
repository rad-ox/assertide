"""Regression witnesses for the four deterministic-core hardening packages."""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from assertide import cli, trust as trust_module
from assertide.adapters import AdapterError, ingest_countergreen_replay
from assertide.envelope import validate_envelope
from assertide.graph import Ledger, evaluate_claim
from assertide.jcs import evidence_id, jcs_bytes
from assertide.trust import load_trust_policy


ROOT = Path(__file__).resolve().parents[1]
CG_VECTORS = ROOT / "evals/vectors/slice2_composite"
HEAD = "git:sha1:" + "a" * 40
OLD = "git:sha1:" + "b" * 40
EARLY, OBSERVED, LATER, NOW = (f"2031-02-03T10:{minute}:00Z" for minute in ("00", "05", "10", "15"))
SUITE = "suite_tests"
DECISION = "rollout-review"
RUN, GENERIC = "ci.test_run@1", "ci.obligation@1"
SHIFT, CHANGE = "applicability.shift@1", "evidence.change@1"
DRIFT, CG = "drift.gate@1", "countergreen.replay@1"
PROFILES = {"ci": [RUN, GENERIC], "legacy": [RUN], "monitor": [SHIFT],
            "owner": [CHANGE], "drift": [DRIFT], "cg": [CG]}
APPLICABILITY = {"population": "prod-eu", "metric": "psi", "max_shift": 0.2,
                 "require_current_shift_audit": True}


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


PRODUCER_POLICY = digest(b"synthetic producer policy")


def subject(*, environment="production", quantifier="bounded", snapshot=HEAD):
    return {"id": "auth-service", "snapshot": snapshot,
            "scope": {"domain": "auth", "environment": environment, "quantifier": quantifier}}


def claim(*, predicate="tests_passed", scope=None, **options):
    return dict(claim_id="auth-review", predicate=predicate, subject=scope or subject(), as_of=NOW) | options


def policy(*, predicate="tests_passed", required=(SUITE,), minimum=1, **options):
    return dict(policy_id="protected-review", predicate=predicate, required_obligations=list(required),
                min_independent_origins=minimum, allow_scope_inclusion=False,
                required_status="established") | options


class HardeningRegressions(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required")
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-hardening-")))
        self.artifacts = self.work / "artifacts"
        self.artifacts.mkdir()
        self.ledger = self.work / "ledger.jsonl"
        self.issuers = {}
        self.env = {"PATH": str(Path(self.ssh).parent), "HOME": str(self.work), "TMPDIR": str(self.work),
                    "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C"}

    def process(self, code, *args, data=None):
        result = subprocess.run(
            list(map(str, args)), cwd=self.work, env=self.env, input=data, capture_output=True,
            stdin=subprocess.DEVNULL if data is None else None, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, code, (result.args, result.stdout, result.stderr))
        return result

    def json_cli(self, code, *args):
        result = self.process(code, sys.executable, ROOT / "scripts/assertide", *args, "--json")
        self.assertEqual(result.stderr, b"")
        return json.loads(result.stdout)

    def write_json(self, path, value):
        path.write_bytes(json_bytes(value))
        return path

    def register(self, issuer):
        key = self.work / ("key-" + issuer)
        if issuer not in self.issuers:
            self.process(0, self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", key)
            algorithm, encoded, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
            self.issuers[issuer] = {
                "principals": [issuer + "@assertide.test"], "allowed_profiles": PROFILES[issuer],
                "allowed_subjects": [subject()["id"]], "allowed_domains": ["auth"],
                "public_keys": [{"key_id": "key-" + issuer, "algorithm": algorithm,
                                 "key": f"{algorithm} {encoded}"}],
            }
            if issuer == "owner":
                self.issuers[issuer]["allowed_change_events"] = ["challenge", "revoke", "supersede"]
        return key

    def sign(self, issuer, payload):
        return self.process(0, self.ssh, "-Y", "sign", "-f", self.register(issuer), "-n", "evidence/1",
                            data=payload.encode("ascii")).stdout

    def signed(self, entry):
        sig = self.sign(entry["body"]["issuer"], f"evidence/1:{entry['id']}")
        return entry | {"signature": sig.decode("ascii")}

    def trust_config(self, policy_bytes=None, **options):
        config = dict(trust_root_id="hardening-root", allowed_algorithms=["ssh-ed25519"],
                      trusted_origins=["o1", "o2"], issuers=self.issuers)
        if policy_bytes is not None:
            config["pinned_policy_digest"] = digest(policy_bytes)
        return config | options

    def evaluate(self, entries, *, wanted=None, rules=None, pin=True):
        policy_bytes = json_bytes(rules if rules is not None else policy())
        trust = load_trust_policy(json_bytes(self.trust_config(policy_bytes if pin else None)))
        return evaluate_claim(json_bytes(wanted if wanted is not None else claim()), entries, policy_bytes,
                              trust, artifacts_dir=self.artifacts, ssh_keygen_path=self.ssh)

    def review_flags(self, *, wanted=None, rules=None, **trust_options):
        policy_bytes = json_bytes(rules if rules is not None else policy())
        rules_path = self.work / "policy.json"
        rules_path.write_bytes(policy_bytes)
        trust_path = self.write_json(self.work / "trust.json", self.trust_config(policy_bytes, **trust_options))
        wanted_path = self.write_json(self.work / "claim.json", wanted if wanted is not None else claim())
        return ["--claim", wanted_path, "--policy", rules_path, "--trust", trust_path,
                "--artifacts-dir", self.artifacts]

    def bundle_flags(self, entries):
        return ["--receipts", self.write_json(self.work / "bundle.json", entries)]

    def ingest_flags(self, issuer):
        self.register(issuer)
        trust = self.write_json(self.work / "adapter-trust.json", self.trust_config())
        return ["--subject", subject()["id"], "--snapshot", HEAD, "--domain", "auth",
                "--environment", "production", "--quantifier", "bounded", "--issuer", issuer,
                "--origin", "o1", "--policy-digest", PRODUCER_POLICY, "--observed-at", OBSERVED,
                "--trust", trust]

    def carrier(self, profile, issuer, result, roles, *, signed=True, scope=None,
                origins=("o1",), observed=OBSERVED, until=None, deps=()):
        # Synthetic artifacts test envelope/graph behavior, not producer semantics.
        artifacts = {}
        for role in sorted(roles):
            artifacts[role] = self.write_json(self.artifacts / (role + ".json"), {"synthetic": role})
        body = dict(
            schema="evidence/1", profile=profile, issuer=issuer, subject=scope or subject(),
            observed_at=observed, valid_until=until,
            context=dict(policy=PRODUCER_POLICY, execution=digest(b"synthetic execution")),
            origins=sorted(origins), result=result, deps=[dict(rel=rel, ref=ref) for rel, ref in sorted(deps)],
            native=[dict(role=role, media_type="application/json", digest=digest(path.read_bytes()))
                    for role, path in artifacts.items()],
            assumptions=[], limitations=[],
        )
        entry = {"id": evidence_id(body), "body": body,
                 "artifact_paths": {role: path.name for role, path in artifacts.items()}}
        return self.signed(entry) if signed else entry

    def run_receipt(self, *, obligation=SUITE, failed=0, passed=None, issuer="ci", **options):
        result = dict(obligation=obligation, collected=2, passed=2 - failed if passed is None else passed,
                      failed=failed, exit_code=int(failed > 0), outcome="fail" if failed else "pass")
        return self.carrier(RUN, issuer, result, ["report"], **options)

    def shift(self, *, value=0.1, share=1, status="measured", epoch="epoch-1", **options):
        result = dict(population=APPLICABILITY["population"], metric="psi", epoch=epoch,
                      covered_share=share, observed_shift=value, status=status)
        return self.carrier(SHIFT, "monitor", result, ["audit"], **options)

    def event(self, event, target, *, replacement=None, observed=OBSERVED):
        rel = {"challenge": "contradicts", "revoke": "revokes", "supersede": "supersedes"}[event]
        deps = [(rel, target["id"])]
        if replacement is not None:
            deps.append(("supports", replacement["id"]))
        return self.carrier(CHANGE, "owner", {"event": event}, ["notice"], deps=deps,
                            scope=target["body"]["subject"], observed=observed)

    def record(self, *entries, ledger=None):
        for entry in entries:
            Ledger.append(self.ledger if ledger is None else ledger, entry | {"kind": "receipt"})

    def decision_ref(self, verdict):
        Ledger.append(self.ledger, dict(kind="decision_ref", decision_id=DECISION,
                      verdict_ids=[verdict["verdict_id"]], decision_policy="external-policy",
                      mandate_ref=None, recorded_at=NOW))

    def assert_verdict(self, report, decision, status, *reasons):
        self.assertEqual((report["decision"], report["status"], report["action_authority"]),
                         (decision, status, "none"), report["reasons"])
        for reason in reasons:
            self.assertIn(reason, report["reasons"])

    def assert_binding_rejected(self, report, entry, reason):
        self.assertIn({"id": entry["id"], "classification": "quarantined", "reasons": [reason]},
                      report["receipt_diagnostics"])
        self.assertNotIn(entry["id"], report["supports"])

    # Package 1 — security and verdict integrity

    def test_shift_audit_requires_trusted_origins(self):
        support = self.run_receipt()
        rules = policy(applicability=APPLICABILITY)
        self.assert_verdict(self.evaluate([support, self.shift()], rules=rules), "allow", "established",
                            "shift_within_owner_threshold")
        for origins in ([], ["untrusted"]):
            with self.subTest(origins=origins):
                audit = self.shift(origins=origins)
                out = self.evaluate([support, audit], rules=rules)
                self.assert_verdict(out, "defer", "unresolved", "missing_shift_audit")
                self.assert_binding_rejected(out, audit, "untrusted_origin")

    def test_evaluate_with_ledger_sees_recorded_revocation(self):
        support = self.run_receipt()
        revocation = self.event("revoke", support)
        flags = self.review_flags()
        bundle = self.bundle_flags([support])
        initial = self.json_cli(0, "evaluate", *flags, *bundle, "--ledger", self.ledger, "--append")
        self.assertEqual(initial["supports"], [support["id"]])
        self.record(revocation)
        before = self.ledger.read_bytes()
        replayed = self.json_cli(1, "replay", *flags, "--ledger", self.ledger)
        evaluated = self.json_cli(1, "evaluate", *flags, *bundle, "--ledger", self.ledger)
        for report in (replayed, evaluated):
            self.assert_verdict(report, "defer", "unresolved", "revoked_support")
            self.assertEqual(report["supports"], [])
            self.assertEqual(report["invalidated_supports"], [support["id"]])
            self.assertIn({"rel": "revokes", "ref": revocation["id"]}, report["verdict"]["deps"])
        self.assertEqual(evaluated["verdict_id"], replayed["verdict_id"])
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_policy_pin_required_with_and_without_applicability(self):
        support, audit = self.run_receipt(), self.shift()
        for rules, entries in ((policy(), [support]), (policy(applicability=APPLICABILITY), [support, audit])):
            with self.subTest(applicability="applicability" in rules):
                self.assert_verdict(self.evaluate(entries, rules=rules), "allow", "established")
                out = self.evaluate(entries, rules=rules, pin=False)
                self.assert_verdict(out, "defer", "unresolved", "unpinned_policy")
                self.assertEqual((out["supports"], out["open_obligations"]), ([], [SUITE]))

    def test_proof_kind_blocks_generic_obligation_and_empty_native(self):
        generic = self.carrier(GENERIC, "ci", {"obligation": SUITE, "outcome": "pass"}, ["report"])
        run = self.run_receipt()
        invalid = validate_envelope(generic["body"] | {"native": []})
        self.assertFalse(invalid.valid_envelope)
        self.assertIn("invalid_profile_result", invalid.error_codes)
        blocked = self.evaluate([generic])
        self.assert_verdict(blocked, "defer", "unresolved", "profile_not_allowed_for_obligation")
        self.assertEqual((blocked["quarantined"], blocked["supports"]), ([], []))
        self.assert_verdict(self.evaluate([run]), "allow", "established")
        # A pinned task policy may choose a different proof kind for this named obligation.
        task = claim(predicate="task_completed")
        for profile, accepted, rejected in ((RUN, run, generic), (GENERIC, generic, run)):
            with self.subTest(profile=profile):
                rules = policy(predicate="task_completed", obligation_profiles={SUITE: [profile]})
                out = self.evaluate([rejected], wanted=task, rules=rules)
                self.assert_verdict(out, "defer", "unresolved", "profile_not_allowed_for_obligation")
                out = self.evaluate([accepted], wanted=task, rules=rules)
                self.assert_verdict(out, "allow", "established")
                self.assertEqual(out["supports"], [accepted["id"]])

    def test_disjoint_independence_and_issuer_allowed_origins(self):
        both = self.run_receipt(origins=("o1", "o2"))
        first = self.run_receipt(origins=("o1",))
        second = self.run_receipt(origins=("o2",))
        rules = policy(minimum=2)
        for entries in ([both], [first, both]):
            with self.subTest(origins=[r["body"]["origins"] for r in entries]):
                out = self.evaluate(entries, rules=rules)
                self.assert_verdict(out, "defer", "unresolved", "insufficient_independent_origins")
                self.assertEqual(out["open_obligations"], [])
        self.assert_verdict(self.evaluate([first, second], rules=rules), "allow", "established")

        lint_o2 = self.run_receipt(obligation="lint", origins=("o2",))
        lint_o1 = self.run_receipt(obligation="lint", origins=("o1",))
        pooled = policy(required=(SUITE, "lint"), minimum=2)
        per_obligation = pooled | {"require_independence_per_obligation": True}
        self.assert_verdict(self.evaluate([first, lint_o2], rules=pooled), "allow", "established")
        self.assert_verdict(self.evaluate([first, second, lint_o2], rules=per_obligation),
                            "defer", "unresolved", "insufficient_independent_origins")
        self.assert_verdict(self.evaluate([first, second, lint_o2, lint_o1], rules=per_obligation),
                            "allow", "established")

        self.issuers["ci"]["allowed_origins"] = ["o1"]  # o2 is globally trusted, not by this issuer.
        out = self.evaluate([first, second], rules=rules)
        self.assert_verdict(out, "defer", "unresolved", "insufficient_independent_origins")
        self.assert_binding_rejected(out, second, "issuer_origin_unauthorized")
        self.assertEqual(out["supports"], [first["id"]])

    def test_backdated_as_of_blocked_by_later_evidence(self):
        support, within = self.run_receipt(observed=EARLY), self.shift(observed=EARLY)
        for late_evidence, required_shift, current_status, current_reason in (
            (self.event("revoke", support, observed=LATER), False, "unresolved", "revoked_support"),
            (self.event("challenge", support, observed=LATER), False, "contested", "unresolved_counterevidence"),
            (self.shift(value=0.3, epoch="epoch-2", observed=LATER), True, "unresolved", "distribution_shift_exceeded"),
        ):
            with self.subTest(kind=current_reason):
                rules = policy(applicability=APPLICABILITY) if required_shift else policy()
                base = [support, within] if required_shift else [support]
                backdated = claim(as_of=OBSERVED)
                self.assert_verdict(self.evaluate(base, wanted=backdated, rules=rules), "allow", "established")
                entries = [*base, late_evidence]
                self.assert_verdict(self.evaluate(entries, rules=rules), "defer", current_status, current_reason)
                self.assert_verdict(self.evaluate(entries, wanted=backdated, rules=rules),
                                    "defer", "unresolved", "as_of_precedes_evidence")

    # Package 2 — graph, events and HALF-LIFE

    def test_event_on_event_revoke_resolves_challenge_and_unknown_target_diagnoses(self):
        support = self.run_receipt()
        challenge = self.event("challenge", support)
        revoke = self.event("revoke", challenge, observed=LATER)
        unrelated = self.event("revoke", support | {"id": digest(b"unrelated target")}, observed=LATER)
        contested = self.evaluate([support, challenge])
        self.assert_verdict(contested, "defer", "contested", "unresolved_counterevidence")
        out = self.evaluate([support, challenge, revoke])
        self.assert_verdict(out, "allow", "established", "change_event_revoked")
        self.assertEqual(out["supports"], [support["id"]])
        self.assertNotIn(challenge["id"], out["references"])
        out = self.evaluate([support, challenge, revoke, unrelated])
        self.assert_verdict(out, "allow", "established", "change_target_not_applicable")

    def test_unsigned_replacement_cannot_retire_failing_run(self):
        failure = self.run_receipt(failed=1)
        passing = self.run_receipt(observed=LATER)
        event = self.event("supersede", failure, replacement=passing, observed=LATER)
        self.assert_verdict(self.evaluate([failure, passing, event]), "allow", "established")
        unsigned = {key: value for key, value in passing.items() if key != "signature"}
        for replacement, bucket in ((unsigned, "advisory"), (passing | {"signature": failure["signature"]}, "quarantined")):
            with self.subTest(replacement=bucket):
                out = self.evaluate([failure, replacement, event])
                self.assert_verdict(out, "deny", "refuted", "test_assertion_failed", "incompatible_replacement")
                self.assertIn(replacement["id"], out[bucket])
                self.assertIn({"rel": "contradicts", "ref": failure["id"]}, out["verdict"]["deps"])

    def test_challenge_on_shift_audit_prevents_allow(self):
        support, audit = self.run_receipt(), self.shift()
        rules = policy(applicability=APPLICABILITY)
        before = self.evaluate([support, audit], rules=rules)
        self.assert_verdict(before, "allow", "established", "shift_within_owner_threshold")
        challenge = self.event("challenge", audit, observed=LATER)
        out = self.evaluate([support, audit, challenge], rules=rules)
        self.assert_verdict(out, "defer", "contested", "unresolved_counterevidence")
        self.assertIn({"rel": "contradicts", "ref": challenge["id"]}, out["verdict"]["deps"])

    def test_scoped_rescue_does_not_mask_trust_root_review_triggers(self):
        legacy = self.run_receipt(obligation="legacy-suite", issuer="legacy")
        flags = self.review_flags(rules=policy(required=("legacy-suite",)))
        previous = self.json_cli(0, "evaluate", *flags, *self.bundle_flags([legacy]),
                                 "--ledger", self.ledger, "--append")
        self.assertEqual(previous["key_ids"], ["key-legacy"])
        self.decision_ref(previous)
        current = self.run_receipt()
        stale = self.run_receipt(scope=subject(snapshot=OLD))
        self.record(current, stale)
        new_flags = self.review_flags(trust_root_id="new-root", revoked_key_ids=["key-legacy"])
        out = self.json_cli(0, "replay", *new_flags, "--ledger", self.ledger)
        self.assert_verdict(out, "allow", "established")
        self.assert_binding_rejected(out, legacy, "revoked_key")
        self.assertIs(out["rescued"], False)
        self.assertEqual((out["supports"], out["invalidated_supports"]), ([current["id"]], []))
        self.assertNotIn(stale["id"], out["references"])
        self.assertEqual(out["prior_verdict_id"], previous["verdict_id"])
        triggers = {"input:key:key-legacy", "input:trust_root:hardening-root",
                    "input:policy:" + previous["policy_digest"]}
        self.assertEqual(set(out["impact"]["changed"]), triggers)
        self.assertEqual(out["decisions_needing_review"], [DECISION])

    def test_counterexample_direction_and_partial_order_quantifiers(self):
        wanted = claim(predicate="task_completed", scope=subject(quantifier="universal"))
        task_rules = policy(predicate="task_completed")
        full = self.carrier(GENERIC, "ci", dict(obligation=SUITE, outcome="pass"), ["report"],
                            scope=wanted["subject"])
        self.assert_verdict(self.evaluate([full], wanted=wanted, rules=task_rules), "allow", "established")
        counterexample = self.run_receipt(failed=1, scope=subject(quantifier="single"))
        out = self.evaluate([full, counterexample], wanted=wanted, rules=task_rules)
        self.assert_verdict(out, "defer", "contested", "narrow_counterexample_conflict")
        self.assertIn({"rel": "contradicts", "ref": counterexample["id"]}, out["verdict"]["deps"])
        foreign = self.run_receipt(failed=1, scope=subject(quantifier="single", environment="staging"))
        out = self.evaluate([full, foreign], wanted=wanted, rules=task_rules)
        self.assert_verdict(out, "allow", "established", "out_of_scope_counterevidence_ignored")
        self.assertNotIn(foreign["id"], out["references"])

        rules = policy(predicate="task_completed", allow_scope_inclusion=True)
        bounded_claim = claim(predicate="task_completed", scope=subject(quantifier="bounded"))
        statistical = self.carrier(GENERIC, "ci", dict(obligation=SUITE, outcome="pass"), ["report"],
                                   scope=subject(quantifier="statistical"))
        out = self.evaluate([statistical], wanted=bounded_claim, rules=rules)
        self.assert_verdict(out, "defer", "partial", "scope_escalation")
        self.assertEqual(out["open_obligations"], [SUITE])
        self.assert_verdict(self.evaluate([full], wanted=bounded_claim, rules=rules), "allow", "established")

    def test_shift_precedence_and_half_life_boundaries(self):
        rules = policy(applicability=APPLICABILITY)
        support, failure = self.run_receipt(), self.run_receipt(failed=1)
        exceeded = self.shift(value=0.3, epoch="epoch-2")
        for audits, reason in (([], "missing_shift_audit"), ([exceeded], "distribution_shift_exceeded")):
            with self.subTest(shift=reason):
                self.assert_verdict(self.evaluate([failure, *audits], rules=rules),
                                    "deny", "refuted", "test_assertion_failed", reason)

        staging = self.shift(scope=subject(environment="staging"))
        self.assert_verdict(self.evaluate([support, staging], rules=rules), "defer", "unresolved",
                            "out_of_scope_shift_audit_ignored", "missing_shift_audit")
        for replacement, restores in (
            (self.shift(observed=EARLY), False),
            (self.shift(status="inconclusive", observed=LATER, epoch="epoch-3"), False),
            (self.shift(observed=LATER, epoch="epoch-3"), True),
        ):
            with self.subTest(replacement=replacement["body"]["result"]):
                event = self.event("supersede", exceeded, replacement=replacement, observed=LATER)
                out = self.evaluate([support, exceeded, replacement, event], rules=rules)
                if restores:
                    self.assert_verdict(out, "allow", "established", "superseded_by_current_evidence")
                else:
                    self.assert_verdict(out, "defer", "unresolved", "incompatible_replacement",
                                        "distribution_shift_exceeded")
                    self.assertIn({"rel": "contradicts", "ref": exceeded["id"]}, out["verdict"]["deps"])

        minimum = policy(applicability=APPLICABILITY | {"min_covered_share": 0.75})
        for share, coverage_policy, reason in (
            (0, rules, "inconclusive_shift_audit"),
            (0.74, minimum, "insufficient_shift_coverage"),
        ):
            with self.subTest(covered_share=share):
                out = self.evaluate([support, self.shift(share=share)], rules=coverage_policy)
                self.assert_verdict(out, "defer", "unresolved", "missing_shift_audit", reason)
                self.assertNotIn("shift_within_owner_threshold", out["reasons"])
        self.assert_verdict(self.evaluate([support, self.shift(share=0.75)], rules=minimum),
                            "allow", "established", "shift_within_owner_threshold")

        # Signed kernel-level witnesses; native verifier semantics are not under test here.
        unrelated = self.run_receipt(obligation="other-suite")
        for scope, target, contests in (
            (subject(), support["id"], True),
            (subject(environment="staging"), support["id"], False),
            (subject(), unrelated["id"], False),
        ):
            with self.subTest(scope=scope, target=target):
                witness = self.carrier(CG, "cg", dict(base=OLD, replay_status="candidate_assert_fails",
                                       semantic_status="defect_witness", completion_state="completed"),
                                       ["receipt", "record"], scope=scope, deps=[("contradicts", target)])
                out = self.evaluate([support, unrelated, witness])
                if contests:
                    self.assert_verdict(out, "defer", "contested", "countergreen_defect_witness_conflict")
                else:
                    self.assert_verdict(out, "allow", "established", "out_of_scope_counterevidence_ignored")
                    self.assertNotIn(witness["id"], out["references"])

        wanted = claim(requested_authority="release", candidate_policy_override={"required_obligations": []})
        out = self.evaluate([support], wanted=wanted)
        self.assert_verdict(out, "defer", "partial", "missing_mandate", "candidate_policy_weakened")
        self.assertEqual(out["supports"], [support["id"]])

    def test_skipped_tests_and_partial_obligations_reporting(self):
        skipped = self.run_receipt(passed=1)
        out = self.evaluate([skipped])
        self.assert_verdict(out, "defer", "unresolved", "tests_skipped_or_not_run")
        self.assertNotIn("missing_run_evidence", out["reasons"])
        self.assertEqual(out["open_obligations"], [SUITE])

        full = self.run_receipt()
        narrow = self.run_receipt(obligation="lint", scope=subject(quantifier="single"))
        out = self.evaluate([full, narrow], rules=policy(required=(SUITE, "lint")))
        self.assert_verdict(out, "defer", "partial", "scope_escalation")
        self.assertCountEqual(out["supports"], [full["id"], narrow["id"]])
        self.assertEqual(out["open_obligations"], ["lint"])
        self.assertEqual(out["verdict"]["subject"], subject())
        self.assertIn("covered suite_tests.", out["narrowed_claim"])
        self.assertIn('Also observed lint for ', out["narrowed_claim"])
        self.assertIn('"quantifier":"single"', out["narrowed_claim"])

    # Package 3 — adapters and ledger integrity

    def test_junit_completeness_exit_code_and_obligation_mismatch(self):
        flags = self.ingest_flags("ci")
        junit_flags = [
            "tested_cases" if prev == "--quantifier" else arg
            for prev, arg in zip([None, *flags[:-1]], flags)
        ]
        junit = self.artifacts / "junit.xml"
        junit.write_text('<testsuite tests="100" failures="0"/>', encoding="ascii")
        error = self.json_cli(3, "ingest", "git-ci", junit, *junit_flags)
        self.assertIn("summary-only JUnit XML", error["error"])
        junit.write_text('<testsuite tests="1" failures="0"><testcase name="passes"/></testsuite>', encoding="ascii")
        inferred = self.json_cli(1, "ingest", "git-ci", junit, *junit_flags)["receipts"][0]
        self.assertEqual((inferred["body"]["result"]["exit_code"], inferred["body"]["result"]["outcome"]), (0, "pass"))
        forced = ["ingest", "git-ci", junit, *junit_flags, "--exit-code", "1"]
        draft, = self.json_cli(1, *forced)["receipts"]
        sig = self.work / "forced.sig"
        sig.write_bytes(self.sign("ci", f"evidence/1:{draft['id']}"))
        verified, = self.json_cli(0, *forced, "--sig", sig)["receipts"]
        self.assertEqual(verified["body"]["result"],
                         dict(obligation=SUITE, exit_code=1, collected=1, failed=0, passed=1, outcome="fail"))
        self.assert_verdict(
            self.evaluate([verified], wanted=claim(scope=subject(quantifier="tested_cases"))),
            "deny", "refuted", "test_assertion_failed",
        )

        junit.write_text('<testsuite tests="2" skipped="1"><testcase name="passes"/>'
                         '<testcase name="skipped" status="notrun"/></testsuite>', encoding="ascii")
        result, = self.json_cli(1, "ingest", "git-ci", junit, *junit_flags)["receipts"]
        self.assertEqual(result["body"]["result"],
                         dict(obligation=SUITE, exit_code=0, collected=2, failed=0, passed=1, outcome="partial"))
        self.assertIn("skipped: 1", result["body"]["limitations"])

        report = self.write_json(self.artifacts / "ci.json", {"obligation": SUITE, "outcome": "pass"})
        self.json_cli(1, "ingest", "git-ci", report, *flags, "--obligation", SUITE)
        error = self.json_cli(3, "ingest", "git-ci", report, *flags, "--obligation", "different-suite")
        self.assertIn("obligation_mismatch", error["error"])

    def drift_report(self, cases, **options):
        return self.write_json(self.artifacts / "drift.json", {
            "contract": "auth", "ok": True, "digest": "dr2b:" + digest(b"synthetic contract"),
            "results": [{"case": case, "state": "verified"} for case in cases],
        } | options)

    def test_drift_waived_verified_conflict_downgraded(self):
        flags = self.ingest_flags("drift")
        rules = policy(required=("dr2r:auth/example",))
        for metadata, proof in (
            ({}, "verified"),
            ({"assurance_card": {"unverified_surface": {"waived_cases": ["example"]}}}, "bound"),
            ({"exempt": ["example"]}, "bound"),
        ):
            with self.subTest(metadata=metadata):
                args = ["ingest", "drift", self.drift_report(["example"], **metadata), *flags]
                draft, = self.json_cli(1, *args)["receipts"]
                sig = self.work / "drift.sig"
                sig.write_bytes(self.sign("drift", f"evidence/1:{draft['id']}"))
                verified, = self.json_cli(0, *args, "--sig", sig)["receipts"]
                self.assertEqual(verified["body"]["result"]["proof"], proof)
                out = self.evaluate([verified], rules=rules)
                if proof == "verified":
                    self.assert_verdict(out, "allow", "established")
                    self.assertEqual(out["supports"], [verified["id"]])
                else:
                    self.assert_verdict(out, "defer", "unresolved", "bound_not_verified")
                    self.assertTrue(any(note.startswith("waived_case_conflict:")
                                        for note in verified["body"]["limitations"]))
                    self.assertEqual((out["supports"], out["open_obligations"]), ([], rules["required_obligations"]))

    def test_countergreen_explicit_owner_decision_head_and_direct_draft_replay(self):
        record, receipt = (self.artifacts / f"cg-{name}-gap.json" for name in ("record", "receipt"))
        original_record = (CG_VECTORS / record.name).read_bytes()
        original_receipt = (CG_VECTORS / receipt.name).read_bytes()
        record.write_bytes(original_record)
        receipt.write_bytes(original_receipt)
        self.register("cg")
        options = dict(subject_id=subject()["id"], snapshot=HEAD, domain="auth", environment="production",
                       quantifier="bounded", issuer="cg", origins=["o1"], policy_digest=PRODUCER_POLICY,
                       observed_at=OBSERVED, trust=load_trust_policy(json_bytes(self.trust_config())))
        for path, original in ((record, original_record), (receipt, original_receipt)):
            with self.subTest(missing_owner_decision=path.name):
                data = json.loads(original)
                del data["owner_decision"]
                self.write_json(path, data)
                with self.assertRaisesRegex(AdapterError, "owner_decision_not_null"):
                    ingest_countergreen_replay(record, receipt, **options)
                path.write_bytes(original)

        draft = ingest_countergreen_replay(record, receipt, **options)
        carrier, = draft["receipts"]
        self.assertEqual(draft["classification"], "advisory")
        self.assertIn("native_verifier_not_run", carrier["body"]["limitations"])
        sig = self.work / "countergreen.sig"
        sig.write_bytes(self.sign("cg", f"evidence/1:{carrier['id']}"))
        direct = ingest_countergreen_replay(record, receipt, signature_path=sig, **options)
        self.assertEqual(direct["classification"], "advisory")
        self.assertIsNone(direct["receipts"][0]["signature_b64"])

        # Replay a genuinely signed copy of the draft, bypassing the adapter's
        # signature stripping: its limitation must still prevent a contest.
        self.record(self.run_receipt(), carrier | {"signature": sig.read_text(encoding="ascii")})
        rules = policy(predicate="task_completed")
        wanted = claim(predicate="task_completed")
        flags = self.review_flags(wanted=wanted, rules=rules)
        out = self.json_cli(0, "replay", *flags, "--ledger", self.ledger)
        self.assert_verdict(out, "allow", "established", "countergreen_unverified_ignored")
        self.assertEqual(out["receipt_diagnostics"], [])

        # Substitute only the verifier result; check signature, HEAD binding
        # and exact record bytes using the real adapter and OpenSSH.
        blob = self.artifacts / "cg-oracle-spec.md"
        blob.write_bytes((CG_VECTORS / "cg-oracle-spec.md").read_bytes())
        with patch("assertide.adapters.countergreen._run_verifier", return_value=(True, [])):
            missing_blob = ingest_countergreen_replay(
                record, receipt, **dict(options, verifier_cmd=["unused-test-verifier"]),
            )
            self.assertEqual(missing_blob["classification"], "quarantined")
            self.assertIn("missing_cited_oracle_blob", missing_blob["reasons"])
            self.assertIs(missing_blob["verifier_ok"], False)

            def signed_ingest():
                args = dict(options, blob_path=blob, verifier_cmd=["unused-test-verifier"])
                report = ingest_countergreen_replay(record, receipt, **args)
                payload, = report["signing_payloads"].values()
                sig.write_bytes(self.sign("cg", payload))
                return ingest_countergreen_replay(record, receipt, signature_path=sig, **args)

            verified = signed_ingest()
            self.assertEqual(verified["classification"], "admissible")
            contested = self.json_cli(1, "replay", *flags, "--ledger", self.ledger,
                                      *self.bundle_flags(verified["receipts"]))
            self.assert_verdict(contested, "defer", "contested", "countergreen_gap_witness_conflict")
            rec = json.loads(original_record)
            del rec["revs"]["head"]
            self.write_json(record, rec)
            self.write_json(receipt, json.loads(original_receipt) |
                            {"record_sha256": digest(record.read_bytes()).removeprefix("sha256:")})
            missing = signed_ingest()
            self.assertEqual(missing["classification"], "advisory")
            self.assertIs(missing["verifier_ok"], True)
            self.assertIn("signature_verified", missing["reasons"])
            self.assertIn("missing_replay_head_binding", missing["reasons"])
            self.assertIsNone(missing["receipts"][0]["signature_b64"])

    def test_ledger_chain_checkpoint_aba_order_and_runner_isolation(self):
        support = self.run_receipt(until=LATER, observed=EARLY)
        revoke = self.event("revoke", support, observed=LATER)
        shift = self.shift(deps=[("qualifies", support["id"])])
        flags = self.review_flags(wanted=claim(as_of=OBSERVED))
        ledger_flags = ["--ledger", self.ledger]
        first = self.json_cli(0, "evaluate", *flags, *self.bundle_flags([support]), *ledger_flags, "--append")
        middle = self.json_cli(1, "replay", *flags, *ledger_flags, "--append", "--as-of", LATER)
        last = self.json_cli(0, "replay", *flags, *ledger_flags, "--append")
        self.assertEqual(last["prior_verdict_id"], middle["verdict_id"])
        self.assertEqual(first["verdict_id"], last["verdict_id"])
        self.assertNotEqual(first["verdict_id"], middle["verdict_id"])
        self.assertEqual([(row["decision"], row["id"]) for row in Ledger.load(self.ledger).entries
                          if row["kind"] == "verdict"],
                         [("allow", first["verdict_id"]), ("defer", middle["verdict_id"]),
                          ("allow", first["verdict_id"])])
        self.record(revoke, shift)
        self.decision_ref(first)

        original = self.ledger.read_bytes()
        lines = original.splitlines(keepends=True)
        checkpoint = ["--checkpoint", f"{digest(original)}:{len(original)}"]
        checked = self.json_cli(0, "verify-ledger", *ledger_flags, *checkpoint)
        self.assertIs(checked["checkpoint_verified"], True)
        self.assertEqual((checked["valid"], checked["chained_entries"], checked["sha256"]),
                         (True, len(lines), digest(original)))

        # Keep mutations canonical and structurally valid to exercise the chain/checkpoint oracles.
        changed_first = jcs_bytes(json.loads(lines[0]) | {"principal": "other@assertide.test"}) + b"\n"
        changed_tip = jcs_bytes(json.loads(lines[-1]) | {"decision_id": "release-review"}) + b"\n"
        for name, raw, expected in (
            ("truncated", b"".join(lines[:-1]), "checkpoint_truncated"),
            ("tampered-chain", changed_first + b"".join(lines[1:]), "ledger_chain_mismatch"),
            ("tampered-tip", b"".join(lines[:-1]) + changed_tip, "checkpoint_mismatch"),
        ):
            with self.subTest(name=name):
                damaged = self.work / (name + ".jsonl")
                damaged.write_bytes(raw)
                check = self.json_cli(2, "verify-ledger", "--ledger", damaged, *checkpoint)
                self.assertEqual((check["valid"], check["checkpoint_verified"], check["reasons"]),
                                 (False, False, [expected]))

        for event in (revoke, shift):
            trigger = "receipt:" + event["id"]
            with self.subTest(trigger=event["body"]["profile"]):
                impact = self.json_cli(1, "impact", *ledger_flags, "--changed", trigger)
                self.assertIn(first["verdict_id"], impact["affected_verdicts"])
                self.assertEqual(impact["decisions_needing_review"], [DECISION])
                self.assertIn([trigger, "receipt:" + support["id"], "verdict:" + first["verdict_id"],
                               "decision:" + DECISION], impact["paths"])
        typo = "recepit:" + revoke["id"]
        impact = self.json_cli(1, "impact", *ledger_flags, "--changed", typo)
        self.assertEqual((impact["unmatched"], impact["affected_verdicts"], impact["decisions_needing_review"]),
                         ([typo], [], []))
        self.assertEqual(self.ledger.read_bytes(), original)

        runner_ledger = self.work / "runner.jsonl"
        runner = self.run_receipt(signed=False) | {"runner_attested": True}
        self.issuers["ci"]["runner_attested_profiles"] = [RUN]
        flags = self.review_flags()
        self.record(runner, ledger=runner_ledger)
        self.assertIs(Ledger.load(runner_ledger).entries[0]["runner_attested"], True)
        out = self.json_cli(1, "replay", *flags, "--ledger", runner_ledger, "--allow-runner-attested")
        self.assert_verdict(out, "defer", "unresolved", "unsigned_advisory")
        self.assertEqual((out["supports"], out["advisory"]), ([], [runner["id"]]))
        out = self.json_cli(0, "replay", *flags, "--ledger", runner_ledger, "--allow-runner-attested",
                            *self.bundle_flags([runner]))
        self.assertEqual(out["supports"], [runner["id"]])

        for count, valid in ((2**53 - 1, True), (2**60, False)):
            with self.subTest(count=count):
                result = runner["body"]["result"] | {"collected": count, "passed": count}
                body = runner["body"] | {"result": result}
                path = self.write_json(self.work / "counts.json", runner | {"id": evidence_id(body), "body": body})
                out = self.json_cli(0 if valid else 2, "verify-receipt", path, "--trust", self.work / "trust.json",
                                    "--artifacts-dir", self.artifacts, "--runner-attested")
                self.assertEqual((out["classification"], out["valid_envelope"]),
                                 ("admissible" if valid else "quarantined", valid))
                if not valid:
                    self.assertTrue({"invalid_profile_result", "invalid_envelope"} & set(out["reasons"]), out)

    # Package 4 — bounded verification work and CLI ergonomics

    def test_verification_cache_deduplicates_hashes_and_ssh_keygen_calls(self):
        support = self.run_receipt()
        # Both spies call through: the file is hashed and the actual verifier is launched.
        with (patch.object(trust_module, "_verify_artifact", wraps=trust_module._verify_artifact) as hashes,
              patch.object(trust_module.subprocess, "run", wraps=subprocess.run) as ssh_runs):
            out = self.evaluate([support] * 20)
        self.assert_verdict(out, "allow", "established")
        self.assertEqual((out["supports"], out["receipt_diagnostics"]), ([support["id"]], []))
        hashes.assert_called_once()
        ssh_runs.assert_called_once()
        self.assertEqual(ssh_runs.call_args.args[0][:3], [self.ssh, "-Y", "verify"])
        path = self.artifacts / support["artifact_paths"]["report"]
        path.write_bytes(path.read_bytes() + b"\n")
        rejected = self.evaluate([support] * 20)
        self.assert_verdict(rejected, "defer", "unresolved", "artifact_digest_mismatch")
        self.assert_binding_rejected(rejected, support, "artifact_digest_mismatch")

    def test_cli_runner_flag_sigs_dir_signing_payloads_and_exit3_catchall(self):
        self.register("ci")
        self.issuers["ci"]["runner_attested_profiles"] = [RUN]
        runner = self.run_receipt(signed=False) | {"runner_attested": True}
        flags = [*self.review_flags(), *self.bundle_flags([runner])]
        self.ledger.touch(exist_ok=False)
        for command in ("evaluate", "replay", "handoff"):
            with self.subTest(command=command):
                args = [command, *flags, "--ledger", self.ledger]
                out = self.json_cli(1, *args)
                self.assert_verdict(out, "defer", "unresolved", "unsigned_advisory")
                out = self.json_cli(0, *args, "--allow-runner-attested")
                self.assert_verdict(out, "allow", "established")
                self.assertEqual(out["references"], [runner["id"]])
        self.assertEqual(self.ledger.read_bytes(), b"")

        args = ["ingest", "drift", self.drift_report(["first", "second"]), *self.ingest_flags("drift")]
        draft = self.json_cli(1, *args)
        ids = {receipt["id"] for receipt in draft["receipts"]}
        self.assertEqual(len(ids), 2)
        self.assertEqual(draft["signing_payloads"], {rid: f"evidence/1:{rid}" for rid in ids})
        sigs = self.work / "sigs"
        sigs.mkdir()
        for rid, payload in draft["signing_payloads"].items():
            path = sigs / (rid.removeprefix("sha256:") + ".sig")
            path.write_bytes(self.sign("drift", payload))
        error = self.json_cli(3, *args, "--sig", path)
        self.assertIn("single --sig cannot sign multiple DRIFT cases", error["error"])
        verified = self.json_cli(0, *args, "--sigs-dir", sigs)
        self.assertEqual(verified["classification"], "admissible")
        self.assertCountEqual([receipt["id"] for receipt in verified["receipts"]], ids)
        self.assertTrue(all(receipt["signature_b64"] for receipt in verified["receipts"]))
        rules = policy(required=("dr2r:auth/first", "dr2r:auth/second"))
        out = self.evaluate(verified["receipts"], rules=rules)
        self.assert_verdict(out, "allow", "established")
        self.assertCountEqual(out["supports"], ids)

        stderr = io.StringIO()
        with patch.object(cli, "_run", side_effect=RuntimeError("synthetic runtime failure")), redirect_stderr(stderr):
            self.assertEqual(cli.main(["doctor"]), 3)
        self.assertIn("synthetic runtime failure", stderr.getvalue())
