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
