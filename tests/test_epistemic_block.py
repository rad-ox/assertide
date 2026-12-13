"""Regression witnesses for the epistemic kernel and its local boundaries."""

import itertools
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from functools import partial
from pathlib import Path
from random import Random
from threading import Barrier
from time import perf_counter
from unittest.mock import patch

from assertide import graph, trust as ssh
from assertide.epistemic import (
    check_verdict_certificate, grounded_event_labelling, pack_independent_supports,
)
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes, signing_payload


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "evals/vectors/sshsig_vectors"
RUN, CHANGE = "ci.test_run@1", "evidence.change@1"
SUITE = "suite_tests"
EARLY, NOW, T1, T2 = (f"2026-12-{day:02}T00:00:00Z" for day in (6, 7, 8, 10))
ORIGINS = (*"abcdef", "origin-a", "origin-b", "origin-fresh")
ARTIFACT = b'{"synthetic":true}\n'
ARTIFACT_DIGEST = sha256_bytes(ARTIFACT)
QUANTIFIERS = ("single", "tested_cases", "bounded", "universal", "statistical")
WIDER = dict(zip(QUANTIFIERS, ("tested_cases", "bounded", "universal", None, "universal")))


def subject(quantifier="bounded", *, name="checkout", domain="ci", environment="staging"):
    return dict(id=name, snapshot="git:sha1:" + "1" * 40,
                scope=dict(domain=domain, environment=environment, quantifier=quantifier))


def claim(scope=None, **options):
    return dict(claim_id="checkout-review", predicate="tests_passed",
                subject=scope or subject(), as_of=NOW) | options


def policy(minimum=1, obligations=(SUITE,), **options):
    return dict(policy_id="owner-review", required_obligations=list(obligations),
                predicate="tests_passed", required_status="established",
                min_independent_origins=minimum, allow_scope_inclusion=False) | options


def trust_config(rules):
    return dict(trust_root_id="epistemic-test", allowed_algorithms=["ssh-ed25519"],
                trusted_origins=list(ORIGINS), pinned_policy_digest=sha256_bytes(jcs_bytes(rules)),
                issuers={"ci": dict(principals=["ci@assertide.test"], public_keys=[],
                                    allowed_profiles=[RUN, CHANGE], runner_attested_profiles=[RUN, CHANGE],
                                    allowed_change_events=["challenge", "revoke", "supersede"])})


def carrier(profile, result, *, scope=None, origins=("origin-a",), observed=EARLY, until=None,
            deps=(), nonce="base"):
    role = "report" if profile == RUN else "notice"
    body = dict(schema="evidence/1", profile=profile, issuer="ci", subject=scope or subject(),
                context=dict(policy=sha256_bytes(b"producer policy"),
                             execution=sha256_bytes(str(nonce).encode("ascii"))),
                observed_at=observed, valid_until=until, origins=sorted(origins), result=result,
                deps=[dict(rel=rel, ref=ref) for rel, ref in sorted(deps)],
                native=[dict(role=role, media_type="application/json", digest=ARTIFACT_DIGEST)],
                assumptions=[], limitations=[])
    return dict(id=evidence_id(body), body=body, runner_attested=True,
                artifact_paths={role: "synthetic.json"})


def receipt(obligation=SUITE, *, fail=False, **options):
    return carrier(RUN, dict(obligation=obligation, collected=1, passed=int(not fail),
                             failed=int(fail), exit_code=int(fail), outcome="fail" if fail else "pass"),
                   **options)


def event(kind, target, *, replacement=None, observed=EARLY):
    rel = {"challenge": "contradicts", "revoke": "revokes", "supersede": "supersedes"}[kind]
    deps = [(rel, target["id"])]
    if replacement is not None:
        deps.append(("supports", replacement["id"]))
    return carrier(CHANGE, dict(event=kind), scope=target["body"]["subject"],
                   deps=deps, observed=observed)


def in_memory_artifacts(native, paths, directory, *, cache=None):
    """Resolve the single synthetic artifact in memory; no producer claim is tested."""
    if (directory is None and len(native) == 1 and native[0]["digest"] == ARTIFACT_DIGEST
            and paths == {native[0]["role"]: "synthetic.json"}):
        return True, ()
    return False, ("unexpected_synthetic_artifact",)


class EpistemicBlock(unittest.TestCase):
    def admit(self, entries, rules):
        trust = ssh.load_trust_policy(jcs_bytes(trust_config(rules)))
        with patch.object(ssh, "verify_artifacts", new=in_memory_artifacts):
            dossier = graph.admit_dossier(entries, trust, allow_runner_attested=True,
                                          ssh_keygen_path="", max_workers=1)
        return dossier, trust

    def judge(self, entries, *, wanted=None, rules=None, **options):
        rules = policy() if rules is None else rules
        admitted, trust = self.admit(entries, rules)
        return graph.judge_dossier(admitted, jcs_bytes(wanted or claim()), jcs_bytes(rules), trust, **options)

    def cli(self, expected, *args):
        run = subprocess.run([sys.executable, "-m", "assertide", *map(str, args), "--json"],
                             cwd=ROOT, capture_output=True, timeout=15, check=False)
        self.assertEqual((run.returncode, run.stderr), (expected, b""), run.stdout)
        return json.loads(run.stdout)

    def ssh_keygen(self):
        verifier = shutil.which("ssh-keygen")
        self.assertIsNotNone(verifier, "OpenSSH ssh-keygen is required")
        return verifier

    def test_sshsig_prefilter_parses_valid_and_rejects_bad_headers_with_zero_spawns(self):
        verifier = self.ssh_keygen()

        def signature(name):
            return (VECTORS / "signatures" / f"{name}.sig").read_bytes()

        ed, ec = signature("valid_ed25519"), signature("valid_ecdsa")
        wrong, unknown = signature("wrong_namespace"), signature("revoked_key")
        for raw, algorithm, fingerprint in (
            (ed, "ssh-ed25519", b"SHA256:yIfpBu6f+JNh728XjobP/NSPb31j3BmJnPT6IYLxa00"),
            (ec, "ecdsa-sha2-nistp256", b"SHA256:3DPoqkvQskqcXYn2F39++LXOVjgbmrPMlG2IH6XIldI"),
        ):
            self.assertEqual(ssh.parse_sshsig_header(raw),
                             ssh.SSHSigHeader(1, algorithm, fingerprint, "evidence/1", "sha512"))
        with self.assertRaisesRegex(ValueError, "invalid_sshsig_armor"):
            ssh.parse_sshsig_header(b"not SSH armor")
        self.assertNotEqual(ssh.parse_sshsig_header(wrong).namespace, "evidence/1")
        self.assertEqual(ssh.parse_sshsig_header(unknown).pubkey_algorithm, "ssh-ed25519")
        self.assertNotEqual(ssh.parse_sshsig_header(unknown).pubkey_fingerprint,
                            ssh.parse_sshsig_header(ed).pubkey_fingerprint)

        cfg = json.loads((VECTORS / "trust_policy.json").read_bytes())
        cfg["issuers"]["ci-primary"]["public_keys"] += cfg["issuers"]["ci-secondary"]["public_keys"]
        allowed = ssh.load_trust_policy(jcs_bytes(cfg))
        ed_only = ssh.load_trust_policy(jcs_bytes(cfg | {"allowed_algorithms": ["ssh-ed25519"]}))
        entry = json.loads((VECTORS / "receipts/valid_ed25519.json").read_bytes())

        def verify(raw, trust, cache, carrier=entry):
            return ssh.verify_receipt(carrier["body"], trust, declared_id=carrier["id"], signature=raw,
                                      artifact_paths=carrier["artifact_paths"], artifacts_dir=VECTORS / "artifacts",
                                      ssh_keygen_path=verifier, cache=cache)

        with ssh.VerificationCache() as cache, patch.object(subprocess, "run", wraps=subprocess.run) as runs:
            for case, raw, trust in (("armor", b"not SSH armor", allowed), ("namespace", wrong, allowed),
                                     ("algorithm", ec, ed_only), ("unknown-key", unknown, allowed)):
                with self.subTest(case=case):
                    checked = verify(raw, trust, cache)
                    self.assertEqual((checked.classification, checked.reasons),
                                     ("quarantined", ("signature_verification_failed",)))
                    self.assertEqual(cache.sshsig_call_count, 0)
                    runs.assert_not_called()
            checked = verify(ed, allowed, cache)
            self.assertEqual((checked.classification, checked.matched_key_id, checked.reasons),
                             ("admissible", "k-ed25519-1", ("signature_verified",)))
            self.assertEqual(cache.sshsig_call_count, 1)
            runs.assert_called_once()
            self.assertEqual(runs.call_args.args[0][:3], [verifier, "-Y", "verify"])
            tampered = json.loads((VECTORS / "receipts/tampered_body.json").read_bytes())
            self.assertEqual(verify(ed, allowed, cache, tampered).classification, "quarantined")
            self.assertEqual((cache.sshsig_call_count, runs.call_count), (2, 2))

    def test_admit_once_judge_many_parity_and_parallel_verification(self):
        verifier = self.ssh_keygen()
        rules, wanted = policy(2), jcs_bytes(claim())
        raw_rules = jcs_bytes(rules)
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-epistemic-") as directory:
            work = Path(directory)
            key = work / "ephemeral"
            subprocess.run([verifier, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], cwd=work,
                           stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
            (work / "synthetic.json").write_bytes(ARTIFACT)
            algorithm, encoded, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
            cfg = trust_config(rules)
            cfg["issuers"]["ci"]["public_keys"] = [
                dict(key_id="ephemeral", algorithm=algorithm, key=f"{algorithm} {encoded}")
            ]
            trust = ssh.load_trust_policy(jcs_bytes(cfg))

            def sign(entry):
                result = subprocess.run([verifier, "-Y", "sign", "-f", str(key), "-n", "evidence/1"],
                                        input=signing_payload(entry["id"]), cwd=work, capture_output=True,
                                        check=True, timeout=10)
                return entry | {"signature": result.stdout.decode("ascii"), "runner_attested": False}

            supports = [sign(receipt(origins=(origin,), until=T2)) for origin in "abcd"]
            failing = sign(receipt(fail=True))
            options = dict(artifacts_dir=work, ssh_keygen_path=verifier)

            def evaluate(admitted, **time):
                return graph.judge_dossier(admitted, wanted, raw_rules, trust, **time)

            verified = frozenset(entry["id"] for entry in supports)
            for entries, decision in ((supports, "allow"), ([*supports, failing], "deny")):
                admitted = graph.admit_dossier(entries, trust, **options)
                self.assertEqual(admitted.admissible, {entry["id"] for entry in entries})
                split = evaluate(admitted)
                self.assertEqual(split["decision"], decision)
                self.assertEqual(jcs_bytes(split), jcs_bytes(graph.evaluate_claim(
                    wanted, entries, raw_rules, trust, **options)))

            # A serial verifier cannot get through this rendezvous. The spy still
            # calls real OpenSSH and records its argv, not a stubbed successful exit.
            run = subprocess.run
            rendezvous = Barrier(4, timeout=5)

            def concurrent_verify(argv, **kwargs):
                rendezvous.wait()
                return run(argv, **kwargs)

            with patch.object(subprocess, "run", side_effect=concurrent_verify) as calls:
                admitted = graph.admit_dossier(supports, trust, max_workers=4, **options)
            self.assertEqual(calls.call_count, 4)
            self.assertTrue(all(call.args[0][:3] == [verifier, "-Y", "verify"]
                                for call in calls.call_args_list))
            self.assertEqual(admitted.admissible, verified)
            baseline = jcs_bytes(evaluate(admitted))

            timings = {1: [], 4: []}
            for repeat in range(5):
                for workers in ((1, 4) if repeat % 2 == 0 else (4, 1)):
                    entries = supports[repeat % 4:] + supports[:repeat % 4]
                    if workers == 4:
                        entries = entries[::-1]
                    started = perf_counter()
                    reordered = graph.admit_dossier(entries, trust, max_workers=workers, **options)
                    timings[workers].append(perf_counter() - started)
                    self.assertEqual(reordered.admissible, verified)
                    self.assertEqual(jcs_bytes(evaluate(reordered)), baseline)
            serial, parallel = (statistics.median(timings[workers]) for workers in (1, 4))
            print(f"\nAdmission median, 4 distinct real signatures (5 runs each): "
                  f"serial {serial * 1000:.2f} ms, parallel {parallel * 1000:.2f} ms, "
                  f"{serial / parallel:.2f}x", flush=True)

            with patch.object(subprocess, "Popen", side_effect=AssertionError("judge spawned a process")), \
                 patch("builtins.open", side_effect=AssertionError("judge opened a file")), \
                 patch("io.open", side_effect=AssertionError("judge opened a path")), \
                 patch("os.open", side_effect=AssertionError("judge opened a descriptor")):
                for at, expected in ((EARLY, "allow"), (NOW, "allow"), (T1, "allow"), (T2, "defer")):
                    self.assertEqual(evaluate(admitted, as_of=at)["decision"], expected, at)

    def test_exact_independence_packing_fixes_greedy_non_monotonicity(self):
        left, right, blocker = (receipt(origins=roots) for roots in ("acd", "bef", "ab"))
        rules = policy(2)
        self.assertEqual(self.judge([left, right], rules=rules)["decision"], "allow")
        result = self.judge([left, right, blocker], rules=rules)
        self.assertEqual(result["decision"], "allow")
        self.assertCountEqual(result["independence_witness"], [left["id"], right["id"]])

        # Choose valid content IDs in low/middle/high buckets to exercise all six
        # hash orderings, not just permutations of one carrier order.
        buckets = {}
        for roots in ("ab", "bc", "cd"):
            for nonce in range(100):
                entry = receipt(origins=roots, nonce=nonce)
                buckets.setdefault((roots, int(entry["id"][7], 16) // 6), entry)
                if all((roots, rank) in buckets for rank in range(3)):
                    break
        for order in itertools.permutations(("ab", "bc", "cd")):
            with self.subTest(hash_order=order):
                first, middle, last = (buckets[roots, rank] for rank, roots in enumerate(order))
                self.assertLess(first["id"], middle["id"])
                self.assertLess(middle["id"], last["id"])
                result = self.judge([last, middle, first], rules=rules)
                self.assertEqual(result["decision"], "allow")
                self.assertCountEqual(result["independence_witness"],
                                      [buckets[roots, order.index(roots)]["id"] for roots in ("ab", "cd")])

        entries = [left, right, blocker]
        roots = {entry["id"]: frozenset(entry["body"]["origins"]) for entry in entries}
        bounded = partial(pack_independent_supports, max_nodes=1)
        packed = bounded(roots, roots, 2)
        self.assertTrue(packed.inconclusive)
        self.assertFalse(packed.satisfied)
        with patch.object(graph, "pack_independent_supports", new=bounded):
            outcome = self.judge(entries, rules=rules)
        self.assertEqual(outcome["decision"], "defer")
        self.assertIn("independence_search_inconclusive", outcome["reasons"])
        self.assertNotIn("insufficient_independent_origins", outcome["reasons"])

    def test_grounded_appeal_labelling_handles_mutual_revocation_and_3_chain(self):
        support = receipt()
        r1, r2 = (sha256_bytes(name) for name in (b"R1", b"R2"))
        label = grounded_event_labelling((r1, r2), {r1: (r2,), r2: (r1,)})
        self.assertEqual((label.in_events, label.out_events, label.undec_events), (set(), set(), {r1, r2}))
        # Content-addressed mutual references cannot be built as ordinary
        # fixtures. Inject only the cycle at the already-admitted graph boundary.
        rules = policy()
        admitted, trust = self.admit([support], rules)
        cycle = {r1: event("revoke", support | {"id": r2})["body"],
                 r2: event("revoke", support | {"id": r1})["body"]}
        cyclic = replace(admitted, bodies=dict(admitted.bodies) | cycle,
                         admissible=admitted.admissible | cycle.keys(),
                         verified_key_ids=dict(admitted.verified_key_ids) | dict.fromkeys(cycle, ()),
                         carrier_count=admitted.carrier_count + 2)
        result = graph.judge_dossier(cyclic, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertEqual((result["decision"], result["status"]), ("defer", "contested"))
        self.assertIn("change_cycle_undecided", result["reasons"])
        lo, hi = sorted((r1, r2))
        self.assertEqual(len(result["undecided_cycles"]), 1)
        self.assertEqual(result["undecided_cycles"][0]["cycle_nodes"], [lo, hi])
        self.assertEqual(result["undecided_cycles"][0]["attack_chain"], [lo, hi, lo])
        self.assertEqual(result["first_gap"]["code"], "change_cycle_undecided")
        self.assertEqual(result["first_gap"]["detail"]["cycle_nodes"], [lo, hi])
        self.assertEqual(result["first_gap"]["detail"]["attack_chain"], [lo, hi, lo])
        self.assertIn("->", result["first_gap"]["summary"])

        # Render brief and handoff (markdown + text) for the UNDEC cycle diagnostic.
        import html
        import io
        from contextlib import redirect_stdout
        from assertide import cli

        report = graph._handoff_report(result | {
            "claim_subject": claim()["subject"], "certificate_verified": None, "certificate_errors": [],
        })
        self.assertEqual(report["undecided_cycles"], result["undecided_cycles"])
        brief = cli._brief_card(report)
        self.assertLessEqual(len(brief.encode("utf-8")) + 1, 1536)
        self.assertIn("undecided revocation cycle:", brief)
        self.assertIn("->", brief)
        for md in (True, False):
            buf = io.StringIO()
            with redirect_stdout(buf):
                cli._handoff_card(report, markdown=md, color=False)
            rendered = html.unescape(buf.getvalue()) if md else buf.getvalue()
            self.assertIn("Undecided Appeal Cycles (UNDEC)", rendered)
            self.assertIn(lo, rendered)
            self.assertIn(hi, rendered)
            self.assertIn(f"{lo} -> {hi} -> {lo}", rendered)

        # 3-cycle preserves exact directed attack chain order.
        x1, x2, x3 = sorted(sha256_bytes(name) for name in (b"C1", b"C2", b"C3"))
        cycle3 = {
            x1: event("revoke", support | {"id": x3})["body"],
            x3: event("revoke", support | {"id": x2})["body"],
            x2: event("revoke", support | {"id": x1})["body"],
        }
        cyclic3 = replace(admitted, bodies=dict(admitted.bodies) | cycle3,
                          admissible=admitted.admissible | cycle3.keys(),
                          verified_key_ids=dict(admitted.verified_key_ids) | dict.fromkeys(cycle3, ()),
                          carrier_count=admitted.carrier_count + 3)
        res3 = graph.judge_dossier(cyclic3, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertEqual(res3["undecided_cycles"][0]["cycle_nodes"], [x1, x2, x3])
        self.assertEqual(res3["undecided_cycles"][0]["attack_chain"], [x1, x3, x2, x1])
        self.assertEqual(res3["first_gap"]["detail"]["attack_chain"], [x1, x3, x2, x1])

        # Breaking the 2-cycle via an unattacked revocation resolves UNDEC and clears undecided_cycles.
        breaker = event("revoke", support | {"id": r1})
        bid_break = breaker["id"]
        broken = replace(cyclic, bodies=dict(cyclic.bodies) | {bid_break: breaker["body"]},
                         admissible=cyclic.admissible | {bid_break},
                         verified_key_ids=dict(cyclic.verified_key_ids) | {bid_break: ()},
                         carrier_count=cyclic.carrier_count + 1)
        res_broken = graph.judge_dossier(broken, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertNotIn("change_cycle_undecided", res_broken["reasons"])
        self.assertEqual(res_broken["undecided_cycles"], [])
        self.assertEqual(res_broken["decision"], "allow")
        self.assertIsNone(res_broken["first_gap"])

        c = event("challenge", support)
        b = event("revoke", c)
        a = event("revoke", b)
        aid, bid, cid = (entry["id"] for entry in (a, b, c))
        label = grounded_event_labelling((aid, bid, cid), {aid: (bid,), bid: (cid,)})
        self.assertEqual((label.in_events, label.out_events, label.undec_events), ({aid, cid}, {bid}, set()))
        contested = self.judge([b, support, a, c])
        self.assertEqual((contested["decision"], contested["status"]), ("defer", "contested"))
        self.assertIn(dict(rel="contradicts", ref=cid), contested["verdict"]["deps"])
        self.assertEqual(self.judge([support, c])["status"], "contested")
        self.assertEqual(self.judge([support, c, b])["decision"], "allow")

    def test_stability_horizon_honors_rescue_and_future_events(self):
        r1, r2 = receipt(until=T1), receipt(origins=("origin-b",), until=T2)
        current = self.judge([r1, r2])
        self.assertEqual((current["decision"], current["stable_until"]), ("allow", T2))
        self.assertEqual(tuple(current["next_state"][field] for field in ("at", "decision", "validity")),
                         (T2, "defer", "stale"))
        rescued = self.judge([r1, r2], as_of=T1)
        self.assertEqual(rescued["decision"], "allow")
        self.assertTrue(rescued["rescued"])
        self.assertEqual(self.judge([r1])["stable_until"], T1)
        no_horizon = self.judge([r1, r2], include_horizon=False)
        self.assertEqual(current["verdict_id"], no_horizon["verdict_id"])
        self.assertEqual(current["verdict"], no_horizon["verdict"])
        self.assertEqual(current["verdict_id"], evidence_id(current["verdict"]))
        self.assertIsNone(current["verdict"]["valid_until"])

        future = self.judge([receipt(observed=T1)])
        self.assertEqual((future["decision"], future["stable_until"], future["next_state"]["decision"]),
                         ("defer", T1, "allow"))
        challenge = self.judge([r2, event("challenge", r2, observed=T1)])
        self.assertEqual((challenge["stable_until"], challenge["next_state"]["status"]), (T1, "contested"))

    def test_undominated_scope_alternatives_preserves_incomparable_scopes_and_conflicts(self):
        generic = "ci.obligation@1"

        def obs(quantifier, *, fail=False):
            return carrier(generic, dict(obligation=SUITE, outcome="fail" if fail else "pass"),
                           scope=subject(quantifier))

        rows = [obs(q) for q in ("single", "bounded", "statistical")]
        wanted = claim(subject("universal"), predicate="task_completed")
        rules = policy(allow_scope_inclusion=True, predicate="task_completed")
        cfg = trust_config(rules)
        cfg["issuers"]["ci"]["allowed_profiles"].append(generic)
        cfg["issuers"]["ci"]["runner_attested_profiles"].append(generic)

        def alternatives(entries):
            trust = ssh.load_trust_policy(jcs_bytes(cfg))
            with patch.object(ssh, "verify_artifacts", new=in_memory_artifacts):
                dossier = graph.admit_dossier(entries, trust, allow_runner_attested=True, ssh_keygen_path="")
            result = graph.judge_dossier(dossier, jcs_bytes(wanted), jcs_bytes(rules), trust)
            self.assertEqual(result["decision"], "defer")
            return {row["subject"]["scope"]["quantifier"]: row
                    for row in result["undominated_alternatives"]}

        clean = alternatives(rows)
        self.assertEqual(set(clean), {"bounded", "statistical"})
        for quantifier, entry in zip(("bounded", "statistical"), rows[1:]):
            self.assertEqual(clean[quantifier]["references"], [entry["id"]])
            self.assertEqual(clean[quantifier]["obligations"], [SUITE])
            self.assertFalse(clean[quantifier]["contested"])
        fail = obs("single", fail=True)
        disputed = alternatives([*rows, fail])
        self.assertEqual(set(disputed), {"single", "bounded", "statistical"})
        self.assertTrue(disputed["single"]["contested"])
        self.assertIn(fail["id"], disputed["single"]["references"])
        self.assertFalse(disputed["bounded"]["contested"])

    def test_load_bearing_core_spof_cuts_and_certificate_checker(self):
        r1, r2 = receipt(), receipt(origins=("origin-b",))
        single = self.judge([r1])
        self.assertEqual(single["core_receipts"], [r1["id"]])
        self.assertEqual(single["critical_receipts"], [r1["id"]])
        self.assertEqual(single["critical_origins"], ["origin-a"])
        redundant = self.judge([r1, r2])
        self.assertEqual(len(redundant["core_receipts"]), 1)
        self.assertIn(redundant["core_receipts"][0], {r1["id"], r2["id"]})
        self.assertEqual((redundant["critical_receipts"], redundant["critical_origins"]), ([], []))
        for entries, result in (([r1], single), ([r1, r2], redundant)):
            _, trust = self.admit(entries, policy())
            self.assertEqual(check_verdict_certificate(
                result, {e["id"]: e["body"] for e in entries}, policy(), trust, NOW), (True, []))

        lint, duplicate_root = receipt("lint", origins=("origin-b",)), receipt(nonce="overlap")
        other = receipt(origins=("c",))
        rules = policy(2, (SUITE, "lint"))
        admitted, trust = self.admit([r1, lint, duplicate_root, other], rules)
        result = graph.judge_dossier(admitted, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertEqual(result["decision"], "allow")

        def check(candidate):
            return check_verdict_certificate(candidate, admitted.bodies, rules, trust, NOW)

        self.assertEqual(check(result), (True, []))
        omitted = deepcopy(result)
        omitted["verdict"]["deps"] = [dep for dep in omitted["verdict"]["deps"] if dep["ref"] != lint["id"]]
        omitted["verdict_id"] = evidence_id(omitted["verdict"])
        omitted["independence_witness"] = [r1["id"], other["id"]]
        self.assertEqual(check(omitted), (False, ["missing_required_obligation"]))
        for tampered, expected in (
            (result | {"verdict_id": sha256_bytes(b"tampered")}, "verdict_digest_mismatch"),
            (result | {"action_authority": "release"}, "not_epistemic_allow"),
            (result | {"independence_witness": [r1["id"], duplicate_root["id"]]},
             "overlapping_independence_witness"),
        ):
            with self.subTest(tampering=expected):
                ok, errors = check(tampered)
                self.assertFalse(ok)
                self.assertIn(expected, errors)

    def test_certificate_accepts_allow_rescued_by_redundant_support(self):
        retired, backup = receipt(), receipt(origins=("origin-b",))
        rules = policy()
        dossier, trust = self.admit([retired, backup, event("revoke", retired)], rules)
        result = graph.judge_dossier(dossier, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertEqual((result["decision"], result["rescued"], result["supports"]),
                         ("allow", True, [backup["id"]]))
        self.assertEqual(check_verdict_certificate(result, {backup["id"]: backup["body"]},
                                                   rules, trust, NOW), (True, []))

    def test_certificate_accepts_shared_origins_across_independent_obligations(self):
        rules = policy(obligations=(SUITE, "lint"), require_independence_per_obligation=True)
        dossier, trust = self.admit([receipt(), receipt("lint")], rules)
        result = graph.judge_dossier(dossier, jcs_bytes(claim()), jcs_bytes(rules), trust)
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(len(result["independence_witness"]), 2)
        self.assertEqual(check_verdict_certificate(result, dossier.bodies, rules, trust, NOW), (True, []))

    def test_exact_scope_equality_vs_inclusion_monotonicity(self):
        # Law 2 (§1): without an explicit inclusion rule, exact scope equality
        # applies (neither narrowing nor widening); with inclusion enabled,
        # widening the claim quantifier is strictly monotone non-escalating.
        exact_rules = policy(allow_scope_inclusion=False)
        dossier_b, trust_b = self.admit([receipt(scope=subject("bounded"))], exact_rules)
        raw_exact = jcs_bytes(exact_rules)
        self.assertEqual(graph.judge_dossier(dossier_b, jcs_bytes(claim(subject("tested_cases"))), raw_exact, trust_b)["decision"], "defer")
        self.assertEqual(graph.judge_dossier(dossier_b, jcs_bytes(claim(subject("bounded"))), raw_exact, trust_b)["decision"], "allow")
        self.assertEqual(graph.judge_dossier(dossier_b, jcs_bytes(claim(subject("universal"))), raw_exact, trust_b)["decision"], "defer")

        incl_rules = policy(allow_scope_inclusion=True)
        dossier_i, trust_i = self.admit([receipt(scope=subject("bounded"))], incl_rules)
        raw_incl = jcs_bytes(incl_rules)
        self.assertEqual(graph.judge_dossier(dossier_i, jcs_bytes(claim(subject("tested_cases"))), raw_incl, trust_i)["decision"], "allow")
        self.assertEqual(graph.judge_dossier(dossier_i, jcs_bytes(claim(subject("bounded"))), raw_incl, trust_i)["decision"], "allow")
        self.assertEqual(graph.judge_dossier(dossier_i, jcs_bytes(claim(subject("universal"))), raw_incl, trust_i)["decision"], "defer")

    def test_selector_reverse_index_discovers_verdict_from_unreferenced_failing_receipt(self):
        r1 = receipt()
        r_fail = receipt(fail=True)
        self.assertEqual(r_fail["body"]["deps"], [])
        rules, wanted = policy(), claim()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-index-") as directory:
            work = Path(directory)
            files = {name: work / f"{name}.json" for name in ("claim", "policy", "trust", "receipts", "incoming")}
            for name, value in (("claim", wanted), ("policy", rules), ("trust", trust_config(rules)),
                                ("receipts", [r1])):
                files[name].write_bytes(jcs_bytes(value))
            (work / "synthetic.json").write_bytes(ARTIFACT)
            ledger_path = work / "ledger.jsonl"
            result = self.cli(0, "evaluate", "--claim", files["claim"], "--policy", files["policy"],
                              "--trust", files["trust"], "--receipts", files["receipts"], "--artifacts-dir",
                              work, "--ledger", ledger_path, "--append", "--allow-runner-attested")
            vid, decision = result["verdict_id"], "dec-enable-rollout"
            self.assertEqual((result["decision"], result["supports"]), ("allow", [r1["id"]]))
            graph.Ledger.append(ledger_path, dict(kind="decision_ref", decision_id=decision,
                                                 verdict_ids=[vid], decision_policy="external-policy",
                                                 mandate_ref=None, recorded_at=NOW))
            before = ledger_path.read_bytes()
            ledger = graph.Ledger.load(ledger_path)
            self.assertEqual({row["id"] for row in ledger.entries if row["kind"] == "receipt"}, {r1["id"]})
            index = graph.ReverseIndex(ledger)
            for incoming, code in ((r_fail, 1), (receipt(fail=True, scope=subject(domain="docs")), 0),
                                   (receipt(fail=True, scope=subject(name="billing")), 0)):
                with self.subTest(incoming=incoming["body"]["subject"]):
                    report = index.impact_for_receipt(incoming["body"])
                    self.assertEqual(report.affected_verdicts, [vid] if code else [])
                    self.assertEqual(report.decisions_needing_review, [decision] if code else [])
                    self.assertEqual(report.affected_receipts, [])
                    files["incoming"].write_bytes(jcs_bytes(incoming if code else incoming["body"]))
                    self.assertEqual(self.cli(code, "impact", "--ledger", ledger_path,
                                              "--receipt", files["incoming"]), vars(report))
            self.assertEqual(ledger_path.read_bytes(), before)

    def test_metamorphic_kernel_laws_oracle(self):
        rng = Random(20261208)
        checks, violations, decisions = Counter(), Counter(), Counter()
        witnesses = {}
        started = perf_counter()

        def law(name, holds, detail):
            checks[name] += 1
            if not holds:
                violations[name] += 1
                witnesses.setdefault(name, (case, detail))

        for case in range(200):
            q = rng.choice(QUANTIFIERS)
            wanted = claim(subject(q), requested_authority=rng.choice([None] * 5 + ["audit"]))
            obligations = (SUITE, "lint", "typecheck")[:rng.randint(1, 3)]
            rules = policy(rng.randint(1, 2), obligations, allow_scope_inclusion=rng.choice((True, False)))
            raw_rules = jcs_bytes(rules)
            trust = ssh.load_trust_policy(jcs_bytes(trust_config(rules)))

            def varied(slot, obligation, *, at_scope=False, fail=False):
                scope = subject(q) if at_scope else subject(rng.choice(QUANTIFIERS),
                                                            environment=rng.choice(["staging"] * 4 + ["prod"]))
                observed = EARLY if at_scope else rng.choice((EARLY, NOW, T1))
                until = (None if at_scope else rng.choice(
                    [None, T2] + ([NOW, T1] if observed == EARLY else [])))
                origins = rng.sample(list("abcdef"), rng.choice((1, 1, 2, 3)))
                return receipt(obligation, scope=scope, origins=origins, observed=observed,
                               until=until, fail=fail, nonce=slot)

            positives = [varied(i, ob, at_scope=case % 4 != 0) for i, ob in enumerate(obligations)]
            entries = [*positives, *(varied(i + 10, rng.choice(obligations), fail=rng.random() < 0.3)
                                     for i in range(rng.randint(0, 3)))]
            target = rng.choice(positives)
            if case % 7 == 0:
                appeal = event("challenge", target)
                entries.append(appeal)
                if case % 2:
                    entries.append(event("revoke", appeal))
            elif case % 7 == 1:
                entries.append(event("revoke", target, observed=rng.choice((NOW, T1))))
            elif case % 7 == 2:
                replacement = receipt(target["body"]["result"]["obligation"], scope=target["body"]["subject"],
                                      origins=("origin-b",), nonce="replacement")
                entries.extend([replacement, event("supersede", target, replacement=replacement)])
            elif case % 7 == 3:
                entries.append(receipt(fail=True, scope=subject(q)))
            if case % 5 == 0:
                entries.append(receipt(scope=subject(q), nonce="initial-noise") | {"runner_attested": False})

            def judge(dossier, document=wanted):
                return graph.judge_dossier(dossier, jcs_bytes(document), raw_rules, trust, include_horizon=False)

            # Reuse verification of identical synthetic carriers within this
            # case, but still let real admission aggregate every permutation.
            checked = {}
            verify = graph.verify_receipt

            def verify_once(body, authority, *, declared_id, runner_attested, **options):
                key = (declared_id, runner_attested)
                if key not in checked:
                    checked[key] = (body, options, verify(body, authority, declared_id=declared_id,
                                                          runner_attested=runner_attested, **options))
                original, initial_options, result = checked[key]
                if body != original or any(options[name] != initial_options[name]
                                           for name in options if name != "cache") or authority != trust:
                    raise AssertionError("verification memoization requires identical fixture inputs")
                return result

            def snapshot(carriers):
                with patch.object(ssh, "verify_artifacts", new=in_memory_artifacts), \
                     patch.object(graph, "verify_receipt", new=verify_once):
                    return graph.admit_dossier(carriers, trust, allow_runner_attested=True,
                                               ssh_keygen_path="", max_workers=1)

            def trial(carriers):
                return judge(snapshot(carriers))

            dossier = snapshot(entries)
            self.assertTrue({entry["id"] for entry in positives} <= dossier.admissible, case)
            baseline = judge(dossier)
            decision = baseline["decision"]
            decisions[decision] += 1
            permuted = [*entries, *rng.choices(entries, k=2)]
            rng.shuffle(permuted)
            result = trial(permuted)
            law("permutation/duplication", (result["decision"], result["verdict_id"])
                == (decision, baseline["verdict_id"]), (decision, result["decision"]))

            noise_class = "advisory" if case % 2 else "quarantined"
            noise = receipt(rng.choice(obligations), scope=subject(rng.choice((q, "universal"))),
                            fail=rng.choice((True, False)), nonce="new-noise",
                            origins=(rng.choice("abcdef") if case % 2 else "untrusted",))
            if noise_class == "advisory":
                noise = noise | {"runner_attested": False}
            result = trial([*entries, noise])
            self.assertIn(noise["id"], result[noise_class], case)
            law("untrusted noise", decision == "allow" or result["decision"] != "allow",
                (decision, result["decision"]))

            fresh = receipt(rng.choice(obligations), scope=wanted["subject"],
                            origins=("origin-fresh",), observed=NOW)
            result = trial([*entries, fresh])
            law("positive addition", decision != "allow" or result["decision"] == "allow",
                (decision, result["decision"]))

            # Remove cited positive support, not a contested target whose
            # disappearance would also remove the relevance of its challenge.
            if baseline["supports"]:
                removed = rng.choice(baseline["supports"])
                result = trial([entry for entry in entries if entry["id"] != removed])
                law("support removal", decision == "allow" or result["decision"] != "allow",
                    (decision, result["decision"]))

            if WIDER[q] is not None:
                widened = judge(dossier, wanted | {"subject": subject(WIDER[q])})
                law("quantifier widening", decision == "allow" or widened["decision"] != "allow",
                    (q, WIDER[q], rules["allow_scope_inclusion"], decision, widened["decision"]))

            release = judge(dossier, wanted | {"requested_authority": "release"})
            law("authority separation", baseline["action_authority"] == release["action_authority"] == "none"
                and release["decision"] != "allow", (baseline["action_authority"], release["decision"]))

            if decision == "allow":
                certificate = check_verdict_certificate(baseline, dossier.bodies, rules, trust, NOW)
                law("certificate", certificate == (True, []), certificate)

        print(f"\nMetamorphic seed 20261208: {dict(decisions)}, {dict(checks)}, "
              f"violations={dict(violations)}, {perf_counter() - started:.2f} s", flush=True)
        self.assertEqual(sum(decisions.values()), 200)
        self.assertEqual(set(decisions), {"allow", "defer", "deny"})
        self.assertEqual(len(checks), 7)
        for name in checks:
            with self.subTest(law=name):
                self.assertEqual(violations[name], 0, f"first (case, observation): {witnesses.get(name)}")


if __name__ == "__main__":
    unittest.main()
