"""Focused witnesses for horizon pruning, ledger writes and trust-directory handling."""

import multiprocessing
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from time import perf_counter
from unittest.mock import patch

from assertide import graph
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes, signing_payload
from assertide.trust import load_trust_policy, verify_artifacts


RUN, CHANGE, SHIFT, REPLAY = "ci.test_run@1", "evidence.change@1", "applicability.shift@1", "countergreen.replay@1"
ROLES = {RUN: ("report",), CHANGE: ("notice",), SHIFT: ("audit",), REPLAY: ("receipt", "record")}
SNAPSHOT = "git:sha1:" + "a" * 40
ARTIFACT = b'{"synthetic":true}\n'
ARTIFACT_DIGEST = sha256_bytes(ARTIFACT)


def instant(second):
    return f"2031-02-03T10:{second // 60:02}:{second % 60:02}Z"


def subject(name="checkout"):
    return dict(id=name, snapshot=SNAPSHOT,
                scope=dict(domain="checkout", environment="staging", quantifier="bounded"))


def carrier(profile, result, *, scope=None, observed=0, until=None, deps=(), limitations=()):
    body = dict(
        schema="evidence/1", profile=profile, issuer="producer", subject=scope or subject(),
        observed_at=instant(observed), valid_until=None if until is None else instant(until),
        context=dict(policy=ARTIFACT_DIGEST, execution=ARTIFACT_DIGEST),
        origins=["origin"], result=result, deps=[dict(rel=rel, ref=ref) for rel, ref in sorted(deps)],
        native=[dict(role=role, media_type="application/json", digest=ARTIFACT_DIGEST) for role in ROLES[profile]],
        assumptions=[], limitations=list(limitations),
    )
    return dict(id=evidence_id(body), kind="receipt", body=body, runner_attested=True,
                artifact_paths=dict.fromkeys(ROLES[profile], "synthetic.json"))


def run(**options):
    return carrier(RUN, dict(obligation="suite", collected=1, passed=1, failed=0, exit_code=0, outcome="pass"),
                   **options)


def event(kind, target, *, replacement=None, **options):
    rel = {"challenge": "contradicts", "revoke": "revokes", "supersede": "supersedes"}[kind]
    deps = [(rel, target["id"])]
    if replacement is not None:
        deps.append(("supports", replacement["id"]))
    return carrier(CHANGE, dict(event=kind), scope=target["body"]["subject"], deps=deps, **options)


def replay(target, **options):
    return carrier(REPLAY, dict(base=SNAPSHOT, replay_status="candidate_assert_fails",
                                semantic_status="defect_witness", completion_state="completed"),
                   deps=[("contradicts", target)], **options)


def shift(value, **options):
    return carrier(SHIFT, dict(population="staging", epoch="1", metric="psi", covered_share=1,
                               observed_shift=value, status="measured"), **options)


def exhaustive_horizon(dossier, claim, policy, trust, at):
    def key(out):
        seal = out["verdict"]["result"]
        return out["decision"], seal["status"], seal["validity"], tuple(out["open_obligations"])

    baseline = graph.judge_dossier(dossier, claim, policy, trust, as_of=at, include_horizon=False)
    timestamps = {stamp for body in dossier.bodies.values()
                  for field in ("observed_at", "valid_until")
                  if (stamp := body[field]) is not None and stamp > at}
    for stamp in sorted(timestamps):
        next_result = graph.judge_dossier(dossier, claim, policy, trust, as_of=stamp, include_horizon=False)
        if key(next_result) != key(baseline):
            return stamp, dict(at=stamp, **{field: next_result[field] for field in
                                          ("decision", "status", "validity", "open_obligations", "reasons")})
    return None, None


def append_receipts(path, worker, ready):
    rows = [run(scope=subject(f"worker-{worker}"), observed=i) for i in range(8)]
    ready.wait(timeout=15)
    for i in range(0, len(rows), 2):
        graph._append_ledger(path, rows[i:i + 2])


class GraphPerfAndLocking(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.artifacts = self.work / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "synthetic.json").write_bytes(ARTIFACT)
        self.claim = jcs_bytes(dict(claim_id="review", predicate="tests_passed",
                                    subject=subject(), as_of=instant(5)))
        self.rules = dict(policy_id="review", predicate="tests_passed", required_obligations=["suite"],
                          required_status="established", min_independent_origins=1, allow_scope_inclusion=False)

    def trust(self, policy, keys=()):
        return load_trust_policy(jcs_bytes(dict(
            trust_root_id="test-root", allowed_algorithms=["ssh-ed25519"], trusted_origins=["origin"],
            pinned_policy_digest=sha256_bytes(policy),
            issuers=dict(producer=dict(principals=["producer@assertide.test"], public_keys=list(keys),
                                       allowed_profiles=list(ROLES), runner_attested_profiles=list(ROLES),
                                       allowed_change_events=["challenge", "revoke", "supersede"])),
        )))

    def admit(self, rows, trust, **options):
        return graph.admit_dossier(rows, trust, artifacts_dir=self.artifacts, allow_runner_attested=True,
                                   ssh_keygen_path="", **options)

    def test_horizon_matches_exhaustive_breakpoints(self):
        foreign = run(scope=subject("upstream"), until=30)
        middle = run(scope=subject("shared"), deps=[("derived_from", foreign["id"])])
        support = run(deps=[("derived_from", middle["id"])])
        notice = event("challenge", foreign, observed=12)
        appeal = event("revoke", notice, observed=16)
        restore = event("revoke", appeal, observed=22, until=25)
        replacement = run(observed=18, until=35)
        supersede = event("supersede", support, replacement=replacement, observed=19)
        audit = shift(0.1, until=27)
        shifted = shift(0.5, observed=20, until=23)
        replayed = replay(support["id"], observed=11, until=14)
        claim_event = event("challenge", dict(id=sha256_bytes(self.claim), body=dict(subject=subject())),
                            observed=21, until=26)
        noise = [run(scope=subject(f"unrelated-{i}"), observed=i, until=i + 11) for i in range(2, 30, 3)]
        noise.append(replay(foreign["id"], scope=subject("unrelated-replay"), observed=7))
        chain = [foreign, middle, support]
        shift_policy = self.rules | {"applicability": dict(population="staging", metric="psi",
                                                            max_shift=0.2, require_current_shift_audit=True)}
        for case, rows, rules, first in (
            ("lineage expiry", chain, self.rules, 30),
            ("foreign event chain", chain + [notice, appeal, restore], self.rules, 12),
            ("replay", chain + [replayed], self.rules, 11),
            ("shift", chain + [audit, shifted], shift_policy, 20),
            ("mixed", chain + [notice, appeal, restore, replacement, supersede, audit, shifted,
                               replayed, claim_event], shift_policy, 11),
        ):
            with self.subTest(case=case):
                policy = jcs_bytes(rules)
                trust = self.trust(policy)
                dossier = self.admit(rows + noise, trust)
                self.assertEqual(dossier.admissible, set(dossier.bodies))
                initial = graph.judge_dossier(dossier, self.claim, policy, trust)
                self.assertEqual(initial["stable_until"], instant(first))
                for second in (5, 7, 11, 12, 14, 16, 19, 20, 22, 23, 25, 27, 30, 35):
                    with self.subTest(as_of=second):
                        at = instant(second)
                        self.assertEqual(
                            graph.compute_stability_horizon(dossier, self.claim, policy, trust, as_of=at),
                            exhaustive_horizon(dossier, self.claim, policy, trust, at),
                        )

    def test_horizon_includes_closed_appeal_cycle_in_foreign_lineage_scope(self):
        foreign = run(scope=subject("upstream"))
        support = run(deps=[("derived_from", foreign["id"])])
        policy = jcs_bytes(self.rules)
        trust = self.trust(policy)
        admitted = self.admit([foreign, support], trust)
        # A mutually-referential content-addressed cycle can't be fabricated
        # through normal ingress; exercise it at the admitted graph boundary.
        a, b = sha256_bytes(b"a"), sha256_bytes(b"b")
        cycle = {a: event("revoke", foreign | {"id": b}, observed=10)["body"],
                 b: event("revoke", foreign | {"id": a}, observed=10, until=15)["body"]}
        dossier = replace(admitted, bodies=dict(admitted.bodies) | cycle,
                          admissible=admitted.admissible | cycle.keys(),
                          verified_key_ids=dict(admitted.verified_key_ids) | dict.fromkeys(cycle, ()))
        for second, expected in ((5, "contested"), (10, "established")):
            at = instant(second)
            actual = graph.compute_stability_horizon(dossier, self.claim, policy, trust, as_of=at)
            self.assertEqual(actual, exhaustive_horizon(dossier, self.claim, policy, trust, at))
            self.assertEqual(actual[1]["status"], expected)

    def test_horizon_skips_unrelated_timestamps_and_core(self):
        support = run()
        policy = jcs_bytes(self.rules)
        trust = self.trust(policy)
        dossier = self.admit([support] + [run(scope=subject("other"), observed=i) for i in range(6, 306)], trust)
        initial = graph.judge_dossier(dossier, self.claim, policy, trust, include_horizon=False)
        self.assertEqual(initial["core_receipts"], [support["id"]])
        with patch.object(graph, "judge_dossier", wraps=graph.judge_dossier) as judge:
            start = perf_counter()
            self.assertEqual(graph.compute_stability_horizon(dossier, self.claim, policy, trust), (None, None))
            elapsed = perf_counter() - start
        print(f"\nHorizon with 300 unrelated timestamps: {elapsed * 1000:.2f} ms")
        self.assertLess(elapsed, 0.050)
        judge.assert_called_once()
        self.assertFalse(judge.call_args.kwargs["include_core"])

    def test_admission_does_not_modify_carriers_and_sizes_default_pool(self):
        path = self.work / "ledger.jsonl"
        graph.Ledger.append(path, run() | {"key_id": "untrusted-hint"})
        ledger = graph.Ledger.load(path)
        rows = [run(observed=i) | {"key_id": "untrusted-hint"} for i in range(1, 21)]
        before = deepcopy((ledger.entries, rows))
        policy = jcs_bytes(self.rules)
        trust = self.trust(policy)
        with patch.object(graph.os, "cpu_count", return_value=9), \
                patch.object(graph, "ThreadPoolExecutor", wraps=ThreadPoolExecutor) as pool:
            parallel = self.admit(rows, trust, ledger=ledger)
        pool.assert_called_once_with(max_workers=18)
        serial = self.admit(rows, trust, ledger=ledger, max_workers=1)
        self.assertEqual((ledger.entries, rows), before)
        self.assertEqual(graph.judge_dossier(parallel, self.claim, policy, trust),
                         graph.judge_dossier(serial, self.claim, policy, trust))

    def test_truncated_ledger_line_is_rejected_without_append(self):
        path = self.work / "ledger.jsonl"
        row = run()
        graph.Ledger.append(path, row, chain=False)
        self.assertEqual(graph.Ledger.load(path).entries, (row,))
        truncated = path.read_bytes()[:-1]
        path.write_bytes(truncated)
        self.assertEqual(graph.verify_ledger(path)["reasons"],
                         ["ledger_truncated_line: expected a canonical JCS line ending in LF"])
        with self.assertRaisesRegex(graph.LedgerIntegrityError, "incomplete ledger line"):
            graph.Ledger.append(path, run(observed=1))
        self.assertEqual(path.read_bytes(), truncated)

    def assert_chain(self, path, workers):
        checked = graph.verify_ledger(path)
        expected = {run(scope=subject(f"worker-{worker}"), observed=i)["id"]
                    for worker in range(workers) for i in range(8)}
        self.assertTrue(checked["valid"], checked["reasons"])
        self.assertEqual((checked["entries"], checked["chained_entries"]), (len(expected), len(expected)))
        self.assertEqual({row["id"] for row in graph.Ledger.load(path).entries}, expected)

    @unittest.skipUnless(graph.fcntl is not None, "requires POSIX flock")
    def test_concurrent_thread_appends_and_fsync_under_lock(self):
        path = self.work / "ledger.jsonl"
        workers = 6
        barrier = Barrier(workers)
        fsync = graph.os.fsync

        def verify_lock(fd):
            with path.open("rb") as reader, self.assertRaises(BlockingIOError):
                graph.fcntl.flock(reader.fileno(), graph.fcntl.LOCK_EX | graph.fcntl.LOCK_NB)
            fsync(fd)

        with patch.object(graph.os, "fsync", side_effect=verify_lock) as synced, \
                ThreadPoolExecutor(max_workers=workers) as pool:
            jobs = [pool.submit(append_receipts, path, i, barrier) for i in range(workers)]
            for job in jobs:
                job.result(timeout=20)
        self.assertEqual(synced.call_count, workers * 4)
        self.assert_chain(path, workers)

    @unittest.skipUnless(graph.fcntl is not None, "requires POSIX flock")
    def test_concurrent_process_appends(self):
        path = self.work / "ledger.jsonl"
        context = multiprocessing.get_context("spawn")
        workers = 4
        barrier = context.Barrier(workers)
        processes = [context.Process(target=append_receipts, args=(path, i, barrier)) for i in range(workers)]
        try:
            for process in processes:
                process.start()
            for process in processes:
                process.join(timeout=20)
                self.assertEqual(process.exitcode, 0)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join()
                process.close()
        self.assert_chain(path, workers)

    def test_signed_countergreen_limitations_survive_ledger_replay(self):
        ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh, "OpenSSH ssh-keygen is required")
        key = self.work / "signer"
        subprocess.run([ssh, "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=15)
        algorithm, content, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
        policy = jcs_bytes(self.rules)
        trust = self.trust(policy, [dict(key_id="signer", algorithm=algorithm, key=f"{algorithm} {content}")])

        def signed(row):
            sig = subprocess.run([ssh, "-Y", "sign", "-f", key, "-n", "evidence/1"],
                                 input=signing_payload(row["id"]), capture_output=True, check=True, timeout=15)
            return row | {"signature": sig.stdout.decode("ascii"), "runner_attested": False}

        support = signed(run())
        for limitation in (None, "missing_replay_head_binding", "missing_native_policy_pin"):
            with self.subTest(limitation=limitation):
                path = self.work / f"{limitation}.jsonl"
                row = replay(support["id"], limitations=() if limitation is None else (limitation,))
                graph._append_ledger(path, [support, signed(row)])
                result = graph.replay_from_ledger(path, self.claim, policy, trust, artifacts_dir=self.artifacts,
                                                  ssh_keygen_path=ssh, max_workers=1)
                self.assertEqual(result["receipt_diagnostics"], [])
                if limitation is None:
                    self.assertEqual((result["decision"], result["status"]), ("defer", "contested"))
                    self.assertIn("countergreen_defect_witness_conflict", result["reasons"])
                else:
                    self.assertEqual((result["decision"], result["status"]), ("allow", "established"))
                    self.assertIn("countergreen_unverified_ignored", result["reasons"])

    def test_symlinked_ancestors_but_not_roots_or_contents(self):
        alias = self.work / "alias"
        alias.symlink_to(self.work, target_is_directory=True)
        alias_root = self.work / "root-alias"
        alias_root.symlink_to(self.artifacts, target_is_directory=True)
        file_alias = self.artifacts / "alias.json"
        file_alias.symlink_to("synthetic.json")
        dir_alias = self.artifacts / "nested-alias"
        dir_alias.symlink_to(self.artifacts, target_is_directory=True)
        carrier = run()
        native = carrier["body"]["native"]
        self.assertEqual(verify_artifacts(native, carrier["artifact_paths"], alias / "artifacts"), (True, []))
        self.assertEqual(graph._signature_file(alias / "artifacts", "synthetic.json"), ARTIFACT)
        for root, name in ((alias_root, "synthetic.json"), (alias / "artifacts", file_alias.name),
                           (alias / "artifacts", f"{dir_alias.name}/synthetic.json"),
                           (alias / ".." / "artifacts", "synthetic.json")):
            with self.subTest(root=root, name=name):
                self.assertEqual(verify_artifacts(native, {"report": name}, root),
                                 (False, ["artifact_path_invalid"]))
                with self.assertRaises((OSError, ValueError)):
                    graph._signature_file(root, name)
