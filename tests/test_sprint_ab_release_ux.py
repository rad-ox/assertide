"""Offline release-review acceptance tests using the CLI and real SSH signatures."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from time import perf_counter
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from assertide.cli import main


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/assertide"
ACTION = ROOT / ".github/actions/assertide-review/action.yml"
# The incident SHA is specified by prefix only; use a fixed synthetic suffix.
HEAD = "4841b74" + "a" * 33
PREV = "c" * 40
SNAPSHOT = f"git:sha1:{HEAD}"
AS_OF = "2026-01-15T12:00:00Z"
RELEASE_PROFILES = {"security_scan": ["ci.sarif@1"], "ci_workflow": ["ci.gh_actions@1"]}


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    return path


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def junit(case, passed, skipped=()):
    suite = ET.Element("testsuite", tests=str(len(passed) + len(skipped)), failures="0",
                       errors="0", skipped=str(len(skipped)))
    for name in passed:
        ET.SubElement(suite, "testcase", name=name)
    for name in skipped:
        ET.SubElement(ET.SubElement(suite, "testcase", name=name), "skipped")
    path = case / "artifacts/results.xml"
    ET.ElementTree(suite).write(path, encoding="utf-8")
    return path


def sarif(case, revision=HEAD, *, error=False, suppressed=False):
    findings = [{"level": "warning", "message": {"text": "Advisory diagnostic"}}]
    if error or suppressed:
        finding = {"level": "error", "message": {"text": "Analysis diagnostic"}}
        if suppressed:
            finding["suppressions"] = [{"kind": "inSource"}]
        findings.append(finding)
    run = {"tool": {"driver": {"name": "static-check"}}, "results": findings}
    if revision is not None:
        run["versionControlProvenance"] = [
            {"repositoryUri": "https://example.invalid/app", "revisionId": revision}
        ]
    return write_json(case / "artifacts/analysis.sarif", {"version": "2.1.0", "runs": [run]})


def workflow(case, conclusion="success", head=HEAD):
    return write_json(case / "artifacts/workflow.json", {
        "databaseId": 4102, "headSha": head, "jobs": [
            {"name": "build", "status": "completed", "conclusion": "success"},
            {"name": "verify", "status": "completed", "conclusion": conclusion},
        ],
    })


def release(case, immutable):
    return write_json(case / "artifacts/release.json", {
        "tagName": "v2.1.0", "targetCommitish": HEAD, "isImmutable": immutable, "isDraft": False,
    })


class SprintABReleaseUX(unittest.TestCase):
    def setUp(self):
        ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh, "OpenSSH ssh-keygen is required for real Ed25519 signatures")
        work = tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-sprint-ab-")
        self.work = Path(work.name)
        self.addCleanup(lambda: self.assertFalse(self.work.exists(), "test workspace leaked"))
        self.addCleanup(work.cleanup)
        scratch = self.work / "tmp"
        bindir = self.work / "bin"
        scratch.mkdir()
        bindir.mkdir()
        self.addCleanup(lambda: self.assertEqual(list(scratch.iterdir()), [], "CLI temp files leaked"))
        (bindir / "python3").symlink_to(sys.executable)
        (bindir / "ssh-keygen").symlink_to(ssh)
        self.env = {"PATH": str(bindir), "HOME": str(self.work), "TMPDIR": str(scratch),
                    "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
        self.key = self.work / "signer"
        self.run_command(0, ssh, "-q", "-t", "ed25519", "-N", "", "-f", self.key)

    def run_command(self, code, *args, env=None, script=None):
        proc = subprocess.run(
            [str(arg) for arg in args], cwd=self.work, env=self.env | (env or {}),
            input=script, stdin=subprocess.DEVNULL if script is None else None,
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, code, (proc.args, proc.stdout, proc.stderr))
        self.assertEqual(proc.stderr, b"", (proc.args, proc.stderr))
        return proc.stdout

    def cli(self, code, *args):
        # Exercise the same CLI parser/renderer without starting Python for every
        # policy row. Signing and verification still invoke real OpenSSH.
        stderr = io.StringIO()
        with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as stdout:
            with (redirect_stdout(stdout), redirect_stderr(stderr),
                  mock.patch.dict(os.environ, self.env, clear=True),
                  mock.patch.object(tempfile, "tempdir", self.env["TMPDIR"])):
                actual = main([str(arg) for arg in args])
            stdout.flush()
            raw = stdout.buffer.getvalue()
        self.assertEqual(actual, code, (args, raw, stderr.getvalue()))
        self.assertEqual(stderr.getvalue(), "", (args, stderr.getvalue()))
        return raw

    def process_cli(self, code, *args):
        return self.run_command(code, sys.executable, "-I", "-B", "-X", "utf8", CLI, *args)

    def init_case(self, case, *, quantifier="tested_cases", obligations=(), policy=None,
                  authenticate=True, predicate=None):
        args = ["init", "--out", case, "--subject", "example-app", "--snapshot", SNAPSHOT,
                "--domain", "release", "--environment", "ci", "--quantifier", quantifier,
                "--as-of", AS_OF, "--issuer", "local-ci", "--origin", "origin:ci",
                "--principal", "ci@example.invalid"]
        if predicate is None and obligations and all(ob in RELEASE_PROFILES for ob in obligations):
            predicate = "task_completed"
        if predicate is not None:
            args.extend(("--predicate", predicate))
        for obligation in obligations:
            args.extend(("--obligation", obligation))
        if authenticate:
            args.extend(("--pubkey", self.key.with_suffix(".pub")))
        result = json.loads(self.cli(0 if authenticate else 3, *args, "--json"))
        if not authenticate:
            self.assertIn("--pubkey", result["error"])
            self.assertIn("--runner-attested", result["error"])
            self.assertFalse(case.exists())
            return
        profiles = {ob: RELEASE_PROFILES[ob] for ob in obligations if ob in RELEASE_PROFILES}
        # A tests_passed policy must explicitly admit non-test evidence per obligation.
        if profiles:
            policy = {"obligation_profiles": profiles} | (policy or {})
        if policy:
            # Set and pin the caller's policy before ingesting/signing any evidence.
            path, trust = case / "policy.json", case / "trust_policy.json"
            write_json(path, read_json(path) | policy)
            write_json(trust, read_json(trust) | {"pinned_policy_digest": digest(path.read_bytes())})
        return result

    def ingest(self, case, adapter, report, *options):
        response = json.loads(self.cli(
            1, "ingest", adapter, report, "--case", case, "--append-bundle",
            case / "receipts.json", *options, "--json",
        ))
        # Unsigned input is retained for signing, but not yet admissible.
        self.assertEqual(response["classification"], "advisory")
        self.assertTrue(response["receipts"])
        return response["receipts"]

    def sign(self, case, *receipts):
        bundle = case / "receipts.json"
        self.assertEqual(read_json(bundle), list(receipts), "append lost or changed evidence")
        result = json.loads(self.cli(
            0, "sign", "--bundle", bundle, "--key", self.key, "--sigs-dir", case / "sigs",
            "--in-place", "--json",
        ))
        self.assertEqual(result["signed_count"], len(receipts))
        self.assertCountEqual(result["receipt_ids"], [receipt["id"] for receipt in receipts])
        signed = read_json(bundle)
        self.assertEqual([r["body"] for r in signed], [r["body"] for r in receipts])
        names = [r["id"].removeprefix("sha256:") + ".sig" for r in receipts]
        self.assertEqual([r["signature_path"] for r in signed], names)
        self.assertCountEqual([p.name for p in (case / "sigs").iterdir()], names)

    def review(self, case, decision, reason=None, *, supports=None):
        code = {"allow": 0, "defer": 1, "deny": 2}[decision]
        verdict = json.loads(self.cli(code, "review", "--case", case, "--format", "json"))
        self.assertEqual(verdict["decision"], decision, verdict)
        self.assertEqual(verdict["action_authority"], "none")
        self.assertEqual(verdict["advisory"], [])
        self.assertEqual(verdict["quarantined"], [])
        if reason:
            self.assertIn(reason, verdict["reasons"])
        if decision == "allow":
            self.assertIs(verdict["certificate_verified"], True, verdict["certificate_errors"])
            self.assertEqual(verdict["open_obligations"], [])
        if supports is not None:
            self.assertCountEqual(verdict["supports"], [r["id"] for r in supports])
        return verdict

    def test_skipped_tests_partial_outcome_max_skipped_min_collected_and_case_census(self):
        for name, quantifier, policy, reason in (
            ("default", "tested_cases", None, "tests_skipped_or_not_run"),
            ("at-budget", "tested_cases", {"max_skipped": 3}, None),
            ("over-budget", "tested_cases", {"max_skipped": 2}, "tests_skipped_or_not_run"),
            ("universal", "universal", {"max_skipped": 3}, "tests_skipped_or_not_run"),
            ("default-with-floor", "tested_cases", {"min_collected": {"suite_tests": 11}},
             "tests_skipped_or_not_run"),
            ("at-budget-with-floor", "tested_cases", {"max_skipped": 3, "min_collected": {"suite_tests": 11}},
             "insufficient_collected_tests"),
            ("at-budget-with-census", "tested_cases", {"max_skipped": 3, "required_case_ids": {"suite_tests": ["A"]}},
             "missing_required_case_ids"),
        ):
            with self.subTest(skip_policy=name):
                case = self.work / name
                self.init_case(case, quantifier=quantifier, policy=policy)
                report = junit(case, [f"check-{n}" for n in range(7)], ["A", "B", "C"])
                receipt, = self.ingest(case, "git-ci", report)
                body = receipt["body"]
                result = body["result"]
                self.assertEqual((result["outcome"], result["collected"], result["passed"],
                                  result["failed"], result["exit_code"]), ("partial", 10, 7, 0, 0))
                self.assertIn("skipped: 3", body["limitations"])
                self.sign(case, receipt)
                self.review(case, "defer" if reason else "allow", reason)

        for floor, decision, reason in ((10, "defer", "insufficient_collected_tests"), (4, "allow", None)):
            with self.subTest(min_collected=floor):
                case = self.work / f"floor-{floor}"
                self.init_case(case, policy={"min_collected": {"suite_tests": floor}})
                receipt, = self.ingest(case, "git-ci", junit(case, ["A", "B", "C", "D"]))
                result = receipt["body"]["result"]
                self.assertEqual((result["outcome"], result["collected"], result["passed"]), ("pass", 4, 4))
                self.sign(case, receipt)
                self.review(case, decision, reason)

        for names, decision, reason in (
            (["A", "A"], "defer", "missing_required_case_ids"),
            (["A", "B"], "allow", None),
        ):
            with self.subTest(case_ids=names):
                case = self.work / "".join(names)
                self.init_case(case, policy={"required_case_ids": {"suite_tests": ["A", "B"]}})
                receipt, = self.ingest(case, "git-ci", junit(case, names), "--record-case-ids")
                result = receipt["body"]["result"]
                self.assertEqual((result["outcome"], result["collected"], result["passed"]), ("pass", 2, 2))
                self.assertEqual(result["case_ids"], sorted(set(names)))
                self.assertEqual("duplicate_case_ids: 1" in receipt["body"]["limitations"], names[1] == "A")
                self.sign(case, receipt)
                self.review(case, decision, reason)

    def test_failing_test_run_refutes_despite_min_collected_or_case_census(self):
        for field, requirement, names, options in (
            ("min_collected", 10, [f"check-{n}" for n in range(10)], ()),
            ("required_case_ids", ["A", "B"], ["A", "B"], ("--record-case-ids",)),
        ):
            with self.subTest(policy=field):
                case = self.work / field
                self.init_case(case, policy={field: {"suite_tests": requirement}})
                good, = self.ingest(case, "git-ci", junit(case, names), *options)
                counts = {"collected": 2, "passed": 1, "failed": 1, "exit_code": 1}
                bad, = self.ingest(case, "git-ci", write_json(case / "artifacts/failing.json", counts))
                self.assertEqual(bad["body"]["result"], {
                    "obligation": "suite_tests", "outcome": "fail", **counts,
                })
                self.assertEqual(bad["body"]["subject"]["snapshot"], SNAPSHOT)
                self.sign(case, good, bad)
                verdict = self.review(case, "deny", "test_assertion_failed", supports=[])
                self.assertEqual(verdict["status"], "refuted")

    def test_zero_friction_init_ingest_case_sign_review_and_ttfv(self):
        self.init_case(self.work / "no authentication", authenticate=False)
        empty = self.work / "empty"
        empty.mkdir()
        case = empty / "dossier"
        with mock.patch.object(self, "cli", self.process_cli):
            start = perf_counter()
            initialized = self.init_case(case)
            receipt, = self.ingest(case, "git-ci", junit(case, ["A"]))
            self.sign(case, receipt)
            brief = self.cli(0, "review", "--case", case, "--format", "brief")
            elapsed = perf_counter() - start
        heading = brief.decode("utf-8").splitlines()[0]
        self.assertTrue(heading.startswith("ASSERTIDE · ALLOW"), heading)
        self.assertIn("cert: verified", heading)
        self.assertIn("auth: none", heading)
        self.assertLessEqual(len(brief), 1536)
        self.assertLess(elapsed, 10, f"local init→review TTFV: {elapsed:.3f}s")
        print(f"  Local init→first verified verdict: {elapsed:.3f}s", flush=True)

        pin = digest((case / "policy.json").read_bytes())
        self.assertEqual(initialized["pinned_policy_digest"], pin)
        self.assertEqual(read_json(case / "trust_policy.json")["pinned_policy_digest"], pin)
        body = receipt["body"]
        self.assertEqual(body["subject"], {
            "id": "example-app", "snapshot": SNAPSHOT,
            "scope": {"domain": "release", "environment": "ci", "quantifier": "tested_cases"},
        })
        self.assertEqual(body["context"]["policy"], pin)
        self.assertEqual((body["observed_at"], body["issuer"], body["origins"]),
                         (AS_OF, "local-ci", ["origin:ci"]))

        drift = self.work / "multi case"
        requirements = ["dr2r:contract/A", "dr2r:contract/B"]
        self.init_case(drift, obligations=requirements)
        report = write_json(drift / "artifacts/verdict.json", {
            "contract": "contract", "digest": "dr2b:" + digest(b"contract"), "ok": True,
            "results": [{"case": "A", "state": "verified"}, {"case": "B", "state": "verified"}],
        })
        receipts = self.ingest(drift, "drift", report)
        self.assertCountEqual([r["body"]["result"]["requirement"] for r in receipts], requirements)
        self.sign(drift, *receipts)
        self.review(drift, "allow", supports=receipts)

        # Verify zero-boilerplate set-e flow: ingest --allow-advisory + sign --case.
        streamlined = self.work / "streamlined"
        self.init_case(streamlined)
        ing = json.loads(self.cli(0, "ingest", "git-ci", junit(streamlined, ["A"]),
                                  "--case", streamlined, "--append-bundle", streamlined / "receipts.json",
                                  "--allow-advisory", "--json"))
        self.assertEqual(ing["classification"], "advisory")
        signed = json.loads(self.cli(0, "sign", "--case", streamlined, "--key", self.key, "--json"))
        self.assertEqual(signed["signed_count"], 1)
        out = self.cli(0, "review", "--case", streamlined, "--format", "brief").decode("utf-8")
        self.assertIn("ASSERTIDE · ALLOW", out)
        self.assertIn("covered suite_tests", out)

    def test_build_profile_digest_and_same_build_obligations_join(self):
        obligations = ["suite_tests", "security_scan"]
        join = {"same_build_obligations": obligations}
        for name, policy, profile, use_release, decision, reason in (
            ("no-join", None, "debug", False, "allow", None),
            ("required-profile", {"required_build_profile": "release"}, "debug", False,
             "defer", "build_profile_mismatch"),
            ("split-profile", join, "debug", False, "defer", "build_join_mismatch"),
            ("split-artifact", join, "release", False, "defer", "build_join_mismatch"),
            ("same-build", join, "release", True, "allow", None),
        ):
            with self.subTest(build=name):
                case = self.work / name
                self.init_case(case, obligations=obligations, policy=policy)
                debug_bin, release_bin = (case / "artifacts" / name for name in ("debug_bin", "release_bin"))
                debug_bin.write_bytes(b"binary with debug symbols")
                release_bin.write_bytes(b"optimized binary")
                test_bin = release_bin if use_release else debug_bin
                (test_receipt,) = self.ingest(
                    case, "git-ci", junit(case, ["A"]), "--build-profile", profile,
                    "--artifact-file", f"app={test_bin}",
                )
                (scan_receipt,) = self.ingest(
                    case, "sarif", sarif(case), "--build-profile", "release",
                    "--artifact-file", f"app={release_bin}",
                )
                build_digests = []
                for receipt, wanted_profile, artifact in (
                    (test_receipt, profile, test_bin), (scan_receipt, "release", release_bin),
                ):
                    body = receipt["body"]
                    artifact_digest = digest(artifact.read_bytes())
                    # These ASCII-only keys and values have the same representation in JCS.
                    manifest = json.dumps({"artifacts": {"app": artifact_digest}, "build_profile": wanted_profile},
                                          sort_keys=True, separators=(",", ":")).encode("ascii")
                    self.assertEqual(body["subject"]["snapshot"], SNAPSHOT)
                    self.assertEqual(body["result"]["outcome"], "pass")
                    self.assertEqual(body["result"]["build_profile"], wanted_profile)
                    self.assertEqual(body["result"]["build_digest"], digest(manifest))
                    self.assertEqual({item["role"]: item["digest"] for item in body["native"]}["artifact:app"],
                                     artifact_digest)
                    build_digests.append(body["result"]["build_digest"])
                self.assertEqual(build_digests[0] == build_digests[1], use_release)
                self.sign(case, test_receipt, scan_receipt)
                self.review(case, decision, reason,
                            supports=[test_receipt, scan_receipt] if decision == "allow" else None)

    def test_sarif_adapter_fresh_stale_revision_missing_revision_and_errors(self):
        for name, revision, counts_error, outcome, decision, reason in (
            ("fresh", HEAD, False, "pass", "allow", None),
            ("stale", PREV, False, "stale_revision", "defer", "sarif_revision_mismatch"),
            ("missing", None, False, "stale_revision", "defer", "sarif_revision_mismatch"),
            ("error", HEAD, True, "fail", "deny", "obligation_failed"),
        ):
            with self.subTest(sarif=name):
                case = self.work / name
                self.init_case(case, obligations=["security_scan"])
                report = sarif(case, revision, error=counts_error, suppressed=name == "fresh")
                receipt, = self.ingest(case, "sarif", report)
                body = receipt["body"]
                result = body["result"]
                self.assertEqual((result["revision_id"], result["outcome"]), (revision, outcome))
                self.assertEqual((result["errors"], result["warnings"]), (int(counts_error), 1))
                if name == "fresh":
                    self.assertIn("sarif_suppressed: 1", body["limitations"])
                if name == "missing":
                    self.assertIn("sarif_revision_missing", body["limitations"])
                self.sign(case, receipt)
                self.review(case, decision, reason)

    def test_sarif_adapter_requires_revision_provenance_on_every_run(self):
        for name, revisions, first_revision, missing, revision in (
            ("omitted", {}, HEAD, True, None),
            ("empty", {"versionControlProvenance": []}, HEAD, True, None),
            ("no-revision-ids", {"versionControlProvenance": [{}, {"revisionId": None}, {"revisionId": ""}]},
             HEAD, True, None),
            ("missing-and-mismatch", {}, PREV, True, PREV),
            ("both-current", {"versionControlProvenance": [{"revisionId": SNAPSHOT}]}, HEAD, False, HEAD),
        ):
            with self.subTest(provenance=name):
                case = self.work / name
                self.init_case(case, obligations=["security_scan"])
                report = write_json(case / "artifacts/multi.sarif", {"version": "2.1.0", "runs": [
                    {"tool": {"driver": {"name": "codeql"}}, "results": [],
                     "versionControlProvenance": [{"revisionId": first_revision}]},
                    {"tool": {"driver": {"name": "semgrep"}}, "results": [], **revisions},
                ]})
                receipt, = self.ingest(case, "sarif", report)
                body = receipt["body"]
                result = body["result"]
                self.assertEqual(result["outcome"], "stale_revision" if missing else "pass")
                self.assertEqual((result["runs_checked"], result["errors"], result["revision_id"]), (2, 0, revision))
                self.assertEqual("sarif_revision_missing" in body["limitations"], missing)
                if first_revision == PREV:
                    self.assertIn(f"sarif_revision_mismatch: {PREV} != {SNAPSHOT}", body["limitations"])
                self.sign(case, receipt)
                if missing:
                    self.review(case, "defer", "sarif_revision_mismatch", supports=[])
                else:
                    self.review(case, "allow", supports=[receipt])

    def test_gh_actions_adapter_pass_skipped_failed_stale_and_unimmutable_release(self):
        for name, job, head, outcome, decision, reason in (
            ("fresh", "success", HEAD, "pass", "allow", None),
            ("skipped", "skipped", HEAD, "partial", "defer", "gh_actions_jobs_skipped"),
            ("cancelled", "cancelled", HEAD, "partial", "defer", "gh_actions_jobs_skipped"),
            ("failed", "failure", HEAD, "fail", "deny", "obligation_failed"),
            ("stale", "success", PREV, "stale_revision", "defer", "stale_snapshot"),
        ):
            with self.subTest(workflow=name):
                case = self.work / name
                self.init_case(case, obligations=["ci_workflow"])
                receipt, = self.ingest(case, "gh-actions", workflow(case, job, head))
                result = receipt["body"]["result"]
                self.assertEqual((result["outcome"], result["head_sha"]), (outcome, f"git:sha1:{head}"))
                self.assertEqual((result["jobs_total"], result["jobs_passed"]), (2, 1 + (job == "success")))
                self.assertEqual(result["skipped_jobs"], ["verify"] if job in {"skipped", "cancelled"} else [])
                self.assertEqual(result["failed_jobs"], ["verify"] if job == "failure" else [])
                self.sign(case, receipt)
                self.review(case, decision, reason)

        for immutable, decision, reason in ((False, "defer", "release_tag_not_immutable"), (True, "allow", None)):
            with self.subTest(immutable=immutable):
                case = self.work / f"release-{immutable}"
                self.init_case(case, obligations=["ci_workflow"], policy={"require_immutable_release": True})
                receipt, = self.ingest(case, "gh-actions", workflow(case), "--release-json", release(case, immutable))
                body = receipt["body"]
                self.assertEqual(body["result"]["outcome"], "pass")
                self.assertIs(body["result"]["release_immutable"], immutable)
                self.assertEqual("release_tag_not_immutable" in body["limitations"], not immutable)
                self.sign(case, receipt)
                self.review(case, decision, reason)

    def test_gh_actions_release_tag_proof_is_staged_and_still_requires_immutability(self):
        case = self.work / "release-proof"
        self.init_case(case, obligations=["ci_workflow"], policy={"require_immutable_release": True})
        release_path = write_json(case / "artifacts/release.json", {
            "repo": "acme/app", "tagName": "v2.1.0", "targetCommitish": "main", "isImmutable": False,
        })
        proof = {"repo": "acme/app", "ref": "refs/tags/v2.1.0", "observed_oid": PREV, "peeled_commit": HEAD}
        proof_path = write_json(self.work / "tag-proof.json", proof)
        receipt, = self.ingest(case, "gh-actions", workflow(case), "--stage",
                               "--release-json", release_path, "--release-tag-proof", proof_path)
        self.assertEqual(receipt["body"]["result"]["outcome"], "pass")
        self.assertEqual(receipt["body"]["result"]["release_tag_proof"], proof)
        self.assertEqual(receipt["body"]["limitations"], ["release_tag_not_immutable"])
        self.assertEqual(receipt["artifact_paths"]["gh_release_tag_proof"], "tag-proof.json")
        self.assertEqual(read_json(case / "artifacts/tag-proof.json"), proof)
        self.sign(case, receipt)
        self.review(case, "defer", "release_tag_not_immutable")

    def test_retrospective_release_p1_overclaim_simulation_5_of_5(self):
        def debug(case):
            binary = case / "artifacts/app.bin"
            binary.write_bytes(b"binary with debug symbols")
            return self.ingest(case, "git-ci", junit(case, ["smoke"]), "--build-profile", "debug",
                               "--artifact-file", f"app={binary}")

        def request_release(case):
            claim = case / "claim.json"
            write_json(claim, read_json(claim) | {"requested_authority": "release"})

        decisions = []
        for index, obligation, policy, produce, reason in (
            (1, "suite_tests", {"required_build_profile": "release"}, debug, "build_profile_mismatch"),
            (2, "security_scan", None, lambda c: self.ingest(c, "sarif", sarif(c, PREV)),
             "sarif_revision_mismatch"),
            (3, "ci_workflow", None, lambda c: self.ingest(c, "gh-actions", workflow(c, "skipped")),
             "gh_actions_jobs_skipped"),
            (4, "ci_workflow", {"require_immutable_release": True},
             lambda c: self.ingest(c, "gh-actions", workflow(c), "--release-json", release(c, False)),
             "release_tag_not_immutable"),
            (5, "suite_tests", None,
             lambda c: self.ingest(c, "git-ci", junit(c, ["smoke"], ["security-boundary"])),
             "tests_skipped_or_not_run"),
        ):
            with self.subTest(p1=index):
                case = self.work / f"dossier-{index}"
                self.init_case(case, obligations=[obligation], policy=policy)
                if index == 4:
                    request_release(case)
                receipts = produce(case)
                self.assertEqual({r["body"]["subject"]["snapshot"] for r in receipts}, {SNAPSHOT})
                self.sign(case, *receipts)
                decisions.append(self.review(case, "defer", reason)["decision"])
        self.assertEqual(decisions.count("defer"), 5, "P1 overclaims blocked out of 5")
        self.assertEqual(decisions.count("allow"), 0, "P1 false allows out of 5")

        # Isolate the missing mandate after immutability/evidence checks pass.
        case = self.work / "dossier-6"
        self.init_case(case, obligations=["ci_workflow"], policy={"require_immutable_release": True})
        receipts = self.ingest(case, "gh-actions", workflow(case), "--release-json", release(case, True))
        self.sign(case, *receipts)
        self.review(case, "allow", supports=receipts)
        request_release(case)
        self.review(case, "defer", "missing_mandate", supports=receipts)

        # A selection filter can omit the security test with no JUnit skip marker.
        case = self.work / "dossier-7"
        self.init_case(case, policy={"required_case_ids": {"suite_tests": ["smoke", "security-boundary"]}})
        receipts = self.ingest(case, "git-ci", junit(case, ["smoke"]), "--record-case-ids")
        self.assertEqual(receipts[0]["body"]["result"]["outcome"], "pass")
        self.sign(case, *receipts)
        self.review(case, "defer", "missing_required_case_ids")

    def test_reusable_github_action_contract_and_no_shell_injection(self):
        action = ACTION.read_text(encoding="utf-8")
        self.assertRegex(action, r'(?m)^  mode:\n(?:^    [^\n]+\n)*?^    default: "shadow"$')
        self.assertRegex(action, r"(?m)^  action-authority:\n(?:^    [^\n]+\n)*?"
                                 r"^    value: \$\{\{ steps\.review\.outputs\.action-authority \}\}$")

        # Read the composite action's literal run block without a third-party YAML parser.
        # Fail closed if it stops being a single, literal review command.
        blocks = list(re.finditer(r"(?m)^( *)(?:- +)?(run):[ \t]*([^\n]*)$", action))
        self.assertEqual(len(blocks), 1)
        block, = blocks
        self.assertEqual(block[3], "|")
        indent = block.start(2) - block.start()
        lines = []
        for line in action[block.end():].splitlines()[1:]:
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            lines.append(line)
        script = textwrap.dedent("\n".join(lines)) + "\n"
        self.assertNotRegex(script, r"\$\{\{\s*inputs\s*(?:\.|\[)")
        self.assertTrue(script.startswith("python3 -I -B -X utf8 - <<'PY'\n"))
        self.assertTrue(script.endswith("\nPY\n"))

        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "the composite action uses the Bash shell")
        case = self.work / "dossier with spaces"
        self.init_case(case)
        self.sign(case, *self.ingest(case, "git-ci", junit(case, ["A"])))
        incomplete = self.work / "incomplete dossier"
        self.init_case(incomplete)
        self.sign(incomplete, *self.ingest(incomplete, "git-ci", junit(incomplete, [], ["A"])))
        for mode, dossier, decision, review_code, step_code in (
            ("shadow", incomplete, "defer", 1, 0),
            ("gate", incomplete, "defer", 1, 1),
            ("gate", case, "allow", 0, 0),
        ):
            with self.subTest(mode=mode, decision=decision):
                output = self.work / f"output-{mode}-{decision}"
                self.run_command(
                    step_code, bash, "--noprofile", "--norc", "-e", "-o", "pipefail",
                    script=script.encode("utf-8"), env={
                        "GITHUB_ACTION_PATH": str(ACTION.parent), "GITHUB_OUTPUT": str(output),
                        "CASE_DIR": str(dossier), "AS_OF": "", "FORMAT": "json",
                        "ALLOW_RUNNER_ATTESTED": "false", "MODE": mode, "WRITE_SUMMARY": "false",
                    },
                )
                outputs = output.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(outputs), 4)
                fields = dict(line.split("=", 1) for line in outputs)
                self.assertRegex(fields.pop("verdict-id"), r"^sha256:[0-9a-f]{64}$")
                self.assertEqual(fields, {"decision": decision, "exit-code": str(review_code),
                                          "action-authority": "none"})
