"""Regression coverage for the local dossier CLI."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Lock
import unittest
from unittest.mock import patch

from assertide import __version__
from assertide.cli import main
from assertide.graph import Ledger
from assertide.jcs import evidence_id, jcs_bytes


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "evals/vectors/sshsig_vectors"
SNAPSHOT = "git:sha1:" + "a" * 40
AS_OF = "2026-01-15T12:00:00Z"
JUNIT = b'<testsuite tests="1" failures="0"><testcase name="passes"/></testsuite>'


class CLIUXImprovements(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.work = Path(workspace.name)
        self.case = self.work / "release case"
        self.env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}

    def run_cli(self, code, *args, cwd=ROOT, env=None):
        result = subprocess.run(
            [sys.executable, "-B", ROOT / "scripts/assertide", *map(str, args)],
            cwd=cwd, env=self.env | (env or {}), capture_output=True, timeout=20,
        )
        self.assertEqual(result.returncode, code, (args, result.stdout, result.stderr))
        if code != 3 or "--json" in args:
            self.assertEqual(result.stderr, b"", (args, result.stderr))
        return result

    def cli_json(self, code, *args, **kwargs):
        return json.loads(self.run_cli(code, *args, "--json", **kwargs).stdout)

    def key(self, issuer="local-ci"):
        ssh_keygen = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh_keygen, "OpenSSH is required for the CLI signing tests")
        key = self.work / issuer
        subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", key],
                       check=True, capture_output=True, timeout=10)
        return key

    def init(self, *flags, key=None, code=0):
        auth = ("--runner-attested",) if key is None else (
            "--pubkey", key.with_suffix(".pub"), "--principal", "ci@example.invalid",
        )
        return self.cli_json(
            code, "init", "--out", self.case, "--subject", "example-app", "--domain", "release",
            "--environment", "ci", "--issuer", "local-ci", "--origin", "origin:ci", *auth, *flags,
        )

    def ingest(self, report, *flags, code=1):
        return self.cli_json(code, "ingest", "git-ci", report, "--case", self.case,
                             "--append-bundle", self.case / "receipts.json", *flags)

    def test_version_text_json_and_help(self):
        for flag in ("--version", "-V"):
            with self.subTest(flag=flag):
                self.assertEqual(self.run_cli(0, flag).stdout.decode(), f"assertide {__version__}\n")
                self.assertEqual(self.cli_json(0, "--no-color", flag), {"version": __version__})
                self.assertEqual(json.loads(self.run_cli(0, "--json", flag).stdout), {"version": __version__})
        self.assertIn(b"-V, --version", self.run_cli(0, "--help").stdout)

    def test_help_and_version_do_not_import_command_dependencies(self):
        source = """
import runpy
import sys

launcher = sys.argv.pop(1)
try:
    runpy.run_path(launcher, run_name="__main__")
except SystemExit as exc:
    assert exc.code == 0, exc.code
else:
    raise AssertionError("CLI did not exit")

for prefix in ("assertide.adapters", "assertide.epistemic", "assertide.graph",
               "assertide.trust", "assertide.jcs", "xml", "urllib.request",
               "concurrent.futures"):
    assert not any(name == prefix or name.startswith(prefix + ".") for name in sys.modules), prefix
if sys.argv[1:] in (["--help"], ["--version"], ["ingest", "riskweir-evidence", "--help"]):
    assert "argparse" not in sys.modules
"""
        for args in (("--help",), ("--version",), ("ingest", "git-ci", "--help"),
                     ("ingest", "riskweir-evidence", "--help")):
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", source, ROOT / "scripts/assertide", *args],
                    cwd=ROOT, env=self.env, capture_output=True, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, self.run_cli(0, *args).stdout)
                if "riskweir-evidence" in args:
                    import re

                    parsed_help = self.run_cli(0, "--no-color", *args).stdout
                    options = rb"(?m)^\s+(?:-h, )?(--[a-z-]+)\b"
                    self.assertEqual(set(re.findall(options, result.stdout)), set(re.findall(options, parsed_help)))

    def test_ingest_imports_only_the_selected_adapter(self):
        report = self.work / "results.xml"
        report.write_bytes(JUNIT)
        source = """
import sys
from assertide.cli import main

status = main(sys.argv[1:])
from assertide import ingest_git_ci
from assertide.adapters.git_ci import ingest_git_ci as implementation

assert ingest_git_ci is implementation
assert {name for name in sys.modules if name.startswith("assertide.adapters.")} == {
    "assertide.adapters.git_ci",
}
raise SystemExit(status)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", source, "ingest", "git-ci", report,
             "--subject", "example-app", "--snapshot", SNAPSHOT, "--domain", "release",
             "--environment", "ci", "--quantifier", "tested_cases", "--issuer", "local-ci",
             "--origin", "origin:ci",
             "--policy-digest", "sha256:" + "a" * 64, "--observed-at", AS_OF, "--json"],
            cwd=ROOT, env=self.env, capture_output=True, timeout=20,
        )
        self.assertEqual(result.returncode, 1, (result.stderr, result.stdout))
        self.assertEqual(json.loads(result.stdout)["classification"], "advisory")

    def test_init_git_head_now_and_policy_flags(self):
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        result = self.init(
            "--git-head", "--now", "--allow-scope-inclusion", "--max-skipped", "0",
            "--obligation", "suite_tests", "--obligation", "release_check",
            "--obligation-profile", "suite_tests=ci.test_run@1",
            "--obligation-profile", "suite_tests=ci.fix_check@1",
            "--min-collected", "suite_tests=2",
            "--required-case-id", "suite_tests=case=1",
            "--required-case-id", "suite_tests=case-2",
            "--same-build-obligation", "suite_tests", "--same-build-obligation", "release_check",
            "--require-immutable-release", key=self.key(),
        )
        claim = json.loads((self.case / "claim.json").read_bytes())
        algorithm = "sha1" if len(revision) == 40 else "sha256"
        self.assertEqual(claim["subject"]["snapshot"], f"git:{algorithm}:{revision}")
        self.assertRegex(claim["as_of"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        policy = json.loads((self.case / "policy.json").read_bytes())
        self.assertEqual(policy["obligation_profiles"], {"suite_tests": ["ci.test_run@1", "ci.fix_check@1"]})
        self.assertEqual(policy["max_skipped"], 0)
        self.assertEqual(policy["min_collected"], {"suite_tests": 2})
        self.assertEqual(policy["required_case_ids"], {"suite_tests": ["case=1", "case-2"]})
        self.assertIs(policy["allow_scope_inclusion"], True)
        self.assertIs(policy["require_immutable_release"], True)
        self.assertEqual(policy["same_build_obligations"], ["suite_tests", "release_check"])
        trust = json.loads((self.case / "trust_policy.json").read_bytes())
        self.assertEqual(trust["issuers"]["local-ci"]["public_keys"][0]["key_id"], "local-ci-k1")
        self.assertIn("ingest git-ci", result["next_command"])
        self.assertIn("--stage --append-bundle", result["next_command"])

    def test_init_requires_explicit_snapshot_and_time_choices(self):
        for flags, error in (
            (("--now",), "--snapshot or --git-head is required"),
            (("--snapshot", SNAPSHOT), "--as-of or --now is required"),
            (("--git-head", "--snapshot", SNAPSHOT, "--now"), "not allowed with argument"),
            (("--snapshot", SNAPSHOT, "--now", "--as-of", AS_OF), "not allowed with argument"),
            (("--snapshot", SNAPSHOT, "--now", "--min-collected", "suite_tests=oops"), "--min-collected"),
        ):
            with self.subTest(flags=flags):
                self.assertIn(error, self.init(*flags, code=3)["error"])
                self.assertFalse(self.case.exists())

    def test_init_git_head_reports_missing_repository(self):
        self.assertIn("repository with a readable HEAD", self.cli_json(
            3, "init", "--out", self.case, "--subject", "example-app", "--domain", "release",
            "--environment", "ci", "--issuer", "local-ci", "--origin", "origin:ci",
            "--runner-attested", "--git-head", "--now", cwd=self.work,
        )["error"])
        self.assertFalse(self.case.exists())

    def test_unpinned_review_and_confirmed_pin(self):
        key = self.key()
        self.init("--snapshot", SNAPSHOT, "--as-of", AS_OF, key=key)
        report = self.case / "artifacts/results.xml"
        report.write_bytes(JUNIT)
        self.assertNotIn("warnings", self.ingest(report))
        self.cli_json(0, "sign", "--case", self.case, "--key", key)
        trust_path, policy_path = self.case / "trust_policy.json", self.case / "policy.json"
        trust = json.loads(trust_path.read_bytes())
        computed = trust.pop("pinned_policy_digest")
        raw = jcs_bytes(trust)
        trust_path.write_bytes(raw)
        for command in ("review", "handoff"):
            error = self.cli_json(3, command, "--case", self.case)["error"]
            self.assertIn("pinned_policy_digest", error)
            self.assertIn("assertide pin", error)
        self.assertIn("unpinned_policy", self.cli_json(1, "evaluate", "--case", self.case)["reasons"])
        preview = self.cli_json(1, "pin", "--case", self.case)
        self.assertEqual(preview, dict(status="needs_review", previous_digest=None, computed_digest=computed,
                                       changed=True, applied=False, trust_path=str(trust_path),
                                       policy_path=str(policy_path)))
        self.assertEqual(trust_path.read_bytes(), raw)
        applied = self.cli_json(0, "pin", "--case", self.case, "--confirm")
        self.assertEqual(applied, preview | {"status": "ok", "applied": True})
        self.assertEqual(json.loads(trust_path.read_bytes()), trust | {"pinned_policy_digest": computed})
        self.assertEqual(self.cli_json(0, "review", "--case", self.case, "--max-workers", 2)["decision"], "allow")
        no_change = self.cli_json(0, "pin", "--trust", trust_path, "--policy", policy_path, "--confirm")
        self.assertEqual(no_change, applied | {"previous_digest": computed, "changed": False, "applied": False})
        policy_path.write_bytes(policy_path.read_bytes() + b"\n")
        self.assertEqual(self.cli_json(1, "pin", "--case", self.case)["previous_digest"], computed)
        self.assertIn("consumer policy does not match", self.cli_json(3, "review", "--case", self.case)["error"])
        self.assertIn(b"--confirm", self.run_cli(1, "pin", "--case", self.case).stdout)
        pinned = trust_path.read_bytes()
        policy_path.write_bytes(b'{"duplicate":0,"duplicate":1}')
        self.cli_json(3, "pin", "--case", self.case, "--confirm")
        self.assertEqual(trust_path.read_bytes(), pinned)

    def test_stage_external_report_and_warn_without_staging(self):
        key = self.key()
        self.init("--snapshot", SNAPSHOT, "--as-of", AS_OF, key=key)
        report = self.work / "results.xml"
        report.write_bytes(JUNIT)
        self.assertEqual(self.ingest(report)["warnings"], ["artifact_outside_case_dir"])
        human = self.run_cli(1, "ingest", "git-ci", report, "--case", self.case, "--out", self.work / "out.json")
        self.assertIn(b"artifact_outside_case_dir", human.stdout)
        for _ in range(2):
            self.assertNotIn("warnings", self.ingest(report, "--stage"))
        staged = self.case / "artifacts" / report.name
        self.assertEqual(staged.read_bytes(), JUNIT)
        self.cli_json(0, "sign", "--case", self.case, "--key", key, "--max-workers", 2)
        self.assertEqual(self.cli_json(0, "review", "--case", self.case, "--max-workers", 2)["decision"], "allow")
        report.write_bytes(JUNIT + b"\n")
        self.assertIn("refusing to overwrite", self.ingest(report, "--stage", code=3)["error"])
        self.assertEqual(staged.read_bytes(), JUNIT)
        self.assertIn("--stage requires --case", self.cli_json(3, "ingest", "git-ci", report, "--stage")["error"])
        self.assertIn("cannot name a native", self.cli_json(
            3, "ingest", "git-ci", report, "--case", self.case, "--stage", "--append-bundle", staged,
        )["error"])

    def test_stage_binds_report_in_artifact_subdirectory_and_external_attachment(self):
        key = self.key()
        self.init("--snapshot", SNAPSHOT, "--as-of", AS_OF, key=key)
        artifact_dir = self.case / "artifacts"
        report = artifact_dir / "nested" / "results.xml"
        report.parent.mkdir()
        report.write_bytes(JUNIT)
        attachment = self.work / "build.bin"
        attachment.write_bytes(b"build artifact")
        result = self.ingest(report, "--stage", "--build-profile", "release",
                             "--artifact-file", f"build={attachment}")
        self.assertEqual(result["receipts"][0]["artifact_paths"],
                         {"report": "nested/results.xml", "artifact:build": "build.bin"})
        self.assertFalse((artifact_dir / report.name).exists())
        self.assertEqual((artifact_dir / attachment.name).read_bytes(), attachment.read_bytes())
        self.cli_json(0, "sign", "--case", self.case, "--key", key)
        self.assertEqual(self.cli_json(0, "review", "--case", self.case)["decision"], "allow")

    def test_sign_filters_preserve_carriers_and_parallel_order(self):
        key, other_key = self.key(), self.key("other-ci")
        self.init("--snapshot", SNAPSHOT, "--as-of", AS_OF, key=key)
        trust_path = self.case / "trust_policy.json"
        trust = json.loads(trust_path.read_bytes())
        other_principal = "other@example.invalid"
        other_pub = other_key.with_suffix(".pub").read_text().split()
        trust["issuers"]["other-ci"] = trust["issuers"]["local-ci"] | {
            "principals": [other_principal],
            "public_keys": [dict(key_id="other-ci-k1", algorithm=other_pub[0], key=" ".join(other_pub[:2]))],
        }
        trust_path.write_bytes(jcs_bytes(trust))
        report = self.case / "artifacts/results.xml"
        report.write_bytes(JUNIT)
        original = self.ingest(report, "--issuer", "local-ci")["receipts"][0]
        carriers = []
        for number in range(11):
            body = original["body"] | {"assumptions": [str(number)]}
            if number == 5:
                body["issuer"] = "other-ci"
            carriers.append(original | {"id": evidence_id(body), "body": body})
        bundle = self.case / "receipts.json"
        bundle.write_bytes(jcs_bytes(carriers))
        other = self.cli_json(0, "sign", "--case", self.case, "--key", other_key, "--issuer", "other-ci",
                              "--principal", other_principal)
        self.assertEqual(other["receipt_ids"], [carriers[5]["id"]])
        updated = json.loads(bundle.read_bytes())
        self.assertEqual(updated[:5] + updated[6:], carriers[:5] + carriers[6:])
        other_signature = Path(other["signature_files"][0])
        other_raw, bundle_raw = other_signature.read_bytes(), bundle.read_bytes()
        refused = self.cli_json(3, "sign", "--case", self.case, "--key", key, "--principal", "ci@example.invalid")
        self.assertIn("refusing to overwrite existing signature for another principal", refused["error"])
        self.assertEqual(bundle.read_bytes(), bundle_raw)
        self.assertEqual(list((self.case / "sigs").iterdir()), [other_signature])
        signed = self.cli_json(0, "sign", "--case", self.case, "--key", key, "--principal", "ci@example.invalid",
                               "--only-unsigned", "--max-workers", 2)
        selected = carriers[:5] + carriers[6:]
        self.assertEqual(signed["signed_count"], 10)
        self.assertEqual(signed["receipt_ids"], [entry["id"] for entry in selected])
        self.assertEqual([Path(path).name for path in signed["signature_files"]],
                         [entry["id"].removeprefix("sha256:") + ".sig" for entry in selected])
        finalized = json.loads(bundle.read_bytes())
        self.assertEqual(finalized[5], updated[5])
        self.assertEqual(other_signature.read_bytes(), other_raw)
        review = self.cli_json(0, "review", "--case", self.case, "--max-workers", 2)
        self.assertEqual(review["quarantined"], [])
        self.assertEqual(review["advisory"], [])
        self.assertEqual(self.cli_json(0, "sign", "--case", self.case, "--key", key, "--only-unsigned")["signed_count"], 0)
        forced_out = self.work / "forced.json"
        forced = self.cli_json(0, "sign", "--case", self.case, "--key", key, "--principal", "ci@example.invalid",
                               "--force", "--out", forced_out)
        self.assertIn(carriers[5]["id"], forced["receipt_ids"])
        self.assertNotEqual(other_signature.read_bytes(), other_raw)

    def test_only_unsigned_handles_inline_and_missing_signatures_without_clobbering(self):
        key = self.key()
        body = json.loads((VECTORS / "receipts/valid_ed25519.json").read_bytes())["body"]
        sig = (VECTORS / "signatures/valid_ed25519.sig").read_text(encoding="utf-8")
        rid = evidence_id(body)
        name = rid.removeprefix("sha256:") + ".sig"
        sigs = self.work / "sigs"
        sigs.mkdir()
        (sigs / name).write_text(sig, encoding="utf-8")
        carriers = [{"body": body, **fields} for fields in (
            {"signature": sig}, {"signature_b64": "YQ=="}, {"signature_path": name},
            {"signature_path": "missing.sig"}, {"signature_path": None}, {},
        )]
        bundle, out = self.work / "input.json", self.work / "signed.json"
        bundle.write_bytes(jcs_bytes(carriers))
        report = self.cli_json(0, "sign", "--bundle", bundle, "--sigs-dir", sigs, "--key", key,
                               "--out", out, "--only-unsigned")
        self.assertEqual(report["receipt_ids"], [rid])
        self.assertEqual((sigs / name).read_text(encoding="utf-8"), sig)
        signed = json.loads(out.read_bytes())
        self.assertEqual(signed[:3], carriers[:3])
        for carrier in signed[3:]:
            self.assertNotEqual(carrier["signature_path"], name)
            self.assertTrue((sigs / carrier["signature_path"]).is_file())

    def test_sign_runs_two_live_workers_at_once(self):
        key = self.key()
        body = json.loads((VECTORS / "receipts/valid_ed25519.json").read_bytes())["body"]
        bundle = self.work / "receipts.json"
        bundle.write_bytes(jcs_bytes([{"body": body | {"assumptions": [str(i)]}} for i in range(4)]))
        barrier = Barrier(2, timeout=5)
        lock = Lock()
        run = subprocess.run
        active = peak = 0

        def observe_signing(*args, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                barrier.wait()
                return run(*args, **kwargs)
            finally:
                with lock:
                    active -= 1

        with patch("subprocess.run", side_effect=observe_signing), patch("builtins.print"):
            code = main(["sign", "--bundle", str(bundle), "--sigs-dir", str(self.work / "sigs"),
                         "--key", str(key), "--max-workers", "2"])
        self.assertEqual(code, 0)
        self.assertEqual(peak, 2)

    def test_drift_evidence_import_preserves_envelope_and_quarantines_invalid_line(self):
        body = json.loads((VECTORS / "receipts/valid_ed25519.json").read_bytes())["body"]
        source, bundle, ledger = (self.work / name for name in ("evidence.jsonl", "receipts.json", "ledger.jsonl"))
        source.write_bytes(jcs_bytes(body) + b"\n")
        opts = ("ingest", "drift-evidence", source)
        result = self.cli_json(1, *opts)
        self.assertEqual(result["classification"], "advisory")
        receipt, = result["receipts"]
        self.assertEqual(receipt["body"], body)
        self.assertEqual(receipt["id"], evidence_id(body))
        self.assertEqual(result, self.cli_json(0, *opts, "--allow-advisory", "--append-bundle", bundle,
                                              "--append-ledger", ledger))
        self.assertEqual(json.loads(bundle.read_bytes()), [receipt])
        self.assertEqual(Ledger.load(ledger).entries, (receipt | {"kind": "receipt"},))
        self.assertIn("adapter_disabled", self.cli_json(3, *opts, "--disable-adapter", "drift")["error"])
        source.write_bytes(source.read_bytes() + b"{}\n")
        output = self.work / "quarantine.json"
        result = self.cli_json(2, *opts, "--allow-advisory", "--out", output)
        self.assertEqual(result["classification"], "quarantined")
        self.assertIn("line 2", result["reasons"][0])
        self.assertEqual(json.loads(output.read_bytes()), [])

    def test_doctor_self_test_and_worker_validation(self):
        doctor = self.cli_json(0, "doctor")
        self.assertIs(doctor["sshsig_self_test"], True)
        self.assertIs(doctor["platform_supported"], True)
        self.assertIsNone(self.cli_json(1, "doctor", env={"PATH": str(self.work)})["sshsig_self_test"])
        broken = self.work / "ssh-keygen"
        shutil.copyfile(shutil.which("false"), broken)
        broken.chmod(0o700)
        self.assertIs(self.cli_json(1, "doctor", env={"PATH": str(self.work)})["sshsig_self_test"], False)
        for command in ("evaluate", "replay", "handoff", "review", "sign"):
            with self.subTest(command=command):
                flags = ("--key", self.work / "missing") if command == "sign" else ()
                self.assertIn("--max-workers", self.cli_json(3, command, "--max-workers", 0, *flags)["error"])

        from assertide.cli import _doctor

        with patch.object(os, "supports_dir_fd", set()):
            state, unsupported = _doctor(0.0)
        self.assertEqual(state, "advisory")
        self.assertEqual(unsupported["status"], "advisory")
        self.assertIs(unsupported["platform_supported"], False)

    def test_pin_rejects_invalid_consumer_policy_schema(self):
        case = self.work / "bad-pin-case"
        self.cli_json(0, "init", "--out", case, "--subject", "app", "--snapshot", "git:sha1:" + "a" * 40,
                      "--domain", "d", "--environment", "ci", "--as-of", "2026-12-10T12:00:00Z",
                      "--issuer", "ci", "--origin", "o", "--runner-attested")
        before_trust = (case / "trust_policy.json").read_bytes()
        (case / "policy.json").write_text("{}\n", encoding="utf-8")
        err = self.cli_json(3, "pin", "--case", case, "--confirm")
        self.assertIn("policy", err["error"].lower())
        self.assertEqual((case / "trust_policy.json").read_bytes(), before_trust)
