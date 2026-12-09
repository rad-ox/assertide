"""Standalone Slice 1 checks (roadmap §§3–4); no production keys or adapters."""

import ast
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from time import perf_counter_ns
import unittest

from assertide import (
    JCSError, Ledger, ReverseIndex, evaluate_claim, evidence_id, jcs_dumps,
    load_strict_json, load_trust_policy, replay_from_ledger, signing_payload,
    validate_envelope, verify_receipt,
)


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/assertide"
VECTORS = ROOT / "evals/vectors"
SSHSIG = VECTORS / "sshsig_vectors"
STATIC_ARTIFACTS = SSHSIG / "artifacts"
STATIC_TRUST = SSHSIG / "trust_policy.json"
OBSERVED = "2031-02-03T10:00:00Z"
NOW = "2031-02-03T10:15:00Z"
AFTER = "2031-02-03T10:15:01Z"
BEFORE = "2031-02-03T10:14:59Z"
SNAPSHOT = "git:sha1:" + "1" * 40
OLD = "git:sha1:" + "2" * 40
RUN, CHANGE = "ci.test_run@1", "evidence.change@1"
GATE, COUNTER = "drift.gate@1", "countergreen.replay@1"
PRIMARY, SECONDARY = "ci-primary", "ci-secondary"
ORIGINS = {PRIMARY: "origin-ci-primary", SECONDARY: "origin-ci-secondary"}
OBLIGATION = "synthetic-suite"
PASS = dict(obligation=OBLIGATION, exit_code=0, collected=3, passed=3, failed=0, outcome="pass")
FAIL = PASS | dict(exit_code=1, passed=2, failed=1, outcome="fail")
EMPTY = PASS | dict(collected=0, passed=0, outcome="empty")
DECISION = "dec-enable-rollout"


def read_json(path):
    return json.loads(path.read_bytes())


def fixture_bytes(value):
    # This independent encoder is for fixture JSON with ASCII keys and small
    # integers only, where sorted compact JSON is also JCS.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def fixture_id(body):
    return digest(b"evidence/1\x00" + fixture_bytes(body))


def claim_for(subject, **changes):
    return dict(claim_id="claim:synthetic-suite", predicate="tests_passed",
                subject=subject, as_of=NOW) | changes


def consumer_policy(*, minimum=1, obligation=OBLIGATION):
    return dict(policy_id="slice1:protected-policy", predicate="tests_passed",
                required_obligations=[obligation], min_independent_origins=minimum,
                allow_scope_inclusion=True, required_status="established")


def static_carrier(name="valid_ed25519"):
    return read_json(SSHSIG / "receipts" / (name + ".json"))


def cli_env(**overrides):
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME", "NO_COLOR"):
        env.pop(key, None)
    return env | {"PYTHONDONTWRITEBYTECODE": "1", **overrides}


def run_cli(*args, env=None, cwd=ROOT, tty=False):
    argv = [str(CLI), *map(str, args)]
    if not tty:
        return subprocess.run(argv, cwd=cwd, env=env or cli_env(),
                              capture_output=True, timeout=10, check=False)
    master, slave = pty.openpty()
    try:
        process = subprocess.run(argv, cwd=cwd, env=env or cli_env(),
                                 stdout=slave, stderr=subprocess.PIPE, timeout=10, check=False)
    finally:
        os.close(slave)
        try:
            chunks = []
            while True:
                try:
                    chunk = os.read(master, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:  # Linux signals PTY EOF with EIO.
                        raise
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(master)
    return subprocess.CompletedProcess(argv, process.returncode, b"".join(chunks), process.stderr)


class CliAssertions(unittest.TestCase):
    def cli(self, exit_code, *args, **kwargs):
        run = run_cli(*args, **kwargs)
        self.assertEqual(run.returncode, exit_code, (run.args, run.stdout, run.stderr))
        return run

    def cli_json(self, exit_code, *args, **kwargs):
        run = self.cli(exit_code, *args, "--json", **kwargs)
        self.assertEqual(run.stderr, b"")
        return json.loads(run.stdout)


class PackageConformance(unittest.TestCase):
    def test_ast_stdlib_and_standalone(self):
        pkg_root = ROOT / "assertide"
        paths = sorted(pkg_root.rglob("*.py"))
        self.assertTrue({"jcs", "envelope", "graph", "trust", "cli", "__main__", "__init__"}
                        <= {path.stem for path in pkg_root.glob("*.py")})
        local = {"assertide"}
        for path in paths:
            rel = path.relative_to(pkg_root).with_suffix("")
            parts = rel.parts[:-1] if rel.name == "__init__" else rel.parts
            if parts:
                local.add("assertide." + ".".join(parts))
        sibling_or_exec = re.compile(
            r"(?:\.\.[/\\](?:[Dd][Rr][Ii][Ff][Tt]|[Cc][Oo][Uu][Nn][Tt][Ee][Rr][Gg][Rr][Ee][Ee][Nn])|(?:^|[/\\])cg_verify\.py(?:\s|$)|^(?:drift|cg)\s+(?:gate|verify)\b)"
        )
        for path in paths:
            rel_name = path.relative_to(ROOT).as_posix()
            pkg_parts = path.relative_to(pkg_root).parent.parts
            with self.subTest(path=rel_name):
                source = path.read_text(encoding="utf-8")
                self.assertNotRegex(source, r"(?i)\.drift[/\\]")
                tree = ast.parse(source, filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        modules = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        self.assertLessEqual(node.level, len(pkg_parts) + 1)
                        if node.level:
                            base = ("assertide", *pkg_parts)[: len(pkg_parts) + 2 - node.level]
                            base_mod = ".".join(base)
                            modules = ([f"{base_mod}.{node.module}"] if node.module else
                                       [f"{base_mod}.{alias.name}" if f"{base_mod}.{alias.name}" in local else base_mod
                                        for alias in node.names])
                        else:
                            modules = [node.module] if node.module else [alias.name for alias in node.names]
                    else:
                        modules = []
                    for module in modules:
                        self.assertTrue(module in local or module.split(".")[0] in sys.stdlib_module_names,
                                        f"{rel_name}:{node.lineno}: {module}")
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        self.assertNotRegex(node.value, sibling_or_exec)
                    if isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] in {
                        "__import__", "import_module",
                    }:
                        self.assertEqual((path.stem, [ast.unparse(arg) for arg in node.args]),
                                         ("__init__", ["module_name", "__name__"]))
                        exports = next(stmt.value for stmt in tree.body if isinstance(stmt, ast.Assign)
                                       and any(isinstance(t, ast.Name) and t.id == "_EXPORTS"
                                               for t in stmt.targets))
                        for target in ast.literal_eval(exports).values():
                            self.assertIn("assertide" + target, local)

    def test_repository_has_no_private_key_markers(self):
        marker = re.compile(rb"BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE" rb" KEY")
        checked = set()
        hits = []

        def fail_walk(error):
            raise error

        for directory, subdirs, names in os.walk(ROOT, onerror=fail_walk):
            # Scan working files, not VCS metadata or external symlink targets.
            subdirs[:] = [name for name in subdirs if name != ".git"]
            for name in subdirs + names:
                path = Path(directory) / name
                if path.is_file() and not path.is_symlink():
                    relative = path.relative_to(ROOT)
                    checked.add(relative.parts[0])
                    if marker.search(path.read_bytes()):
                        hits.append(str(relative))
                elif path.is_symlink() and path.parts[len(ROOT.parts)] in {"evals", "examples", "tests"}:
                    self.fail(f"unscanned symlink in key-search scope: {path.relative_to(ROOT)}")
        self.assertTrue({"evals", "examples", "tests"} <= checked)
        self.assertEqual(hits, [], "Private-key markers found; file contents withheld")


class CanonicalizationConformance(unittest.TestCase):
    def test_positive_rfc8785_bytes_and_evidence_id(self):
        rows = read_json(VECTORS / "rfc8785_vectors.json")["positive"]
        self.assertEqual(len({row["name"] for row in rows}), 17)
        self.assertEqual(sum("evidence_id" in row for row in rows), 2)
        for row in rows:
            with self.subTest(vector=row["name"]):
                value = load_strict_json(row["raw"].encode("utf-8"))
                expected = row["canonical"].encode("utf-8")
                self.assertEqual(jcs_dumps(value).encode("utf-8"), expected)
                self.assertEqual(jcs_dumps(load_strict_json(expected)).encode("utf-8"), expected)
                if "evidence_id" in row:
                    self.assertEqual(evidence_id(value), row["evidence_id"])
                    self.assertEqual(signing_payload(row["evidence_id"]),
                                     ("evidence/1:" + row["evidence_id"]).encode("ascii"))

    def test_negative_parse_and_envelope_vectors(self):
        rows = read_json(VECTORS / "rfc8785_vectors.json")["negative"]
        self.assertEqual(len({row["name"] for row in rows}), 11)
        base = static_carrier()["body"]
        self.assertTrue(validate_envelope(base).valid_envelope)
        for row in rows:
            with self.subTest(vector=row["name"]):
                if row["stage"] == "parse":
                    with self.assertRaisesRegex(JCSError, row["error"]):
                        load_strict_json(row["raw"])
                else:
                    self.assertEqual(row["stage"], "envelope")
                    patch = row["replace"]
                    result = validate_envelope(base | patch)
                    self.assertFalse(result.valid_envelope)
                    self.assertEqual(result.error_codes, (row["error"],))
                    # Check the minimal repaired fixture, not just rejection.
                    repaired = {**patch}
                    for field in ("origins", "deps", "native"):
                        if field in repaired:
                            repaired[field] = list(reversed(repaired[field]))
                    if "valid_until" in repaired:
                        repaired["valid_until"] = NOW
                    self.assertTrue(validate_envelope(base | repaired).valid_envelope)


class SSHSIGConformance(CliAssertions):
    @classmethod
    def setUpClass(cls):
        cls.ssh = shutil.which("ssh-keygen")
        if not cls.ssh:
            raise RuntimeError("The SSHSIG conformance suite requires OpenSSH ssh-keygen")
        cls.trust = load_trust_policy(STATIC_TRUST)
        vectors = read_json(SSHSIG / "manifest.json")["vectors"]
        cls.rows = {row["name"]: row for row in vectors}
        if len(cls.rows) != len(vectors):
            raise ValueError("Duplicate SSHSIG vector name")

    def verify_api(self, carrier, signature, principal, *, trust=None, ssh=True, artifacts=STATIC_ARTIFACTS):
        return verify_receipt(carrier["body"], self.trust if trust is None else trust, declared_id=carrier["id"],
                              signature=signature, principal=principal, artifact_paths=carrier["artifact_paths"],
                              artifacts_dir=artifacts, ssh_keygen_path=self.ssh if ssh else None)

    def verify_cli(self, row, code, *, trust=STATIC_TRUST, env=None):
        flags = ["--sig", SSHSIG / row["signature"]] if row["signature"] else []
        return self.cli_json(code, "verify-receipt", SSHSIG / row["receipt"], "--trust", trust,
                             "--artifacts-dir", STATIC_ARTIFACTS, "--principal", row["principal"],
                             *flags, env=env)

    def test_nine_vectors_api_cli_and_zero_false_seals(self):
        positives = {"valid_ed25519", "valid_ecdsa"}
        self.assertEqual(self.rows.keys(), positives | {
            "wrong_namespace", "wrong_principal", "revoked_key", "tampered_body",
            "unsigned_advisory", "unknown_profile_advisory", "untrusted_issuer",
        })
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            ledger = Path(directory) / "advisory.jsonl"
            policy = fixture_bytes(consumer_policy())
            pinned = Path(directory) / "trust_policy.json"
            pinned.write_bytes(fixture_bytes(read_json(STATIC_TRUST) | {"pinned_policy_digest": digest(policy)}))
            pinned_trust = load_trust_policy(pinned)
            for name, row in self.rows.items():
                with self.subTest(vector=name):
                    carrier = read_json(SSHSIG / row["receipt"])
                    signature = (SSHSIG / row["signature"]).read_bytes() if row["signature"] else None
                    classification, reason = row["classification"], row["reason"]
                    self.assertEqual(classification == "admissible", name in positives)
                    check = self.verify_api(carrier, signature, row["principal"])
                    self.assertTrue(check.envelope.valid_envelope)
                    self.assertEqual(check.envelope.known_profile, name != "unknown_profile_advisory")
                    self.assertEqual(check.receipt_id, carrier["id"])
                    self.assertEqual((check.classification, check.reasons, check.matched_key_id),
                                     (classification, (reason,), row["matched_key_id"]))
                    self.assertIs(check.admissible_positive, name in positives)
                    code = {"admissible": 0, "advisory": 1, "quarantined": 2}[classification]
                    report = self.verify_cli(row, code)
                    self.assertEqual((report["classification"], report["reasons"], report["matched_key_id"]),
                                     (classification, [reason], row["matched_key_id"]))
                    self.assertEqual((report["valid_envelope"], report["receipt_id"], report["action_authority"]),
                                     (True, carrier["id"], "none"))

                    # Ingress classification alone is not the seal oracle.
                    entry = carrier | {"signature": signature, "principal": row["principal"]}
                    claim = fixture_bytes(claim_for(carrier["body"]["subject"]))
                    if name in positives:
                        unpinned = evaluate_claim(claim, [entry], policy, self.trust,
                                                  artifacts_dir=STATIC_ARTIFACTS, ssh_keygen_path=self.ssh)
                        self.assertEqual((unpinned["decision"], unpinned["supports"]), ("defer", []))
                        self.assertIn("unpinned_policy", unpinned["reasons"])
                    scoped = evaluate_claim(claim, [entry], policy, pinned_trust,
                                            artifacts_dir=STATIC_ARTIFACTS, ssh_keygen_path=self.ssh)
                    self.assertEqual(scoped["decision"], "allow" if name in positives else "defer")
                    self.assertEqual(scoped["supports"], [carrier["id"]] if name in positives else [])
                    self.assertEqual(scoped["action_authority"], "none")
                    if name == "unknown_profile_advisory":
                        Ledger.append(ledger, carrier | {"kind": "receipt"})
                        self.assertEqual(Ledger.load(ledger).entries[0]["body"], carrier["body"])
                        replay = replay_from_ledger(ledger, claim, policy, self.trust, artifacts_dir=STATIC_ARTIFACTS)
                        self.assertEqual((replay["decision"], replay["advisory"], replay["supports"]),
                                         ("defer", [carrier["id"]], []))

    def test_denial_vectors_are_genuine_signatures(self):
        primary = read_json(STATIC_TRUST)["issuers"][PRIMARY]
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            signers = Path(directory) / "signers"
            principal = primary["principals"][0]
            signers.write_text(f'{principal} {primary["public_keys"][0]["key"]}\n', encoding="ascii")
            for name, namespace in [("wrong_namespace", "wrong/1"), ("untrusted_issuer", "evidence/1")]:
                with self.subTest(vector=name):
                    row = self.rows[name]
                    rid = read_json(SSHSIG / row["receipt"])["id"]
                    native = subprocess.run(
                        [self.ssh, "-Y", "verify", "-f", str(signers), "-I", principal,
                         "-n", namespace, "-s", str(SSHSIG / row["signature"])],
                        input=("evidence/1:" + rid).encode("ascii"), capture_output=True, timeout=10,
                    )
                    self.assertEqual(native.returncode, 0, native.stderr)

    def test_disallowed_algorithm_and_missing_verifier_fail_closed(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            scratch = Path(directory)
            policy_path = scratch / "trust.json"
            policy_path.write_bytes(fixture_bytes(read_json(STATIC_TRUST) | {"allowed_algorithms": ["ssh-ed25519"]}))
            # The shebang can still find Python, but the verifier is genuinely absent.
            (scratch / "python3").symlink_to(sys.executable)
            for name, reason, trust_path, ssh, env in [
                ("valid_ecdsa", "no_allowed_key", policy_path, True, None),
                ("valid_ed25519", "verifier_unavailable", STATIC_TRUST, False, cli_env(PATH=str(scratch))),
            ]:
                with self.subTest(reason=reason):
                    row = self.rows[name]
                    carrier = read_json(SSHSIG / row["receipt"])
                    check = self.verify_api(carrier, (SSHSIG / row["signature"]).read_bytes(), row["principal"],
                                            trust=load_trust_policy(trust_path), ssh=ssh)
                    self.assertTrue(check.envelope.valid_envelope)
                    self.assertEqual((check.classification, check.reasons, check.admissible_positive),
                                     ("quarantined", (reason,), False))
                    report = self.verify_cli(row, 2, trust=trust_path, env=env)
                    self.assertEqual((report["classification"], report["reasons"], report["action_authority"]),
                                     ("quarantined", [reason], "none"))
                    claim, policy, bundle = (scratch / name for name in ("claim.json", "policy.json", "bundle.json"))
                    claim.write_bytes(fixture_bytes(claim_for(carrier["body"]["subject"])))
                    policy.write_bytes(fixture_bytes(consumer_policy()))
                    bundle.write_bytes(fixture_bytes([carrier | {
                        "signature": (SSHSIG / row["signature"]).read_text(encoding="ascii"),
                        "principal": row["principal"],
                    }]))
                    out = self.cli_json(1, "evaluate", "--claim", claim, "--policy", policy, "--trust", trust_path,
                                        "--receipts", bundle, "--artifacts-dir", STATIC_ARTIFACTS, env=env)
                    self.assertEqual((out["decision"], out["supports"], out["action_authority"]),
                                     ("defer", [], "none"))
                    self.assertIn(reason, out["reasons"])

    def test_changed_artifact_and_stale_declared_id_are_detected(self):
        row = self.rows["valid_ed25519"]
        carrier = static_carrier()
        changed = deepcopy(carrier)
        changed["body"]["assumptions"] = ["different data; unchanged declared ID"]
        signature = (SSHSIG / row["signature"]).read_bytes()
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            artifact = root / "suite-pass.json"
            raw = (STATIC_ARTIFACTS / artifact.name).read_bytes()
            artifact.write_bytes(raw + b"\n")
            for entry, artifacts, reason in [
                (changed, STATIC_ARTIFACTS, "receipt_digest_mismatch"),
                (carrier, root, "artifact_digest_mismatch"),
            ]:
                with self.subTest(reason=reason):
                    check = self.verify_api(entry, signature, row["principal"], artifacts=artifacts)
                    self.assertEqual((check.classification, check.reasons, check.admissible_positive),
                                     ("quarantined", (reason,), False))


class SignedScenario(CliAssertions):
    """Protected synthetic trust and genuine signatures, confined to a temporary directory."""

    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required")
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="assertide-test-", dir="/tmp")))
        self.artifacts = self.temp / "artifacts"
        self.artifacts.mkdir()
        self.base = static_carrier()["body"]
        self.claim = claim_for(self.base["subject"])
        self.policy = consumer_policy()
        self.keys = {}
        self.config = dict(schema="assertide.trust/1", trust_root_id="slice1-synthetic",
                           allowed_algorithms=["ssh-ed25519", "ecdsa-sha2-nistp256"],
                           trusted_origins=list(ORIGINS.values()), issuers={})
        bin_path = self.temp / "bin"
        bin_path.mkdir()
        (bin_path / "python3").symlink_to(sys.executable)
        (bin_path / "ssh-keygen").symlink_to(self.ssh)
        ssh = Path(self.ssh).with_name("ssh")
        if ssh.is_file():
            (bin_path / "ssh").symlink_to(ssh)
        self.env = cli_env(PATH=str(bin_path))

    def ssh_cmd(self, *args, payload=None):
        return subprocess.run([self.ssh, *map(str, args)], input=payload, cwd=self.temp,
                              capture_output=True, check=True, timeout=10).stdout

    def key(self, issuer):
        if issuer not in self.keys:
            key_id = f"k-live-{issuer}"
            path = self.temp / key_id
            kind = ["-t", "ed25519"] if issuer == PRIMARY else ["-t", "ecdsa", "-b", "256"]
            self.ssh_cmd("-q", *kind, "-N", "", "-C", "slice1-test", "-f", path)
            algorithm, encoded, *_ = path.with_suffix(".pub").read_text(encoding="ascii").split()
            self.config["issuers"][issuer] = dict(
                principals=[f"{issuer}@assertide.test"],
                allowed_profiles=[RUN, CHANGE, GATE, COUNTER],
                allowed_subjects=[self.base["subject"]["id"]],
                allowed_change_events=["challenge", "revoke"] if issuer == SECONDARY else [],
                public_keys=[dict(key_id=key_id, algorithm=algorithm, key=f"{algorithm} {encoded}")],
            )
            self.keys[issuer] = path
        return self.keys[issuer]

    def signed(self, *, issuer=PRIMARY, profile=RUN, result=None, roles=None, **changes):
        key = self.key(issuer)
        result = PASS if result is None else result
        paths, native = {}, []
        for role in sorted(roles or ["report"]):
            artifact = fixture_bytes(dict(role=role, synthetic=True, observation=result)) + b"\n"
            checksum = digest(artifact)
            name = checksum.removeprefix("sha256:") + ".json"
            (self.artifacts / name).write_bytes(artifact)
            paths[role] = name
            native.append(dict(role=role, media_type="application/json", digest=checksum))
        body = self.base | dict(issuer=issuer, origins=[ORIGINS[issuer]], profile=profile,
                                native=native, result=result) | changes
        rid = fixture_id(body)
        signature = self.ssh_cmd("-Y", "sign", "-f", key, "-n", "evidence/1",
                                 payload=("evidence/1:" + rid).encode("ascii"))
        return dict(kind="receipt", body=body, id=rid, signature=signature.decode("ascii"),
                    principal=f"{issuer}@assertide.test", artifact_paths=paths)

    def event(self, target, verb, *, issuer=SECONDARY, subject=None):
        rel = {"challenge": "contradicts", "revoke": "revokes"}[verb]
        return self.signed(issuer=issuer, profile=CHANGE, result={"event": verb}, roles=["notice"],
                           context=self.base["context"] | {"execution": None},
                           subject=target["body"]["subject"] if subject is None else subject,
                           deps=[{"rel": rel, "ref": target["id"]}])

    def trust_bytes(self, policy, *, revoked=()):
        return fixture_bytes(self.config | {"pinned_policy_digest": digest(policy), "revoked_key_ids": list(revoked)})

    def evaluate(self, *carriers, claim=None, policy=None, as_of=None):
        c = fixture_bytes(self.claim if claim is None else claim)
        p = fixture_bytes(self.policy if policy is None else policy)
        return evaluate_claim(c, list(carriers), p, load_trust_policy(self.trust_bytes(p)), as_of=as_of,
                              artifacts_dir=self.artifacts, ssh_keygen_path=self.ssh)

    def assert_verdict(self, out, decision, status, *, supports=(), reason=None):
        self.assertEqual((out["decision"], out["status"], out["action_authority"]), (decision, status, "none"))
        self.assertEqual(out["supports"], sorted(supports))
        if reason is not None:
            self.assertIn(reason, out["reasons"])

    def cli_inputs(self, carriers):
        self.claim_file = self.temp / "claim.json"
        self.policy_file = self.temp / "policy.json"
        self.trust_file = self.temp / "trust_policy.json"
        self.bundle_file = self.temp / "receipts.json"
        self.ledger = self.temp / "history.jsonl"
        self.claim_file.write_bytes(fixture_bytes(self.claim))
        self.policy_file.write_bytes(fixture_bytes(self.policy))
        self.trust_file.write_bytes(self.trust_bytes(self.policy_file.read_bytes()))
        self.bundle_file.write_bytes(fixture_bytes(carriers))
        flags = ["--claim", self.claim_file, "--policy", self.policy_file,
                 "--trust", self.trust_file, "--artifacts-dir", self.artifacts]
        self.evaluate_args = ["evaluate", *flags, "--receipts", self.bundle_file]
        self.replay_args = ["replay", *flags, "--ledger", self.ledger]

    def history(self, *carriers):
        self.cli_inputs(list(carriers))
        old = self.cli_json(0, *self.evaluate_args, "--ledger", self.ledger, "--append")
        self.assertEqual(old["action_authority"], "none")
        Ledger.append(self.ledger, dict(kind="decision_ref", decision_id=DECISION,
                      verdict_ids=[old["verdict_id"]], decision_policy="external-rollout-policy",
                      mandate_ref=None, recorded_at=NOW))
        return old, self.ledger.read_bytes()

    def cli(self, exit_code, *args, **kwargs):
        return super().cli(exit_code, *args, **({"env": self.env, "cwd": self.temp} | kwargs))


class KernelLaws(SignedScenario):
    def test_missing_failed_empty_and_current_proof(self):
        self.assert_verdict(self.evaluate(), "defer", "unresolved", reason="missing_run_evidence")
        for result, reason in [(FAIL, "test_assertion_failed"), (EMPTY, "zero_tests_collected")]:
            with self.subTest(reason=reason):
                out = self.evaluate(self.signed(result=result))
                self.assert_verdict(out, "deny", "refuted", reason=reason)
        good = self.signed()
        self.assert_verdict(self.evaluate(good), "allow", "established", supports=[good["id"]])

    def test_snapshot_age_and_observation_boundaries(self):
        stale = self.signed(subject=self.base["subject"] | {"snapshot": OLD})
        self.assert_verdict(self.evaluate(stale), "defer", "unresolved", reason="stale_snapshot")
        self.assert_verdict(self.evaluate(stale, claim=self.claim | {"subject": stale["body"]["subject"]}),
                            "allow", "established", supports=[stale["id"]])
        receipt = self.signed(observed_at=BEFORE, valid_until=NOW)
        for instant in [NOW, AFTER]:
            with self.subTest(expired_at=instant):
                out = self.evaluate(receipt, as_of=instant)
                self.assert_verdict(out, "defer", "unresolved", reason="expired_evidence")
                self.assertEqual((out["validity"], out["invalidated_supports"]), ("stale", [receipt["id"]]))
        self.assert_verdict(self.evaluate(receipt, as_of=BEFORE), "allow", "established", supports=[receipt["id"]])
        future = self.signed(observed_at=AFTER)
        self.assert_verdict(self.evaluate(future), "defer", "unresolved", reason="future_evidence")
        self.assert_verdict(self.evaluate(future, as_of=AFTER), "allow", "established", supports=[future["id"]])

    def test_transitive_origin_is_counted_once(self):
        root = self.signed()
        apparent_second = self.signed(issuer=SECONDARY, deps=[dict(rel="derived_from", ref=root["id"])])
        second_generation = self.signed(issuer=SECONDARY,
                                        deps=[dict(rel="derived_from", ref=apparent_second["id"])])
        two_origins = consumer_policy(minimum=2)
        out = self.evaluate(second_generation, apparent_second, root, policy=two_origins)
        self.assertEqual((out["decision"], out["action_authority"]), ("defer", "none"))
        self.assertIn("insufficient_independent_origins", out["reasons"])
        self.assertEqual(out["verdict"]["origins"], [ORIGINS[PRIMARY]])
        independent = self.signed(issuer=SECONDARY)
        self.assert_verdict(self.evaluate(independent, root, policy=two_origins), "allow", "established",
                            supports=[independent["id"], root["id"]])

    def test_direct_and_indirect_claim_cycles(self):
        # Back-edges point to the immutable claim digest. Linking receipts
        # cyclically by *their own* content hashes would require hash fixed points.
        cid = digest(fixture_bytes(self.claim))
        direct = self.signed(deps=[dict(rel="supports", ref=cid)])
        self.assert_verdict(self.evaluate(direct), "defer", "unresolved", reason="circular_support")
        leaf = self.signed(result=PASS | {"obligation": "upstream-only"},
                           deps=[dict(rel="supports", ref=cid)])
        parent = self.signed(result=PASS | {"obligation": "upstream-only"},
                             deps=[dict(rel="derived_from", ref=leaf["id"])])
        indirect = self.signed(deps=[dict(rel="derived_from", ref=parent["id"])])
        self.assert_verdict(self.evaluate(indirect, parent, leaf), "defer", "unresolved", reason="circular_support")
        ancestor = self.signed()
        ordinary = self.signed(deps=[dict(rel="derived_from", ref=ancestor["id"])])
        self.assert_verdict(self.evaluate(ordinary, ancestor), "allow", "established",
                            supports=[ordinary["id"], ancestor["id"]])

    def test_scope_and_action_authority_are_not_escalated(self):
        support = self.signed()
        covered = support["body"]["subject"]
        broader = covered | {"scope": dict(domain="ci", environment="production", quantifier="universal")}
        out = self.evaluate(support, claim=self.claim | {"subject": broader})
        self.assert_verdict(out, "defer", "partial", supports=[support["id"]], reason="scope_escalation")
        self.assertEqual(out["verdict"]["subject"], covered)
        self.assertIn('"environment":"fixture"', out["narrowed_claim"])
        self.assertNotIn("production", out["narrowed_claim"])

        req = "dr2r:synthetic-gate"
        gate = self.signed(profile=GATE, roles=["verdict"], result=dict(
            gate="green", proof="verified", behavior="dr2b:synthetic", assurance="dr2a:synthetic", requirement=req))
        policy = consumer_policy(obligation=req)
        scoped = self.evaluate(gate, policy=policy)
        self.assert_verdict(scoped, "allow", "established", supports=[gate["id"]])
        release = self.evaluate(gate, claim=self.claim | {"requested_authority": "release"}, policy=policy)
        self.assert_verdict(release, "defer", "partial", supports=[gate["id"]], reason="missing_mandate")
        self.assertIn("authority_out_of_scope", release["reasons"])
        self.assertEqual(release["narrowed_claim"], scoped["narrowed_claim"])

    def test_incoming_challenges_authorized_unauthorized_and_foreign(self):
        support = self.signed()
        good = self.event(support, "challenge")
        contested = self.evaluate(support, good)
        self.assert_verdict(contested, "defer", "contested", reason="unresolved_counterevidence")
        self.assertIn(dict(rel="contradicts", ref=good["id"]), contested["verdict"]["deps"])

        unauthorized = self.event(support, "challenge", issuer=PRIMARY)
        rejected = self.evaluate(support, unauthorized)
        self.assert_verdict(rejected, "allow", "established", reason="unauthorized_change_actor",
                            supports=[support["id"]])
        self.assertEqual(rejected["quarantined"], [unauthorized["id"]])
        foreign_subject = self.base["subject"] | {"scope": self.base["subject"]["scope"] | {"domain": "other"}}
        foreign = self.event(support, "challenge", subject=foreign_subject)
        ignored = self.evaluate(support, foreign)
        self.assert_verdict(ignored, "allow", "established", reason="out_of_scope_counterevidence_ignored",
                            supports=[support["id"]])
        self.assertEqual(ignored["quarantined"], [])
        self.assertNotIn(foreign["id"], ignored["references"])

    def test_native_profiles_are_structural_and_non_escalating(self):
        req = "dr2r:synthetic-gate"
        gate = dict(gate="green", proof="verified", behavior="dr2b:synthetic",
                    assurance="dr2a:synthetic", requirement=req)
        for result, decision, status, reason in [
            (gate | {"proof": "bound"}, "defer", "unresolved", "bound_not_verified"),
            (gate, "allow", "established", "requirements_met"),
            (gate | {"gate": "not_green"}, "defer", "unresolved", "gate_not_green"),
            (gate | {"gate": "not_green", "proof": "red"}, "deny", "refuted", "obligation_failed"),
        ]:
            with self.subTest(result=result):
                entry = self.signed(profile=GATE, result=result, roles=["verdict"])
                self.assert_verdict(self.evaluate(entry, policy=consumer_policy(obligation=req)), decision, status,
                                    supports=[entry["id"]] if decision == "allow" else [], reason=reason)
        gap = self.signed(profile=COUNTER, roles=["record", "receipt"], result=dict(
            base=OLD, replay_status="variant_survives", semantic_status="gap_witness", completion_state="completed"))
        self.assert_verdict(self.evaluate(gap), "defer", "unresolved")
        head = self.signed()
        out = self.evaluate(gap, head)
        self.assert_verdict(out, "allow", "established", supports=[head["id"]])
        self.assertEqual(out["receipt_diagnostics"], [])


class EpistemicDrift(SignedScenario):
    def assert_invalidated(self, replay, old, reason, invalidated):
        self.assert_verdict(replay, "defer", "unresolved", reason=reason)
        self.assertEqual(replay["validity"], "stale")
        self.assertTrue(replay["changed"])
        self.assertNotEqual(replay["verdict_id"], old["verdict_id"])
        self.assertEqual(replay["prior_verdict_id"], old["verdict_id"])
        self.assertEqual(replay["invalidated_supports"], sorted(invalidated))
        self.assertEqual(replay["impact"]["affected_verdicts"], [old["verdict_id"]])
        self.assertEqual(replay["decisions_needing_review"], [DECISION])

    def test_incoming_revocation_propagates_through_derived_receipt(self):
        r1 = self.signed(result=PASS | {"obligation": "upstream-run"})
        child = self.signed(issuer=SECONDARY, deps=[dict(rel="derived_from", ref=r1["id"])])
        old, prefix = self.history(r1, child)
        self.assert_verdict(old, "allow", "established", supports=[child["id"]])
        trial = self.cli_json(0, *self.replay_args)
        self.assertEqual(trial["decisions_needing_review"], [])
        self.assertEqual(self.ledger.read_bytes(), prefix)
        revoke = self.event(r1, "revoke")
        Ledger.append(self.ledger, revoke)
        after_event = self.ledger.read_bytes()
        self.assertTrue(after_event.startswith(prefix))
        rv, rc, vv = "receipt:" + r1["id"], "receipt:" + child["id"], "verdict:" + old["verdict_id"]
        impact = self.cli_json(1, "impact", "--ledger", self.ledger, "--changed", rv)
        self.assertEqual(impact["decisions_needing_review"], [DECISION])
        self.assertEqual(impact["affected_verdicts"], [old["verdict_id"]])
        # R1 may have a cached shortcut to V1. This graph still has to reach
        # the material intermediate receipt, which was the sole cited support.
        self.assertEqual(impact["affected_receipts"], sorted([r1["id"], child["id"], revoke["id"]]))
        self.assertIn([rc, vv, "decision:" + DECISION],
                      self.cli_json(1, "impact", "--ledger", self.ledger, "--changed", rc)["paths"])
        replay = self.cli_json(1, *self.replay_args, "--append")
        self.assert_invalidated(replay, old, "revoked_support", [child["id"]])
        self.assertIn(dict(rel="revokes", ref=revoke["id"]), replay["verdict"]["deps"])
        self.assertTrue(self.ledger.read_bytes().startswith(after_event))
        self.assertEqual(Ledger.load(self.ledger).entries[-1]["id"], replay["verdict_id"])

    def test_external_key_revocation_replays_and_requests_review(self):
        r1 = self.signed()
        old, prefix = self.history(r1)
        self.assert_verdict(old, "allow", "established", supports=[r1["id"]])
        key_id = f"k-live-{PRIMARY}"
        self.trust_file.write_bytes(self.trust_bytes(self.policy_file.read_bytes(), revoked=[key_id]))
        key = "input:key:" + key_id
        impact = self.cli_json(1, "impact", "--ledger", self.ledger, "--changed", key)
        self.assertEqual(impact["affected_receipts"], [r1["id"]])
        self.assertEqual(impact["affected_verdicts"], [old["verdict_id"]])
        self.assertEqual(impact["decisions_needing_review"], [DECISION])
        replay = self.cli_json(1, *self.replay_args)
        self.assert_invalidated(replay, old, "revoked_key", [r1["id"]])
        self.assertIn(key, replay["impact"]["changed"])
        self.assertEqual(self.ledger.read_bytes(), prefix)

    def test_external_key_impact_witness_includes_receipt(self):
        r1 = self.signed()
        old, _ = self.history(r1)
        node = "input:key:" + f"k-live-{PRIMARY}"
        impact = self.cli_json(1, "impact", "--ledger", self.ledger, "--changed", node)
        self.assertIn([node, "receipt:" + r1["id"], "verdict:" + old["verdict_id"], "decision:" + DECISION],
                      impact["paths"])

    def test_alternative_support_rescues_claim_without_rewriting_history(self):
        r1 = self.signed()
        r2 = self.signed(issuer=SECONDARY)
        old, prefix = self.history(r1, r2)
        self.assert_verdict(old, "allow", "established", supports=[r1["id"], r2["id"]])
        self.assertEqual(old["verdict"]["origins"], sorted(ORIGINS.values()))
        revoke = self.event(r1, "revoke")
        Ledger.append(self.ledger, revoke)
        replay = self.cli_json(0, *self.replay_args, "--append")
        self.assert_verdict(replay, "allow", "established", supports=[r2["id"]],
                            reason="rescued_by_alternative_support")
        self.assertTrue(replay["rescued"])
        self.assertEqual(replay["invalidated_supports"], [r1["id"]])
        self.assertEqual(replay["verdict"]["origins"], [ORIGINS[SECONDARY]])
        self.assertEqual(replay["prior_verdict_id"], old["verdict_id"])
        self.assertEqual(replay["decisions_needing_review"], [])
        self.assertTrue(self.ledger.read_bytes().startswith(prefix))
        entries = Ledger.load(self.ledger).entries
        self.assertEqual(entries[-1]["id"], replay["verdict_id"])
        self.assertTrue(any(entry.get("decision_id") == DECISION and entry["verdict_ids"] == [old["verdict_id"]]
                            for entry in entries))


class CLIConformance(SignedScenario):
    def test_doctor_and_deterministic_evaluate_and_replay(self):
        doctor = self.cli_json(0, "doctor")
        self.assertEqual((doctor["status"], doctor["python"]), ("ok", sys.version.split()[0]))
        self.assertEqual(Path(doctor["ssh_keygen"]).resolve(), Path(self.ssh).resolve())
        r1, r2 = self.signed(), self.signed(issuer=SECONDARY)
        self.policy = consumer_policy(minimum=2)
        old, prefix = self.history(r2, r1)
        expected = sorted([r1["id"], r2["id"]])
        self.assert_verdict(old, "allow", "established", supports=expected)
        for args in [self.evaluate_args, self.replay_args]:
            with self.subTest(command=args[0]):
                runs = [self.cli(0, *args, "--json", env=self.env | {"PYTHONHASHSEED": str(seed)})
                        for seed in (1, 2, 3)]
                self.assertEqual([run.stderr for run in runs], [b""] * 3)
                self.assertEqual([run.stdout for run in runs], [runs[0].stdout] * 3)
                out = json.loads(runs[0].stdout)
                self.assert_verdict(out, "allow", "established", supports=expected)
                self.assertEqual(out["verdict_id"], old["verdict_id"])
        self.assertEqual(self.ledger.read_bytes(), prefix)

    def test_plain_and_tty_summaries_and_exit_codes(self):
        support, failure = self.signed(), self.signed(result=FAIL)
        self.cli_inputs([support])
        for code, label, entries in [(0, "ALLOW", [support]), (1, "DEFER", []), (2, "DENY", [failure])]:
            with self.subTest(decision=label):
                self.bundle_file.write_bytes(fixture_bytes(entries))
                for tty in (False, True):
                    run = self.cli(code, *self.evaluate_args, tty=tty)
                    self.assertEqual(run.stderr, b"")
                    if not tty:
                        self.assertNotIn(b"\x1b", run.stdout)
                    clean = re.sub(rb"\x1b\[[0-9;]*m", b"", run.stdout).decode("utf-8")
                    lines = clean.splitlines()
                    self.assertTrue(lines[0].startswith(label + "  "), clean)
                    self.assertIn("action_authority: none", lines)
                    self.assertRegex(lines[-1], r"^Next: \S")
        self.bundle_file.write_bytes(fixture_bytes([support]))
        for missing in (self.trust_file, self.policy_file):
            with self.subTest(missing=missing.name):
                args = [self.temp / "absent.json" if arg == missing else arg for arg in self.evaluate_args]
                out = self.cli_json(3, *args)
                self.assertIn("absent.json", out["error"])
                self.assertNotIn("decision", out)


class PerformanceSanity(unittest.TestCase):
    def test_local_latency_and_thousand_node_impact_budget(self):
        def measure(callback):
            samples = []
            for _ in range(7):
                before = perf_counter_ns()
                result = callback()
                samples.append((perf_counter_ns() - before) / 1_000_000)
            return result, statistics.median(samples), max(samples)

        carrier = static_carrier()
        bodies = [carrier["body"] | {"assumptions": [f"receipt {i}"]} for i in range(100)]
        ids, jcs_ms, _ = measure(lambda: [(jcs_dumps(body), evidence_id(body)) for body in bodies])
        self.assertEqual(len({rid for _, rid in ids}), 100)
        self.assertEqual(ids[-1][1], fixture_id(bodies[-1]))

        p = fixture_bytes(consumer_policy())
        c = fixture_bytes(claim_for(carrier["body"]["subject"]))
        config = read_json(STATIC_TRUST)
        config["pinned_policy_digest"] = digest(p)
        config["issuers"][PRIMARY]["runner_attested_profiles"] = [RUN]
        trust = load_trust_policy(fixture_bytes(config))
        attested = carrier | {"runner_attested": True}
        ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh)
        out, eval_ms, _ = measure(lambda: evaluate_claim(
            c, [attested], p, trust, artifacts_dir=STATIC_ARTIFACTS,
            allow_runner_attested=True, ssh_keygen_path=ssh))
        self.assertEqual((out["decision"], out["supports"]), ("allow", [carrier["id"]]))

        # Exactly 1,000 indexed vertices: 995 chained receipts, one verdict,
        # one decision, and three shared inputs (snapshot, policy, trust root).
        chain = [digest(f"node {i}".encode()) for i in range(995)]
        entries = [dict(kind="receipt", id=rid, body=dict(
            subject={"snapshot": SNAPSHOT}, context={"execution": None, "policy": digest(p)}, native=[],
            deps=[dict(rel="derived_from", ref=chain[i - 1])] if i else []))
            for i, rid in enumerate(chain)]
        verdict = digest(b"performance verdict")
        entries.extend([dict(kind="verdict", id=verdict, policy_digest=digest(p), trust_root_id=trust.trust_root_id,
                             key_ids=[], verdict={"deps": [dict(rel="supports", ref=chain[-1])]}, input_refs=[]),
                        dict(kind="decision_ref", decision_id=DECISION, verdict_ids=[verdict])])
        index = ReverseIndex(entries)
        trigger = ["receipt:" + chain[0]]
        impact, impact_ms, impact_max = measure(lambda: index.impact(trigger))
        self.assertEqual(impact.affected_receipts, sorted(chain))
        self.assertEqual(impact.affected_verdicts, [verdict])
        self.assertEqual(impact.decisions_needing_review, [DECISION])
        self.assertIn([*("receipt:" + rid for rid in chain), "verdict:" + verdict, "decision:" + DECISION],
                      impact.paths)

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            signers = Path(directory) / "allowed_signers"
            pub = config["issuers"][PRIMARY]["public_keys"][0]["key"]
            principal = config["issuers"][PRIMARY]["principals"][0]
            signers.write_text(f'{principal} namespaces="evidence/1" {pub}\n', encoding="ascii")
            argv = [ssh, "-Y", "verify", "-f", str(signers), "-I", principal, "-n", "evidence/1",
                    "-s", str(SSHSIG / "signatures/valid_ed25519.sig")]
            _, ssh_ms, _ = measure(lambda: subprocess.run(
                argv, input=("evidence/1:" + carrier["id"]).encode("ascii"), capture_output=True,
                check=True, timeout=10))
        _, cli_ms, _ = measure(lambda: subprocess.run(
            [str(CLI), "doctor", "--json"], cwd=ROOT, env=cli_env(), capture_output=True,
            check=True, timeout=10))
        print(f"Slice 1 timings (ms; median of 7): JCS + ID ×100={jcs_ms:.3f}; "
              f"runner-attested evaluate={eval_ms:.3f}; impact(1000)={impact_ms:.3f} "
              f"(max {impact_max:.3f}); ssh-keygen verify={ssh_ms:.3f}; CLI doctor={cli_ms:.3f}", flush=True)
        self.assertLess(impact_max, 50.0, "1,000-node impact propagation exceeded 50 ms")
