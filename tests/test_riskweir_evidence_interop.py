"""Riskweir carrier validation, scope pins and live Enterprise interoperability."""

import json
import math
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from assertide.adapters.riskweir import ingest_riskweir_evidence
from assertide.envelope import quantifier_covers, validate_envelope
from assertide.epistemic import check_verdict_certificate
from assertide.graph import admit_dossier, judge_dossier
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes
from assertide.riskweir import MEDIA_TYPES, PREDICATE, PROFILE, sequential_obligation
from assertide.trust import find_ssh_keygen, load_trust_policy


ROOT = Path(__file__).resolve().parents[1]
RISKWEIR = ROOT.parent / "riskweir"
ENTERPRISE = RISKWEIR / "riskweir_enterprise" / "evidence.py"
NOW = "2026-12-11T12:00:00Z"
ISSUER = "riskweir-ci"
ORIGIN = "runner:riskweir"
SKIP_SSH = unittest.skipUnless(find_ssh_keygen(), "OpenSSH ssh-keygen not installed")


class RiskweirEvidenceInteropTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT, prefix=".riskweir-interop-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.env = os.environ | {name: str(self.root) for name in ("TMPDIR", "TMP", "TEMP")}
        self.key = self.root / "key"

    def run_cli(self, command, *args, exit=0):
        result = subprocess.run([sys.executable, "-B", str(command), *map(str, args)], cwd=self.root,
                                env=self.env, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, exit, (args, result.stderr, result.stdout))
        return result.stdout

    def fixture(self, verdict="soglia_superata", *, replayed=True, anchored=True, prompt="pinned"):
        policy = dict(schema_version="riskweir.policy/1", family_id="release-26", family_registry_ref="registry/26",
                      alpha=0.05, null_threshold=0.5, lineage_pin=dict(prompt=prompt),
                      e_process_rule=dict(rule_id="bernoulli_lr_v1", alternative_q=0.1))
        native_policy = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        policy_digest = sha256_bytes(native_policy)
        head = sha256_bytes(b"a fixed ledger head")
        crossing = verdict == "soglia_superata"
        step = 9 if crossing else None
        rule = dict(policy["e_process_rule"], alpha=0.05, null_threshold=0.5, threshold_e=20,
                    log_threshold=math.log(20))
        result = dict(verdict=verdict, positive_support=crossing and anchored, family_id=policy["family_id"],
                      rule=rule, admissible_trials=10, first_crossing_step=step, native_replayed=replayed,
                      checkpoint_verified=anchored, ledger_head_anchored=anchored,
                      owner_decision=None, action_authority="none")
        native_verdict = dict(
            schema_version="riskweir.verdict/1", disposition="ephemeral", verdict=verdict,
            family_id=policy["family_id"], family_registry_ref=policy["family_registry_ref"],
            policy_digest=policy_digest, rule=rule, owner_decision=None, action_authority="none",
            stopping=dict(first_crossing_step=step), limitations=["Native replay assumptions still apply."],
            ledger=dict(head_sequence=10, head_hash=head, chain_valid=True, admissible_trials=10),
            checkpoint=dict(provided=anchored, verified=True if anchored else None,
                            anchored_sequence=10 if anchored else None, anchored_hash=head if anchored else None),
        )
        data = {"policy": native_policy + b"\n", "verdict": jcs_bytes(native_verdict)}
        if replayed:
            data["ledger"] = jcs_bytes({"sequence": 10, "entry_hash": head}) + b"\n"
        if anchored:
            data["checkpoint"] = jcs_bytes(dict(schema_version="riskweir.checkpoint/1", family_id=policy["family_id"],
                                                 policy_digest=policy_digest, sequence=10, entry_hash=head))
        body = dict(
            schema="evidence/1", profile=PROFILE, issuer=ISSUER, observed_at=NOW, valid_until=None,
            subject=dict(id="new-model", snapshot=head,
                         scope=dict(domain="sequential-eval", environment="ci", quantifier="statistical")),
            context=dict(policy=policy_digest, execution=sha256_bytes(data["ledger"]) if replayed else None),
            origins=[ORIGIN], deps=[],
            native=[dict(role=role, media_type=MEDIA_TYPES[role], digest=sha256_bytes(raw))
                    for role, raw in sorted(data.items())],
            result=result, assumptions=["Pinned sampling protocol."], limitations=native_verdict["limitations"],
        )
        return body, data

    def write_carrier(self, body, data, *, tag="fixture"):
        source = self.root / f"{tag}.receipt"
        identifier = evidence_id(body)
        source.write_bytes(jcs_bytes(dict(id=identifier, body=body)))
        bindings = {}
        for role, raw in data.items():
            path = self.root / f"{tag}-{role}.json"
            path.write_bytes(raw)
            bindings[role] = path
        return source, bindings

    def generate_key(self):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, timeout=30)

    def judge(self, carriers, body, *, obligation=None, subject=None, predicate=PREDICATE, artifacts=None):
        policy = dict(policy_id="p", predicate=predicate,
                      required_obligations=[obligation or sequential_obligation(body)],
                      min_independent_origins=1, allow_scope_inclusion=True, required_status="established")
        policy_bytes = jcs_bytes(policy)
        pubkey = self.key.with_suffix(".pub")
        trust = load_trust_policy(jcs_bytes(dict(
            schema="assertide.trust/1", trust_root_id="test", allowed_algorithms=["ssh-ed25519"],
            trusted_origins=[ORIGIN], pinned_policy_digest=sha256_bytes(policy_bytes),
            issuers={ISSUER: dict(
                principals=["audit"], allowed_profiles=[PROFILE], runner_attested_profiles=[PROFILE],
                public_keys=[dict(key_id="audit", algorithm="ssh-ed25519", key=pubkey.read_text().strip())]
                if pubkey.exists() else [],
            )},
        )))
        claim = dict(claim_id="claim", as_of=NOW, subject=subject or body["subject"], predicate=predicate)
        original_dir = tempfile.tempdir
        tempfile.tempdir = str(self.root)
        try:
            dossier = admit_dossier(carriers, trust, artifacts_dir=artifacts or self.root,
                                    allow_runner_attested=True, ssh_keygen_path=find_ssh_keygen())
            verdict = judge_dossier(dossier, jcs_bytes(claim), policy_bytes, trust)
        finally:
            tempfile.tempdir = original_dir
        if verdict["decision"] == "allow":
            self.assertEqual(check_verdict_certificate(verdict, dossier.bodies, policy, trust, NOW), (True, []))
        return verdict

    def sign(self, body, bindings, *, tag="signed"):
        source, files = self.write_carrier(body, bindings, tag=tag)
        signature = self.root / f"{tag}.sig"
        signature.write_bytes(subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", "evidence/1"],
            input=f"evidence/1:{evidence_id(body)}".encode(), capture_output=True, check=True, timeout=30,
        ).stdout)
        imported = ingest_riskweir_evidence(source, signature=signature, principal="audit", **files)
        self.assertEqual(imported["classification"], "advisory", imported)
        return imported["receipts"][0]

    def test_unsigned_carrier_is_advisory_even_in_protected_runner(self):
        body, native = self.fixture()
        source, bindings = self.write_carrier(body, native)
        for files in ({}, bindings):
            with self.subTest(bound=bool(files)):
                imported = ingest_riskweir_evidence(source, **files)
                self.assertEqual(imported["classification"], "advisory")
                carrier = imported["receipts"][0] | {"runner_attested": True}
                self.assertEqual(carrier["id"], evidence_id(body))
                self.assertEqual(carrier["body"], body)
                verdict = self.judge([carrier], body)
                self.assertEqual(verdict["decision"], "defer")
                self.assertEqual(verdict["advisory"], [carrier["id"]])
                self.assertEqual(verdict["supports"], [])

    def test_shape_and_binding_errors_do_not_create_carriers(self):
        body, native = self.fixture()
        for changes in ({"positive_support": False}, {"first_crossing_step": True},
                        {"ledger_head_anchored": False}, {"owner_decision": "approved"},
                        {"action_authority": "deploy"}):
            invalid = body | {"result": body["result"] | changes}
            self.assertFalse(validate_envelope(invalid).valid_envelope, changes)
        changed, files = self.write_carrier(
            body | {"result": body["result"] | {"family_id": "unregistered-family"}}, native, tag="changed")
        self.assertEqual(ingest_riskweir_evidence(changed, **files)["reasons"],
                         ["riskweir_native_projection_mismatch"])
        source, files = self.write_carrier(body, native)
        missing = {role: path for role, path in files.items() if role != "checkpoint"}
        self.assertEqual(ingest_riskweir_evidence(source, **missing)["classification"], "quarantined")
        files["ledger"].write_bytes(b"other ledger")
        self.assertEqual(ingest_riskweir_evidence(source, **files)["reasons"], ["artifact_digest_mismatch"])
        source.write_bytes(jcs_bytes(dict(id=sha256_bytes(b"other"), body=body)))
        self.assertIn("declared ID", ingest_riskweir_evidence(source)["reasons"][0])

    @SKIP_SSH
    def test_crossing_is_limited_to_pinned_family_policy_lineage_and_statistical_scope(self):
        self.generate_key()
        body, native = self.fixture()
        carrier = self.sign(body, native)
        verdict = self.judge([carrier], body)
        self.assertEqual((verdict["decision"], verdict["action_authority"], verdict["owner_decision"]),
                         ("allow", "none", None))
        self.assertEqual(verdict["supports"], [carrier["id"]])
        self.assertFalse(quantifier_covers("statistical", "bounded"))
        self.assertFalse(quantifier_covers("bounded", "statistical"))
        for field, value in (("quantifier", "universal"), ("quantifier", "bounded"), ("environment", "prod")):
            subject = deepcopy(body["subject"])
            subject["scope"][field] = value
            verdict = self.judge([carrier], body, subject=subject)
            self.assertEqual((verdict["decision"], verdict["supports"]), ("defer", []))
        changed, _ = self.fixture(prompt="different lineage")
        for obligation in (sequential_obligation(changed), sequential_obligation(
                body | {"result": body["result"] | {"family_id": "different-family"}})):
            self.assertEqual(self.judge([carrier], body, obligation=obligation)["decision"], "defer")
        self.assertEqual(self.judge([carrier], body, predicate="task_completed")["decision"], "defer")
        tampered = carrier | {"principal": "unknown"}
        self.assertIn(carrier["id"], self.judge([tampered], body)["quarantined"])

    @SKIP_SSH
    def test_nonpositive_signed_states_and_incomparable_blocks_a_crossing(self):
        self.generate_key()
        for native_verdict, anchored, decision, reason in (
            ("prosegui", True, "defer", "riskweir_continue"),
            ("soglia_superata", False, "defer", "riskweir_unanchored_crossing"),
            ("incomparabile", False, "deny", "riskweir_incomparable"),
        ):
            with self.subTest(verdict=native_verdict):
                body, native = self.fixture(native_verdict, replayed=anchored, anchored=anchored)
                carrier = self.sign(body, native, tag=native_verdict)
                carriers = [carrier]
                if decision == "deny":
                    carriers.append(self.sign(*self.fixture(), tag="crossing"))
                verdict = self.judge(carriers, body)
                self.assertEqual(verdict["decision"], decision)
                self.assertEqual(verdict["supports"], [])
                self.assertEqual(verdict["open_obligations"], [sequential_obligation(body)])
                self.assertIn(reason, verdict["reasons"])

    @unittest.skipUnless(ENTERPRISE.is_file(), "sibling Riskweir Enterprise absent in standalone export")
    @SKIP_SSH
    def test_live_enterprise_signed_exports_stage_and_review(self):
        self.generate_key()
        self.env["RISKWEIR_EDITION"] = "enterprise"
        producer = RISKWEIR / "scripts" / "riskweir.py"
        demo = RISKWEIR / "examples" / "standalone-alpha"
        for name, code, decision in (("soglia-superata", 0, "allow"), ("prosegui", 1, "defer"),
                                     ("incomparabile-prompt-drift", 2, "deny")):
            with self.subTest(verdict=name):
                case = self.root / name
                case.mkdir()
                inputs = ["--policy", demo / "eval-policy.json", "--ledger", demo / f"runs-{name}.jsonl"]
                if (checkpoint := demo / f"checkpoint-{name}.json").is_file():
                    inputs += ["--checkpoint", checkpoint]
                native = self.root / f"{name}.json"
                native.write_bytes(self.run_cli(producer, "evaluate", *inputs, "--json", exit=code))
                source = self.root / f"{name}.receipt"
                self.run_cli(producer, "export-evidence", "--verdict", native, *inputs, "--out", source,
                             "--observed-at", NOW, "--issuer", ISSUER, "--origin", ORIGIN, "--ssh-key", self.key)
                bundle = case / "receipts.json"
                output = json.loads(self.run_cli(
                    ROOT / "scripts" / "assertide", "ingest", "riskweir-evidence", source, "--verdict", native, *inputs,
                    "--sig", f"{source}.sig", "--principal", "audit", "--case", case, "--stage",
                    "--append-bundle", bundle, "--json", "--allow-advisory",
                ))
                producer_doc = json.loads(source.read_bytes())
                self.assertEqual(output["classification"], "advisory")
                self.assertEqual(output["receipts"][0]["id"], producer_doc["id"])
                self.assertEqual(output["receipts"][0]["body"], producer_doc["body"])
                self.assertEqual(self.judge(json.loads(bundle.read_bytes()), producer_doc["body"],
                                            artifacts=case / "artifacts")["decision"], decision)
