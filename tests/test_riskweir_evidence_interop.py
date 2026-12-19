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


def _resolve_riskweir_repo() -> Path:
    if env := os.environ.get("RISKWEIR_REPO"):
        return Path(env)
    return ROOT.parent / "riskweir"


RISKWEIR = _resolve_riskweir_repo()
PRODUCER = RISKWEIR / "scripts" / "riskweir.py"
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

    def judge(self, carriers, body, *, obligation=None, subject=None, predicate=PREDICATE, artifacts=None,
              riskweir_population=None):
        policy = dict(policy_id="p", predicate=predicate,
                      required_obligations=[obligation or sequential_obligation(body)],
                      min_independent_origins=1, allow_scope_inclusion=True, required_status="established")
        if riskweir_population is not None:
            policy["riskweir_population"] = riskweir_population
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

    def r1_fixture(
        self,
        *,
        declared_population="all_attempted_units",
        effective_population="evaluable_responses_only_sensitive_to_missingness",
        verdict_changed=True,
        prefix_complete=True,
        custody="sshsig",
        advisory=False,
    ):
        body, data = self.fixture("soglia_superata", replayed=True, anchored=True)
        policy = json.loads(data["policy"])
        policy["observation_policy"] = {
            "claim_scope": declared_population,
            "on_timeout": "unobservable",
            "on_runner_error": "unobservable",
            "on_scorer_error": "unobservable",
        }
        native_policy = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        policy_digest = sha256_bytes(native_policy)
        verdict_doc = json.loads(data["verdict"])
        verdict_doc["policy_digest"] = policy_digest
        verdict_doc["observation"] = {"claim_scope": declared_population}
        verdict_doc["sensitivity"] = {
            "method": "missing_as_failure",
            "unobservable_trials": 3 if verdict_changed else 0,
            "primary_verdict_m_null": "soglia_superata",
            "prudent_verdict_m_fail": "prosegui" if verdict_changed else "soglia_superata",
            "verdict_changed": verdict_changed,
            "claim_limited": effective_population != declared_population,
            "declared_claim_scope": declared_population,
            "effective_claim_scope": effective_population,
        }
        verdict_doc["assignment"] = {
            "queued_out_of_order_trials": 0 if prefix_complete else 1,
            "expired_missing_units": [],
        }
        cp = json.loads(data["checkpoint"])
        cp["policy_digest"] = policy_digest
        data = {
            "policy": native_policy + b"\n",
            "verdict": jcs_bytes(verdict_doc),
            "ledger": data["ledger"],
            "checkpoint": jcs_bytes(cp),
        }
        reasons = []
        if verdict_changed:
            reasons.append("missingness_sensitivity_verdict_flip")
        if declared_population == "all_attempted_units" and effective_population != "all_attempted_units":
            reasons.append("claim_scope_limited_by_missingness")
        if not prefix_complete:
            reasons.append("assignment_prefix_incomplete")
        scope_blocks = declared_population == "all_attempted_units" and (
            effective_population != "all_attempted_units" or not prefix_complete
        )
        body["context"] = {"policy": policy_digest, "execution": sha256_bytes(data["ledger"]), "custody": "none"}
        body["native"] = [
            {"role": role, "media_type": MEDIA_TYPES[role], "digest": sha256_bytes(raw)}
            for role, raw in sorted(data.items())
        ]
        body["result"].update({
            "positive_support": not scope_blocks,
            "declared_population": declared_population,
            "effective_population": effective_population,
            "claim_restricted": bool(reasons),
            "restriction_reasons": reasons,
            "missingness_sensitivity": verdict_doc["sensitivity"],
            "prefix_complete": prefix_complete,
            "head_anchored": True,
            "custody": custody,
            "advisory": advisory,
        })
        return body, data

    @SKIP_SSH
    def test_r1_scope_blocks_all_attempted_units_but_allows_explicit_evaluable_only(self):
        """R1 structured scope reader defers all_attempted_units when restricted or prefix incomplete."""
        self.generate_key()
        # Case 1: M_null crosses, M_fail stays prosegui -> restricted to evaluable_responses_only_sensitive_to_missingness.
        body, data = self.r1_fixture(
            declared_population="all_attempted_units",
            effective_population="evaluable_responses_only_sensitive_to_missingness",
            verdict_changed=True,
            prefix_complete=True,
        )
        carrier = self.sign(body, data, tag="r1-mnull")
        # Default (inherits declared all_attempted_units) and explicit all_attempted_units MUST DEFER.
        for pop in (None, "all_attempted_units"):
            with self.subTest(requested_population=pop):
                verdict = self.judge([carrier], body, riskweir_population=pop)
                self.assertEqual(verdict["decision"], "defer")
                self.assertEqual(verdict["supports"], [])
                self.assertIn("riskweir_claim_restricted", verdict["reasons"])
        # Explicit restricted claim on evaluable_responses_only MAY ALLOW with explicit disclosures.
        verdict_eval = self.judge([carrier], body, riskweir_population="evaluable_responses_only")
        self.assertEqual(verdict_eval["decision"], "allow")
        self.assertEqual(verdict_eval["supports"], [carrier["id"]])
        self.assertEqual(verdict_eval["action_authority"], "none")
        self.assertIn(
            "riskweir.effective_population: evaluable_responses_only_sensitive_to_missingness",
            verdict_eval["verdict"]["limitations"],
        )
        self.assertIn("riskweir.claim_restricted: true", verdict_eval["verdict"]["limitations"])

        # Case 2: prefix_complete=False defers BOTH all_attempted_units and evaluable_responses_only.
        inc_body, inc_data = self.r1_fixture(
            declared_population="all_attempted_units",
            effective_population="all_attempted_units",
            verdict_changed=False,
            prefix_complete=False,
        )
        inc_carrier = self.sign(inc_body, inc_data, tag="r1-prefix")
        for pop in (None, "all_attempted_units", "evaluable_responses_only"):
            with self.subTest(prefix_incomplete_pop=pop):
                verdict = self.judge([inc_carrier], inc_body, riskweir_population=pop)
                self.assertEqual(verdict["decision"], "defer")
                self.assertIn("riskweir_prefix_incomplete", verdict["reasons"])

        # Case 3: Both M_null and M_fail cross with prefix_complete=True -> ALLOW all_attempted_units.
        ok_body, ok_data = self.r1_fixture(
            declared_population="all_attempted_units",
            effective_population="all_attempted_units",
            verdict_changed=False,
            prefix_complete=True,
        )
        ok_carrier = self.sign(ok_body, ok_data, tag="r1-mfail-ok")
        verdict_ok = self.judge([ok_carrier], ok_body, riskweir_population="all_attempted_units")
        self.assertEqual(verdict_ok["decision"], "allow")
        self.assertEqual(verdict_ok["supports"], [ok_carrier["id"]])

        # Case 4: Free unsigned advisory (advisory=True, custody="none") is NEVER promoted to admissible even if signed.
        adv_body, adv_data = self.r1_fixture(
            declared_population="all_attempted_units",
            effective_population="all_attempted_units",
            verdict_changed=False,
            prefix_complete=True,
            custody="none",
            advisory=True,
        )
        adv_carrier = self.sign(adv_body, adv_data, tag="r1-free-adv")
        verdict_adv = self.judge([adv_carrier], adv_body, riskweir_population="all_attempted_units")
        self.assertEqual(verdict_adv["decision"], "defer")
        self.assertEqual(verdict_adv["supports"], [])
        self.assertIn("producer_advisory_only", verdict_adv["reasons"])

        # Case 5: Tampered R1 scope projection against native verdict is quarantined.
        tampered = deepcopy(body)
        tampered["result"]["effective_population"] = "all_attempted_units"
        tampered["result"]["claim_restricted"] = False
        tampered["result"]["restriction_reasons"] = []
        tampered["result"]["positive_support"] = True
        src, files = self.write_carrier(tampered, data, tag="r1-tampered")
        imported = ingest_riskweir_evidence(src, **files)
        self.assertEqual(imported["classification"], "quarantined")
        self.assertEqual(imported["reasons"], ["riskweir_native_projection_mismatch"])

    @unittest.skipUnless(PRODUCER.is_file(), "sibling Riskweir absent (set RISKWEIR_REPO=/path/to/riskweir)")
    @SKIP_SSH
    def test_live_e2e_m_null_vs_m_fail_free_and_enterprise(self):
        """Live E2E M_null vs M_fail against sibling Riskweir (Free advisory + Enterprise signed)."""
        sys.path.insert(0, str(RISKWEIR / "scripts"))
        try:
            import riskweir_core  # type: ignore[import-not-found]
            compute_entry_hash = getattr(riskweir_core, "compute_entry_hash", None)
            if compute_entry_hash is None:
                import eprocess  # type: ignore[import-not-found]
                compute_entry_hash = eprocess.compute_entry_hash
        finally:
            sys.path.remove(str(RISKWEIR / "scripts"))

        self.generate_key()
        demo = RISKWEIR / "examples" / "standalone-alpha"
        pol = json.loads((demo / "eval-policy.json").read_bytes())
        pol["stop_rules"]["allow_entries_after_crossing"] = True
        pol["stop_rules"]["max_unobservable_count"] = 3
        pol["stop_rules"]["max_unobservable_rate"] = 0.05
        pol["observation_policy"] = {
            "claim_scope": "all_attempted_units",
            "on_timeout": "unobservable",
            "on_runner_error": "unobservable",
            "on_scorer_error": "unobservable",
        }
        pol_path = self.root / "r1-policy.json"
        pol_path.write_text(json.dumps(pol, sort_keys=True), encoding="utf-8")
        validated_pol, pol_digest, _ = riskweir_core.validate_policy_dict(pol)
        lineage = {k: v for k, v in validated_pol["lineage_pin"].items()
                   if k not in {"sampling_plan", "failure_criterion"}}

        def build_ledger(outcomes, name):
            prev_hash = "sha256:" + "0" * 64
            lines = []
            for seq, outcome in enumerate(outcomes, 1):
                entry = {
                    "schema_version": "riskweir.run/1",
                    "sequence": seq,
                    "entry_type": "trial",
                    "family_id": validated_pol["family_id"],
                    "policy_digest": pol_digest,
                    "attempt_id": f"r1-{name}-{seq:04d}",
                    "unit_id": f"unit-{seq:04d}",
                    "cluster_id": None,
                    "seed": 70000 + seq,
                    "source_adapter": "neutral",
                    "lineage": lineage,
                    "protocol_attestation": {
                        "status": "attested_iid",
                        "sampling_plan_id": validated_pol["lineage_pin"]["sampling_plan"]["plan_id"],
                        "attested_by": "ci-eval-harness",
                    },
                    "outcome": outcome,
                    "unobservable_reason": None if outcome is not None else "timeout",
                    "invalidation_reason": None,
                    "prev_hash": prev_hash,
                    "recorded_at": NOW,
                }
                entry_hash = compute_entry_hash(entry)
                entry["entry_hash"] = entry_hash
                prev_hash = entry_hash
                lines.append(json.dumps(entry, sort_keys=True, separators=(",", ":")))
            led_path = self.root / f"{name}.jsonl"
            led_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cp = {
                "schema_version": "riskweir.checkpoint/1",
                "family_id": validated_pol["family_id"],
                "policy_digest": pol_digest,
                "sequence": len(outcomes),
                "entry_hash": prev_hash,
            }
            cp_path = self.root / f"{name}-cp.json"
            cp_path.write_text(json.dumps(cp, sort_keys=True), encoding="utf-8")
            return led_path, cp_path

        # Scenario A: M_null crosses (70 pass + 3 null + 3 pass), M_fail stays prosegui.
        led_mnull, cp_mnull = build_ledger([0] * 70 + [None] * 3 + [0] * 3, "mnull")
        # Scenario B: Both M_null and M_fail cross (120 pass + 1 null + 20 pass).
        led_mfail_ok, cp_mfail_ok = build_ledger([0] * 120 + [None] * 1 + [0] * 20, "mfail-ok")

        # 1. Free edition unsigned advisory export + RW-E004 signing guard.
        env_free = self.env | {"RISKWEIR_EDITION": "free"}
        v_mnull_free = self.root / "v-mnull-free.json"
        res = subprocess.run(
            [sys.executable, "-B", str(PRODUCER), "evaluate", "--policy", str(pol_path),
             "--ledger", str(led_mnull), "--checkpoint", str(cp_mnull), "--require-checkpoint", "--json"],
            cwd=self.root, env=env_free, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        v_mnull_free.write_bytes(res.stdout)
        rec_free = self.root / "mnull-free.receipt"
        exp_free = subprocess.run(
            [sys.executable, "-B", str(PRODUCER), "export-evidence", "--verdict", str(v_mnull_free),
             "--policy", str(pol_path), "--ledger", str(led_mnull), "--checkpoint", str(cp_mnull),
             "--observed-at", NOW, "--issuer", ISSUER, "--origin", ORIGIN, "--out", str(rec_free)],
            cwd=self.root, env=env_free, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(exp_free.returncode, 0, exp_free.stderr)
        free_doc = json.loads(rec_free.read_bytes())
        self.assertTrue(free_doc["body"]["result"]["advisory"])
        self.assertEqual(free_doc["body"]["result"]["custody"], "none")
        self.assertTrue(free_doc["body"]["result"]["claim_restricted"])
        # Free signing must be refused (RW-E004).
        denied = subprocess.run(
            [sys.executable, "-B", str(PRODUCER), "export-evidence", "--verdict", str(v_mnull_free),
             "--policy", str(pol_path), "--ledger", str(led_mnull), "--checkpoint", str(cp_mnull),
             "--observed-at", NOW, "--ssh-key", str(self.key), "--out", str(self.root / "denied.receipt")],
            cwd=self.root, env=env_free, capture_output=True, timeout=30, check=False,
        )
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn(b"RW-E004", denied.stderr)
        # Assertide ingests Free advisory carrier without promoting it.
        ingested_free = ingest_riskweir_evidence(
            rec_free, verdict=v_mnull_free, policy=pol_path, ledger=led_mnull, checkpoint=cp_mnull,
        )
        self.assertEqual(ingested_free["classification"], "advisory", ingested_free["reasons"])
        self.assertIn("producer_advisory_only", ingested_free["reasons"])
        self.assertEqual(
            self.judge(ingested_free["receipts"], free_doc["body"], riskweir_population="evaluable_responses_only")["decision"],
            "defer",
        )

        # 2. Enterprise edition signed export: M_null-only vs M_fail-robust.
        if not ENTERPRISE.is_file():
            return
        env_ent = self.env | {"RISKWEIR_EDITION": "enterprise"}
        for tag, led, cp, allow_all, allow_eval in (
            ("ent-mnull", led_mnull, cp_mnull, "defer", "allow"),
            ("ent-mfail-ok", led_mfail_ok, cp_mfail_ok, "allow", "allow"),
        ):
            with self.subTest(scenario=tag):
                case = self.root / tag
                case.mkdir()
                v_path = self.root / f"{tag}-verdict.json"
                ev = subprocess.run(
                    [sys.executable, "-B", str(PRODUCER), "evaluate", "--policy", str(pol_path),
                     "--ledger", str(led), "--checkpoint", str(cp), "--require-checkpoint", "--json"],
                    cwd=self.root, env=env_ent, capture_output=True, timeout=30, check=False,
                )
                self.assertEqual(ev.returncode, 0, ev.stderr)
                v_path.write_bytes(ev.stdout)
                rec = self.root / f"{tag}.receipt"
                exp = subprocess.run(
                    [sys.executable, "-B", str(PRODUCER), "export-evidence", "--verdict", str(v_path),
                     "--policy", str(pol_path), "--ledger", str(led), "--checkpoint", str(cp),
                     "--observed-at", NOW, "--issuer", ISSUER, "--origin", ORIGIN,
                     "--ssh-key", str(self.key), "--out", str(rec)],
                    cwd=self.root, env=env_ent, capture_output=True, timeout=30, check=False,
                )
                self.assertEqual(exp.returncode, 0, exp.stderr)
                bundle = case / "receipts.json"
                self.run_cli(
                    ROOT / "scripts" / "assertide", "ingest", "riskweir-evidence", rec,
                    "--verdict", v_path, "--policy", pol_path, "--ledger", led, "--checkpoint", cp,
                    "--sig", f"{rec}.sig", "--principal", "audit", "--case", case, "--stage",
                    "--append-bundle", bundle, "--json", "--allow-advisory",
                )
                producer_doc = json.loads(rec.read_bytes())
                carriers = json.loads(bundle.read_bytes())
                self.assertEqual(
                    self.judge(carriers, producer_doc["body"], artifacts=case / "artifacts",
                               riskweir_population="all_attempted_units")["decision"],
                    allow_all,
                )
                self.assertEqual(
                    self.judge(carriers, producer_doc["body"], artifacts=case / "artifacts",
                               riskweir_population="evaluable_responses_only")["decision"],
                    allow_eval,
                )
