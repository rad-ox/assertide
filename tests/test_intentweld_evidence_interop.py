"""Intentweld evidence/1 profile validation and live producer interoperability."""

from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from assertide.envelope import validate_envelope
from assertide.intentweld import PROFILE, native_problem
from assertide.jcs import evidence_id, jcs_bytes, sha256_bytes


ROOT = Path(__file__).resolve().parents[1]


def _resolve_intentweld_repo() -> Path:
    if env := os.environ.get("INTENTWELD_REPO"):
        return Path(env)
    return ROOT.parent / "intentweld"


INTENTWELD = _resolve_intentweld_repo()
PRODUCER = INTENTWELD / "scripts" / "intentweld.py"


class IntentweldEvidenceInteropTests(unittest.TestCase):
    def _fixture(self, verdict: str = "decision_required", coverage: str = "open"):
        intake = {"schema": "intentweld.intake/1", "owner_decision": None, "action_authority": "none"}
        execution = {"owner_decision": None, "action_authority": "none", "status": "completed"}
        assessment = {
            "schema": "intentweld.assessment/1",
            "assessment_id": sha256_bytes(b"assessment-id"),
            "verdict": verdict,
            "coverage": coverage,
            "owner_decision": None,
            "action_authority": "none",
            "intake": intake,
            "execution": execution,
        }
        artifacts = {
            "assessment": jcs_bytes(assessment),
            "execution": jcs_bytes(execution),
            "intake": jcs_bytes(intake),
        }
        digests = {role: sha256_bytes(raw) for role, raw in artifacts.items()}
        body = {
            "schema": "evidence/1",
            "profile": PROFILE,
            "issuer": "intentweld/0.1.0 (free)",
            "subject": {
                "id": assessment["assessment_id"],
                "snapshot": digests["intake"],
                "scope": {"domain": "disambiguation", "environment": "local", "quantifier": "single"},
            },
            "context": {
                "policy": sha256_bytes(b"null"),
                "execution": digests["execution"],
            },
            "observed_at": "2026-12-18T00:00:00Z",
            "valid_until": None,
            "origins": ["intentweld-local"],
            "deps": [],
            "native": [
                {"role": role, "media_type": "application/json", "digest": digests[role]}
                for role in ("assessment", "execution", "intake")
            ],
            "result": {
                "verdict": verdict,
                "coverage": coverage,
                "custody": "none",
                "advisory": True,
                "owner_decision": None,
                "action_authority": "none",
            },
            "assumptions": [],
            "limitations": ["Unsigned local advisory receipt (custody: none)."],
        }
        return body, artifacts

    def test_profile_validates_known_envelope_and_rejects_mutations(self):
        body, artifacts = self._fixture()
        rid = evidence_id(body)
        res = validate_envelope(body, declared_id=rid)
        self.assertTrue(res.valid_envelope, res)
        self.assertTrue(res.known_profile, res)
        self.assertEqual(res.receipt_id, rid)
        self.assertEqual(res.errors, ())
        self.assertIsNone(native_problem(body, artifacts))

        # Closed negative closure requires coverage == "closed".
        closed_body, closed_artifacts = self._fixture("no_material_ambiguity", "closed")
        res_closed = validate_envelope(closed_body, declared_id=evidence_id(closed_body))
        self.assertTrue(res_closed.valid_envelope and res_closed.known_profile, res_closed)
        self.assertIsNone(native_problem(closed_body, closed_artifacts))

        mutations = (
            lambda b: b["result"].update(verdict="no_material_ambiguity", coverage="open"),
            lambda b: b["result"].update(owner_decision="A"),
            lambda b: b["result"].update(action_authority="merge"),
            lambda b: b["result"].update(advisory=False),
            lambda b: b["context"].update(custody="none"),
            lambda b: b["subject"]["scope"].update(quantifier="universal"),
            lambda b: b["native"].pop(),
            lambda b: b.update(valid_until=b["observed_at"]),
        )
        for mutate in mutations:
            bad = deepcopy(body)
            mutate(bad)
            checked = validate_envelope(bad, declared_id=evidence_id(bad))
            self.assertFalse(checked.valid_envelope, checked)

        # Native mismatch detection
        self.assertEqual(native_problem(body, artifacts | {"intake": b"{}"}), "intentweld_native_digest_mismatch")

    @unittest.skipUnless(PRODUCER.is_file(), "sibling intentweld repository not present")
    def test_live_intentweld_cli_carrier_validates_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="assertide-iw-interop-") as tmp:
            work = Path(tmp)
            (work / "issue.md").write_text("When webhook fails, retry up to 3 times.\n", encoding="utf-8")
            (work / "policy.md").write_text(
                "A retry is an additional attempt after the first failure: 3 retries means up to 4 attempts in total.\n",
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "TMPDIR")}
            env |= {"PYTHONDONTWRITEBYTECODE": "1", "SOURCE_DATE_EPOCH": "1797552000"}

            # 1. Closed negative closure receipt (no_material_ambiguity, coverage closed)
            ev_closed = work / "evidence-closed.json"
            proc1 = subprocess.run(
                [sys.executable, "-B", str(PRODUCER), "assess", "issue.md",
                 "--sources", "policy.md", "--census-ids", "retry-count.n3",
                 "--as", "json", "--evidence-out", str(ev_closed)],
                cwd=work, env=env, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            c1 = json.loads(ev_closed.read_text(encoding="utf-8"))
            r1 = validate_envelope(c1["body"], declared_id=c1["id"])
            self.assertTrue(r1.valid_envelope and r1.known_profile and r1.errors == (), r1)
            self.assertEqual((c1["body"]["result"]["verdict"], c1["body"]["result"]["coverage"]),
                             ("no_material_ambiguity", "closed"))
            doc1 = json.loads(proc1.stdout)
            self.assertIsNone(native_problem(c1["body"], {
                "assessment": jcs_bytes(doc1),
                "execution": jcs_bytes(doc1["execution"]),
                "intake": jcs_bytes(doc1["intake"]),
            }))

            # 2. Open / sandbox-disabled advisory receipt
            ev_open = work / "evidence-open.json"
            proc2 = subprocess.run(
                [sys.executable, "-B", str(PRODUCER), "assess", "issue.md",
                 "--as", "json", "--evidence-out", str(ev_open)],
                cwd=work, env=env | {"INTENTWELD_SANDBOX": "off"}, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            c2 = json.loads(ev_open.read_text(encoding="utf-8"))
            r2 = validate_envelope(c2["body"], declared_id=c2["id"])
            self.assertTrue(r2.valid_envelope and r2.known_profile and r2.errors == (), r2)
            doc2 = json.loads(proc2.stdout)
            self.assertIsNone(native_problem(c2["body"], {
                "assessment": jcs_bytes(doc2),
                "execution": jcs_bytes(doc2["execution"]),
                "intake": jcs_bytes(doc2["intake"]),
            }))

            # 3. Live sandboxed decision_required carrier when host sandbox is qualified
            doc_check = subprocess.run(
                [sys.executable, "-B", str(PRODUCER), "doctor", "--json"],
                cwd=work, env=env, capture_output=True, text=True, timeout=30,
            )
            if doc_check.returncode == 0 and json.loads(doc_check.stdout)["sandbox"]["qualified"]:
                ev_live = work / "evidence-live.json"
                proc3 = subprocess.run(
                    [sys.executable, "-B", str(PRODUCER), "assess", "issue.md",
                     "--verify", "--as", "json", "--evidence-out", str(ev_live)],
                    cwd=work, env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc3.returncode, 0, proc3.stderr)
                c3 = json.loads(ev_live.read_text(encoding="utf-8"))
                r3 = validate_envelope(c3["body"], declared_id=c3["id"])
                self.assertTrue(r3.valid_envelope and r3.known_profile and r3.errors == (), r3)
                self.assertEqual(c3["body"]["result"]["verdict"], "decision_required")
                doc3 = json.loads(proc3.stdout)
                self.assertIsNone(native_problem(c3["body"], {
                    "assessment": jcs_bytes(doc3),
                    "execution": jcs_bytes(doc3["execution"]),
                    "intake": jcs_bytes(doc3["intake"]),
                }))


if __name__ == "__main__":
    unittest.main()
