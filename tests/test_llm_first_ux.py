"""Tests for the 1-shot LLM-first review/brief UX, --case discovery, and SKILL.md budget."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import evidence_id, jcs_bytes, sha256_bytes, signing_payload

HEAD = "git:sha1:9f4c2a1b8e7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a"
OBS = "2026-12-07T11:00:00Z"
NOW = "2026-12-07T12:00:00Z"
UNTIL = "2026-12-10T00:00:00Z"
PROD_POLICY = sha256_bytes(b"producer-policy")
EXEC = sha256_bytes(b"exec-manifest")
ARTIFACT = b'{"suite":"auth","passed":8,"failed":0}\n'
ARTIFACT_DIGEST = sha256_bytes(ARTIFACT)


def _run_cli(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    run_env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", "-m", "assertide", *args],
        cwd=ROOT, env=run_env, capture_output=True, timeout=30, check=False,
    )


def _make_signed_case(work: Path, *, ssh_keygen: str, extra_limits: list[str] | None = None,
                      valid: bool = True) -> dict:
    key_dir = Path(tempfile.mkdtemp(dir="/tmp", prefix="assertide-ux-key-"))
    try:
        key_file = key_dir / "id_ed25519"
        subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key_file)], check=True)
        pubkey = (key_dir / "id_ed25519.pub").read_text(encoding="utf-8").strip()
        pub_tokens = pubkey.split()[:2]
        pub_line = " ".join(pub_tokens)

        case_dir = work / "dossier"
        (case_dir / "artifacts").mkdir(parents=True)
        (case_dir / "sigs").mkdir(parents=True)
        (case_dir / "artifacts" / "suite.json").write_bytes(ARTIFACT)

        claim = {
            "claim_id": "claim-ux-1",
            "predicate": "tests_passed",
            "subject": {
                "id": "svc-auth",
                "snapshot": HEAD,
                "scope": {"domain": "auth-token", "environment": "ci", "quantifier": "tested_cases"},
            },
            "as_of": NOW,
        }
        policy = {
            "policy_id": "ux-policy",
            "predicate": "tests_passed",
            "required_obligations": ["suite_tests"] if valid else [f"ob_{i}" for i in range(15)],
            "min_independent_origins": 1,
            "allow_scope_inclusion": False,
            "required_status": "established",
        }
        policy_bytes = jcs_bytes(policy)
        trust = {
            "schema": "assertide.trust/1",
            "trust_root_id": "ux-root",
            "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": ["origin-ci-1"],
            "pinned_policy_digest": sha256_bytes(policy_bytes),
            "issuers": {
                "issuer-ci": {
                    "principals": ["ci@assertide.test"],
                    "public_keys": [{"key_id": "k-ux-1", "algorithm": "ssh-ed25519", "key": pub_line}],
                    "allowed_profiles": ["ci.test_run@1"],
                    "allowed_origins": ["origin-ci-1"],
                }
            },
        }
        body = {
            "schema": "evidence/1",
            "profile": "ci.test_run@1",
            "issuer": "issuer-ci",
            "subject": claim["subject"],
            "context": {"policy": PROD_POLICY, "execution": EXEC},
            "observed_at": OBS,
            "valid_until": UNTIL,
            "origins": ["origin-ci-1"],
            "deps": [],
            "native": [{"role": "report", "media_type": "application/json", "digest": ARTIFACT_DIGEST}],
            "result": {
                "obligation": "suite_tests",
                "exit_code": 0,
                "collected": 8,
                "passed": 8,
                "failed": 0,
                "outcome": "pass",
            },
            "assumptions": [],
            "limitations": extra_limits if extra_limits is not None else ["Scope is limited to tested cases."],
        }
        rid = evidence_id(body)
        payload_file = key_dir / "payload.bin"
        payload_file.write_bytes(signing_payload(rid))
        subprocess.run(
            [ssh_keygen, "-q", "-Y", "sign", "-f", str(key_file), "-n", "evidence/1", str(payload_file)],
            check=True,
        )
        sig_name = f"{rid.removeprefix('sha256:')}.sig"
        (case_dir / "sigs" / sig_name).write_bytes((key_dir / "payload.bin.sig").read_bytes())

        carrier = {
            "id": rid,
            "body": body,
            "artifact_paths": {"report": "suite.json"},
            "principal": "ci@assertide.test",
            "signature_path": sig_name,
        }
        (case_dir / "claim.json").write_bytes(jcs_bytes(claim))
        (case_dir / "policy.json").write_bytes(policy_bytes)
        (case_dir / "trust_policy.json").write_bytes(jcs_bytes(trust))
        (case_dir / "receipts.json").write_bytes(jcs_bytes([carrier]))
        return {"case_dir": case_dir, "rid": rid}
    finally:
        shutil.rmtree(key_dir, ignore_errors=True)


class LLMFirstUXTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ssh_keygen = shutil.which("ssh-keygen")
        if not cls.ssh_keygen:
            raise RuntimeError("OpenSSH ssh-keygen is required")

    def test_one_shot_review_brief_json_md_and_certificate_check(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-ux-") as tmp:
            work = Path(tmp)
            info = _make_signed_case(work, ssh_keygen=self.ssh_keygen)
            case_dir = info["case_dir"]
            before = sorted(p.relative_to(case_dir).as_posix() for p in case_dir.rglob("*") if p.is_file())

            brief = _run_cli(["review", "--case", str(case_dir), "--format", "brief"])
            self.assertEqual(brief.returncode, 0, brief.stderr.decode("utf-8", "replace"))
            self.assertLessEqual(len(brief.stdout), 1536)
            text = brief.stdout.decode("utf-8")
            self.assertIn("ASSERTIDE · ALLOW", text)
            self.assertIn("cert: verified", text)
            self.assertIn("auth: none", text)
            self.assertIn("verdict_id: sha256:", text)
            self.assertIn(f"stable_until: {UNTIL}", text)
            self.assertIn("next:", text.lower())

            # Byte-identical deterministic JSON across PYTHONHASHSEEDs.
            jsons = [
                _run_cli(["review", "--case", str(case_dir), "--format", "json"], env={"PYTHONHASHSEED": s})
                for s in ("1", "2", "3")
            ]
            for run in jsons:
                self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace"))
            self.assertEqual(jsons[0].stdout, jsons[1].stdout)
            self.assertEqual(jsons[1].stdout, jsons[2].stdout)
            parsed = json.loads(jsons[0].stdout)
            self.assertEqual(parsed["decision"], "allow")
            self.assertIs(parsed["certificate_verified"], True)
            self.assertEqual(parsed["action_authority"], "none")
            self.assertEqual(parsed["stable_until"], UNTIL)

            # Read-only guarantee: zero files added/modified in case_dir.
            after = sorted(p.relative_to(case_dir).as_posix() for p in case_dir.rglob("*") if p.is_file())
            self.assertEqual(before, after)

            # --case works on evaluate and handoff (--format brief & md).
            ev = _run_cli(["evaluate", "--case", str(case_dir), "--json"])
            self.assertEqual(ev.returncode, 0, ev.stderr.decode("utf-8", "replace"))
            self.assertEqual(json.loads(ev.stdout)["verdict_id"], parsed["verdict_id"])

            ho_brief = _run_cli(["handoff", "--case", str(case_dir), "--format", "brief"])
            self.assertEqual(ho_brief.returncode, 0)
            self.assertLessEqual(len(ho_brief.stdout), 1536)
            self.assertEqual(ho_brief.stdout, brief.stdout)

            ho_md = _run_cli(["handoff", "--case", str(case_dir), "--format", "md"])
            self.assertEqual(ho_md.returncode, 0)
            self.assertIn("`action_authority: none`", ho_md.stdout.decode("utf-8"))

    def test_case_discovery_fails_closed_when_protected_files_missing(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-ux-fail-") as tmp:
            work = Path(tmp)
            case_dir = _make_signed_case(work, ssh_keygen=self.ssh_keygen)["case_dir"]
            (case_dir / "trust_policy.json").unlink()
            (case_dir / "trust_manifest.json").write_text("{}", encoding="utf-8")
            missing_trust = _run_cli(["review", "--case", str(case_dir), "--format", "brief"])
            self.assertEqual(missing_trust.returncode, 3)
            self.assertIn(b"trust_policy.json", missing_trust.stderr)

    def test_brief_respects_1536_byte_cap_under_oversized_unicode_load(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-ux-cap-") as tmp:
            work = Path(tmp)
            limits = [f"limitazione-cafè-{i}: " + ("αβγδε" * 16) for i in range(40)]
            case_dir = _make_signed_case(work, ssh_keygen=self.ssh_keygen, extra_limits=limits, valid=False)["case_dir"]
            res = _run_cli(["review", "--case", str(case_dir), "--format", "brief"])
            self.assertEqual(res.returncode, 1, res.stderr.decode("utf-8", "replace"))
            self.assertLessEqual(len(res.stdout), 1536)
            out = res.stdout.decode("utf-8")
            self.assertIn("ASSERTIDE · DEFER", out)
            self.assertIn("auth: none", out)
            self.assertIn("verdict_id: sha256:", out)
            self.assertIn("open:", out)
            self.assertIn("next:", out.lower())

    def test_skill_trapped_one_call_ingest_plus_review_pattern(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-ux-pipe-") as tmp:
            work = Path(tmp)
            case_dir = _make_signed_case(work, ssh_keygen=self.ssh_keygen)["case_dir"]
            junit = ROOT / "evals/vectors/slice2_composite/junit-pass.xml"
            scratch = work / "scratch"
            scratch.mkdir()
            script = f"""
set -eu
TMP="{scratch}/assertide-$$"
(umask 077; mkdir -- "$TMP") || exit 3
trap 'rm -rf -- "$TMP"' EXIT
rc=0
"{sys.executable}" -B -m assertide ingest git-ci "{junit}" \
  --subject svc-auth --snapshot "{HEAD}" --domain auth-token --environment ci \
  --quantifier tested_cases --issuer issuer-ci --origin origin-ci-1 \
  --policy-digest "{PROD_POLICY}" --observed-at "{OBS}" \
  --out "$TMP/receipts.json" >/dev/null || rc=$?
case "$rc" in 0|1) ;; *) exit "$rc";; esac
"{sys.executable}" -B -m assertide review --claim "{case_dir}/claim.json" \
  --policy "{case_dir}/policy.json" --trust "{case_dir}/trust_policy.json" \
  --receipts "$TMP/receipts.json" --artifacts-dir "{junit.parent}" \
  --as-of "{NOW}" --format brief
"""
            run = subprocess.run(["sh", "-c", script], cwd=ROOT, capture_output=True, timeout=30, check=False)
            # Unsigned JUnit is advisory -> review returns defer (exit 1), zero leftover temp dirs.
            self.assertEqual(run.returncode, 1, run.stderr.decode("utf-8", "replace"))
            self.assertLessEqual(len(run.stdout), 1536)
            self.assertIn(b"ASSERTIDE \xc2\xb7 DEFER", run.stdout)
            self.assertIn(b"auth: none", run.stdout)
            self.assertEqual(list(scratch.iterdir()), [])

    def test_skill_md_is_compact_llm_first_and_lazy_help_works(self):
        skill_path = ROOT / "skills" / "assertide" / "SKILL.md"
        if not skill_path.is_file():
            skill_path = ROOT / "SKILL.md"
        text = skill_path.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 95, f"SKILL.md has {len(lines)} lines")
        self.assertLessEqual(len(text), 6000, f"SKILL.md has {len(text)} chars")
        self.assertIn("review --case", text)
        self.assertIn("--format brief", text)
        self.assertIn('action_authority: "none"', text)
        self.assertNotIn("Pre-Wave 2", text)
        self.assertNotIn("Start with `doctor`", text)

        for args in (["--help"], ["review", "--help"], ["handoff", "--help"], ["ingest", "--help"]):
            with self.subTest(args=args):
                res = _run_cli(args)
                self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
