"""Tests for AS-2: external --trust-config (mechanism/policy split) and actionable DEFER output."""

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
CLI = ROOT / "scripts/assertide"
AS_OF = "2026-01-15T12:00:00Z"
JUNIT = b'<testsuite tests="2" failures="0"><testcase name="a"/><testcase name="b"/></testsuite>'


class TrustConfigAndDeferTests(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required")
        tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-as2-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}

        self.key = self.work / "org_ed25519"
        subprocess.run([self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        pub_tokens = self.key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()[:2]
        self.pub_line = " ".join(pub_tokens)

        self.candidate = self.work / "candidate-repo"
        self.candidate.mkdir()
        self._git("init", "-q")
        self._git("config", "user.name", "Test Owner")
        self._git("config", "user.email", "owner@example.invalid")
        (self.candidate / "README.md").write_text("candidate\n", encoding="utf-8")
        self._git("add", "README.md")
        self._git("commit", "-q", "-m", "init")
        head = self._git("rev-parse", "HEAD").strip()
        self.snapshot = f"git:{'sha1' if len(head) == 40 else 'sha256'}:{head}"

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(self.candidate), *args],
            env={**self.env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            text=True,
        )

    def run_cli(self, code: int, *args, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run(
            [sys.executable, "-B", str(CLI), *[str(a) for a in args]],
            cwd=cwd or self.work, env=self.env, capture_output=True, timeout=20,
        )
        self.assertEqual(proc.returncode, code, (args, proc.stdout, proc.stderr))
        return proc

    def write_trust_config(self, path: Path, *, policy_overrides: dict | None = None,
                           trust_overrides: dict | None = None,
                           scope_defaults: dict | None = None,
                           extra_top: dict | None = None) -> Path:
        policy = {
            "policy_id": "org-release-policy",
            "predicate": "tests_passed",
            "required_obligations": ["suite_tests"],
            "min_independent_origins": 1,
            "allow_scope_inclusion": False,
            "required_status": "established",
        }
        if policy_overrides:
            policy.update(policy_overrides)
        trust = {
            "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": ["origin:org-ci"],
            "issuers": {
                "org-ci": {
                    "principals": ["release@org.example"],
                    "public_keys": [
                        {"key_id": "org-k1", "algorithm": "ssh-ed25519", "key": self.pub_line},
                    ],
                    "allowed_profiles": ["ci.test_run@1"],
                    "allowed_origins": ["origin:org-ci"],
                }
            },
        }
        if trust_overrides:
            trust.update(trust_overrides)
        doc: dict = {
            "schema": "assertide.trust_config/1",
            "trust_root_id": "org-release-root",
            "policy": policy,
            "trust": trust,
        }
        if scope_defaults is not None:
            doc["scope_defaults"] = scope_defaults
        if extra_top:
            doc.update(extra_top)
        path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        return path

    def test_init_and_review_with_external_trust_config_and_actionable_defer(self):
        ext_cfg = self.write_trust_config(
            self.work / "external-policy" / "trust-config.json"
            if False else self.work / "org-trust-config.json",
            scope_defaults={"domain": "release", "environment": "ci", "quantifier": "tested_cases"},
        )
        case = self.work / "dossier"
        # Run init from INSIDE candidate repo while pointing --trust-config OUTSIDE it.
        init_res = json.loads(self.run_cli(
            0, "init", "--out", case, "--subject", "demo-lib",
            "--git-head", "--as-of", AS_OF, "--trust-config", ext_cfg, "--json",
            cwd=self.candidate,
        ).stdout)
        self.assertEqual(init_res["trust_root_id"], "org-release-root")
        self.assertTrue(init_res["trust_config_digest"].startswith("sha256:"))
        claim = json.loads((case / "claim.json").read_bytes())
        self.assertEqual(claim["subject"]["snapshot"], self.snapshot)
        self.assertEqual(claim["subject"]["scope"], {
            "domain": "release", "environment": "ci", "quantifier": "tested_cases",
        })

        # Stage unsigned JUnit report -> advisory only -> DEFER with actionable options/impacts.
        report = self.work / "results.xml"
        report.write_bytes(JUNIT)
        self.run_cli(
            0, "ingest", "git-ci", report, "--case", case, "--stage",
            "--append-bundle", case / "receipts.json", "--allow-advisory", "--json",
            cwd=self.candidate,
        )

        # JSON DEFER output includes defer_guidance, never leaks into claim.verdict@1.
        defer_json = json.loads(self.run_cli(
            1, "review", "--case", case, "--trust-config", ext_cfg, "--format", "json",
            cwd=self.candidate,
        ).stdout)
        self.assertEqual(defer_json["decision"], "defer")
        self.assertEqual(defer_json["action_authority"], "none")
        guidance = defer_json["defer_guidance"]
        self.assertEqual(guidance["uncovered_obligations"], ["suite_tests"])
        self.assertEqual(guidance["action_authority"], "none")
        option_ids = [opt["id"] for opt in guidance["options"]]
        self.assertIn("sign_openssh", option_ids)
        self.assertIn("supply_evidence", option_ids)
        self.assertIn("accept_advisory", option_ids)
        for opt in guidance["options"]:
            self.assertTrue(opt["label"].strip())
            self.assertIn("action_authority", opt["impact"])
        self.assertNotIn("defer_guidance", defer_json["verdict"]["result"])

        # Brief DEFER output stays <= 1536 bytes and includes options + auth: none.
        defer_brief = self.run_cli(
            1, "review", "--case", case, "--trust-config", ext_cfg, "--format", "brief",
            cwd=self.candidate,
        ).stdout
        self.assertLessEqual(len(defer_brief), 1536)
        brief_text = defer_brief.decode("utf-8")
        self.assertIn("ASSERTIDE · DEFER", brief_text)
        self.assertIn("open: suite_tests", brief_text)
        self.assertIn("options:", brief_text)
        self.assertIn("sign_openssh", brief_text)
        self.assertIn("auth: none", brief_text)

        # Text and Markdown DEFER outputs surface lightweight Options & Impacts.
        import html

        for fmt in ("text", "md"):
            rendered = self.run_cli(
                1, "review", "--case", case, "--trust-config", ext_cfg, "--format", fmt,
                cwd=self.candidate,
            ).stdout.decode("utf-8")
            plain = html.unescape(rendered) if fmt == "md" else rendered
            self.assertIn("Defer Options", plain)
            self.assertIn("sign_openssh", plain)
            self.assertIn("accept_advisory", plain)
            self.assertIn("action_authority: none", plain)

        # Sign receipt, delete case-local policy/trust -> review with --trust-config still allows!
        self.run_cli(0, "sign", "--case", case, "--key", self.key, "--json")
        (case / "policy.json").unlink()
        (case / "trust_policy.json").unlink()
        allow_json = json.loads(self.run_cli(
            0, "review", "--case", case, "--trust-config", ext_cfg, "--format", "json",
            cwd=self.candidate,
        ).stdout)
        self.assertEqual(allow_json["decision"], "allow")
        self.assertIs(allow_json["certificate_verified"], True)
        self.assertEqual(allow_json["action_authority"], "none")
        self.assertNotIn("defer_guidance", allow_json)

    def test_trust_config_fails_closed_on_missing_invalid_in_repo_symlink_and_conflicts(self):
        # 1. Missing file
        missing = self.work / "does-not-exist.json"
        err = json.loads(self.run_cli(
            3, "init", "--out", self.work / "c-missing", "--subject", "demo",
            "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", missing, "--json",
        ).stdout)["error"]
        self.assertIn("cannot load trust config", err)
        self.assertFalse((self.work / "c-missing").exists())

        # 2. Inside candidate repo (run from candidate repo)
        in_repo_cfg = self.write_trust_config(
            self.candidate / "trust-config.json",
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        err = json.loads(self.run_cli(
            3, "init", "--out", self.work / "c-inrepo", "--subject", "demo",
            "--git-head", "--as-of", AS_OF, "--trust-config", in_repo_cfg, "--json",
            cwd=self.candidate,
        ).stdout)["error"]
        self.assertIn("external to the candidate repository", err)
        self.assertFalse((self.work / "c-inrepo").exists())

        # 3. Symlink outside repo pointing inside candidate repo
        link_cfg = self.work / "link-trust.json"
        link_cfg.symlink_to(in_repo_cfg)
        err = json.loads(self.run_cli(
            3, "init", "--out", self.work / "c-sym", "--subject", "demo",
            "--git-head", "--as-of", AS_OF, "--trust-config", link_cfg, "--json",
            cwd=self.candidate,
        ).stdout)["error"]
        self.assertIn("symbolic link", err)

        # 4. Inside --out dossier directory
        out_dir = self.work / "c-inside-out"
        out_dir.mkdir()
        inside_out_cfg = self.write_trust_config(
            out_dir / "trust-config.json",
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        err = json.loads(self.run_cli(
            3, "init", "--out", out_dir, "--subject", "demo",
            "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", inside_out_cfg, "--json",
        ).stdout)["error"]
        self.assertIn("external to the candidate repository", err)

        # 5. Wrong schema, extra field, duplicate JSON key, mismatched pin, empty issuers, missing scope
        ext_dir = self.work / "bad-cfgs"
        ext_dir.mkdir()
        bad_schema = self.write_trust_config(
            ext_dir / "bad-schema.json", extra_top={"schema": "assertide.trust/1"},
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        bad_extra = self.write_trust_config(
            ext_dir / "bad-extra.json", extra_top={"preset": "default"},
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        bad_pin = self.write_trust_config(
            ext_dir / "bad-pin.json",
            trust_overrides={"pinned_policy_digest": "sha256:" + "0" * 64},
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        bad_empty = self.write_trust_config(
            ext_dir / "bad-empty.json", trust_overrides={"issuers": {}},
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        dup_json = ext_dir / "dup.json"
        dup_json.write_text('{"schema":"assertide.trust_config/1","schema":"assertide.trust_config/1"}', encoding="utf-8")
        no_scope = self.write_trust_config(ext_dir / "no-scope.json")

        for idx, cfg_path in enumerate((bad_schema, bad_extra, bad_pin, bad_empty, dup_json, no_scope)):
            with self.subTest(bad_cfg=cfg_path.name):
                res = json.loads(self.run_cli(
                    3, "init", "--out", self.work / f"c-bad-{idx}", "--subject", "demo",
                    "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", cfg_path, "--json",
                ).stdout)
                self.assertIn("error", res)
                self.assertFalse((self.work / f"c-bad-{idx}").exists())

        # 6. Conflicts with inline policy/trust flags on init and --policy/--trust on review
        good_cfg = self.write_trust_config(
            ext_dir / "good.json",
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        err = json.loads(self.run_cli(
            3, "init", "--out", self.work / "c-conflict", "--subject", "demo",
            "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", good_cfg,
            "--min-origins", "1", "--json",
        ).stdout)["error"]
        self.assertIn("cannot be combined with inline policy or trust flags", err)

        case = self.work / "c-rev-conflict"
        self.run_cli(
            0, "init", "--out", case, "--subject", "demo",
            "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", good_cfg, "--json",
        )
        (case / "receipts.json").write_text("[]", encoding="utf-8")
        err = json.loads(self.run_cli(
            3, "review", "--case", case, "--trust-config", good_cfg,
            "--policy", case / "policy.json", "--json",
        ).stdout)["error"]
        self.assertIn("cannot be combined with --policy or --trust", err)

        # 7. review refuses --trust-config inside candidate repo (even when --case is outside)
        err = json.loads(self.run_cli(
            3, "review", "--case", case, "--trust-config", in_repo_cfg, "--json",
            cwd=self.candidate,
        ).stdout)["error"]
        self.assertIn("external to the candidate repository", err)

    def test_defer_guidance_quorum_stale_build_provenance_and_brief_byte_cap(self):
        cfg = self.write_trust_config(
            self.work / "quorum-cfg.json",
            policy_overrides={
                "required_obligations": ["suite_tests", "build_provenance"],
                "min_independent_origins": 2,
            },
            trust_overrides={"trusted_origins": ["origin:org-ci", "origin:org-prov"]},
            scope_defaults={"domain": "release", "environment": "ci"},
        )
        case = self.work / "quorum-case"
        self.run_cli(
            0, "init", "--out", case, "--subject", "demo-lib",
            "--snapshot", self.snapshot, "--as-of", AS_OF, "--trust-config", cfg, "--json",
        )
        report = self.work / "results.xml"
        report.write_bytes(JUNIT)
        self.run_cli(
            0, "ingest", "git-ci", report, "--case", case, "--stage",
            "--origin", "origin:org-ci",
            "--append-bundle", case / "receipts.json", "--allow-advisory", "--json",
        )
        self.run_cli(0, "sign", "--case", case, "--key", self.key, "--json")

        verdict = json.loads(self.run_cli(
            1, "review", "--case", case, "--trust-config", cfg, "--format", "json",
        ).stdout)
        self.assertEqual(verdict["decision"], "defer")
        guidance = verdict["defer_guidance"]
        self.assertEqual(guidance["uncovered_obligations"], ["build_provenance"])
        ids = [opt["id"] for opt in guidance["options"]]
        self.assertIn("external_attestation", ids)
        self.assertIn("add_independent_origin", ids)
        self.assertIn("accept_advisory", ids)
        self.assertNotIn("sign_openssh", ids)  # Already signed!

        brief = self.run_cli(
            1, "review", "--case", case, "--trust-config", cfg, "--format", "brief",
        ).stdout
        self.assertLessEqual(len(brief), 1536)
        self.assertIn(b"external_attestation", brief)


if __name__ == "__main__":
    unittest.main()
