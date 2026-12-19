"""Tests for single-pass GitHub Action rendering, Makefile key scan, and packaging."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/assertide-review/action.yml"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import assertide
from assertide import evidence_id, jcs_bytes, sha256_bytes

HEAD = "git:sha1:" + "a" * 40
OBS = "2026-12-10T11:00:00Z"
NOW = "2026-12-10T12:00:00Z"


def _extract_action_script() -> str:
    action = ACTION.read_text(encoding="utf-8")
    blocks = list(re.finditer(r"(?m)^( *)(?:- +)?(run):[ \t]*([^\n]*)$", action))
    if len(blocks) != 1:
        raise AssertionError(f"expected 1 run block, found {len(blocks)}")
    block = blocks[0]
    indent = block.start(2) - block.start()
    lines = []
    for line in action[block.end():].splitlines()[1:]:
        if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines)) + "\n"


def _make_runner_case(case_dir: Path, *, limitations: list[str] | None = None) -> None:
    (case_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    report = b'{"ok":true}\n'
    (case_dir / "artifacts" / "report.json").write_bytes(report)
    claim = {
        "claim_id": "action-test-1",
        "predicate": "tests_passed",
        "subject": {
            "id": "svc-action",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "as_of": NOW,
    }
    policy = {
        "policy_id": "action-policy",
        "predicate": "tests_passed",
        "required_obligations": ["suite_tests"],
        "min_independent_origins": 1,
        "allow_scope_inclusion": False,
        "required_status": "established",
    }
    policy_bytes = jcs_bytes(policy)
    pin = sha256_bytes(policy_bytes)
    trust = {
        "schema": "assertide.trust/1",
        "trust_root_id": "action-root",
        "allowed_algorithms": [],
        "trusted_origins": ["origin-ci"],
        "pinned_policy_digest": pin,
        "issuers": {
            "ci-runner": {
                "principals": [],
                "public_keys": [],
                "allowed_profiles": ["ci.test_run@1"],
                "runner_attested_profiles": ["ci.test_run@1"],
                "allowed_origins": ["origin-ci"],
            }
        },
    }
    body = {
        "schema": "evidence/1",
        "profile": "ci.test_run@1",
        "issuer": "ci-runner",
        "subject": claim["subject"],
        "context": {"policy": pin, "execution": sha256_bytes(b"exec")},
        "observed_at": OBS,
        "valid_until": None,
        "origins": ["origin-ci"],
        "deps": [],
        "native": [{"role": "report", "media_type": "application/json", "digest": sha256_bytes(report)}],
        "result": {
            "obligation": "suite_tests",
            "exit_code": 0,
            "collected": 2,
            "passed": 2,
            "failed": 0,
            "outcome": "pass",
        },
        "assumptions": [],
        "limitations": limitations or [],
    }
    carrier = {
        "id": evidence_id(body),
        "body": body,
        "artifact_paths": {"report": "report.json"},
        "runner_attested": True,
    }
    (case_dir / "claim.json").write_bytes(jcs_bytes(claim))
    (case_dir / "policy.json").write_bytes(policy_bytes)
    (case_dir / "trust_policy.json").write_bytes(jcs_bytes(trust))
    (case_dir / "receipts.json").write_bytes(jcs_bytes([carrier]))


class ActionAndPackagingTests(unittest.TestCase):
    def test_version_matches_version_file_and_pyproject(self):
        version_file = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(assertide.__version__, version_file)
        self.assertEqual(assertide.__version__, pyproject)

    def test_action_references_pinned_and_six_tool_selector_present(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        template = (ROOT / "templates/workflows/assertide-review.yml").read_text(encoding="utf-8")
        for label, text in (("README.md", readme), ("templates/workflows/assertide-review.yml", template)):
            with self.subTest(file=label):
                self.assertNotIn("<release-sha>", text)
                self.assertNotIn("rad-ox/assertide@main", text)
                self.assertIn(f"rad-ox/assertide@v{version}", text)
        for tool in ("DRIFT", "Countergreen", "Assertide", "Keelpin", "Riskweir", "Tarebeam"):
            self.assertIn(tool, readme)
        self.assertIn("| Problem you need to answer | Tool |", readme)
        skill_path = ROOT / "SKILL.md"
        if not skill_path.is_file():
            skill_path = ROOT / "skills/assertide/SKILL.md"
        skill_text = skill_path.read_text(encoding="utf-8")
        # Conservative token estimate (~chars/4 and word-based upper bound <= 1500).
        est_tokens = max(len(skill_text) // 4, int(len(skill_text.split()) * 1.35))
        self.assertLessEqual(est_tokens, 1500, f"SKILL.md estimated tokens {est_tokens} exceeds 1500")

    def test_github_action_single_invocation_brief_plus_summary_and_missing_output(self):
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        script = _extract_action_script()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-act-") as tmp:
            work = Path(tmp)
            # Build a lightweight mirror root with a counting spy for scripts/assertide.
            mirror = work / "repo"
            action_dir = mirror / ".github/actions/assertide-review"
            action_dir.mkdir(parents=True)
            (mirror / "scripts").mkdir()
            (mirror / "assertide").symlink_to(ROOT / "assertide")
            count_file = work / "invocations.txt"
            spy = mirror / "scripts/assertide"
            spy.write_text(
                f"#!/usr/bin/env python3\n"
                f"from pathlib import Path\n"
                f"import sys\n"
                f"with Path({str(count_file)!r}).open('a', encoding='utf-8') as f: f.write('1\\n')\n"
                f"sys.path.insert(0, {str(ROOT)!r})\n"
                f"from assertide.cli import main\n"
                f"raise SystemExit(main())\n",
                encoding="utf-8",
            )
            spy.chmod(0o755)

            case_dir = work / "case"
            _make_runner_case(case_dir)
            summary = work / "summary.md"
            output = work / "output.txt"
            bindir = work / "bin"
            bindir.mkdir()
            (bindir / "python3").symlink_to(sys.executable)
            base_env = {
                "PATH": str(bindir) + ":" + os.environ.get("PATH", ""),
                "GITHUB_ACTION_PATH": str(action_dir),
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
                "CASE_DIR": str(case_dir),
                "AS_OF": "",
                "FORMAT": "brief",
                "ALLOW_RUNNER_ATTESTED": "true",
                "MODE": "shadow",
                "WRITE_SUMMARY": "true",
            }
            proc = subprocess.run(
                [bash, "--noprofile", "--norc", "-e", "-o", "pipefail"],
                input=script.encode("utf-8"), env=base_env, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertEqual(proc.stderr, b"")
            self.assertIn(b"ASSERTIDE \xc2\xb7 ALLOW", proc.stdout)
            self.assertIn("### Assertide evidence review", summary.read_text(encoding="utf-8"))
            self.assertIn("**Decision: ALLOW**", summary.read_text(encoding="utf-8"))
            self.assertEqual(len(count_file.read_text(encoding="utf-8").splitlines()), 1,
                             "Action must invoke assertide review exactly once for brief + md summary")

            # Missing GITHUB_OUTPUT must not emit a traceback.
            env_no_out = dict(base_env)
            env_no_out.pop("GITHUB_OUTPUT")
            env_no_out["WRITE_SUMMARY"] = "false"
            proc2 = subprocess.run(
                [bash, "--noprofile", "--norc", "-e", "-o", "pipefail"],
                input=script.encode("utf-8"), env=env_no_out, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(proc2.returncode, 0, (proc2.stdout, proc2.stderr))
            self.assertNotIn(b"Traceback", proc2.stderr)

            # clock=now pins current UTC (caller_pinned) without altering single-invocation contract.
            env_now = dict(base_env, CLOCK="now", WRITE_SUMMARY="false")
            proc3 = subprocess.run(
                [bash, "--noprofile", "--norc", "-e", "-o", "pipefail"],
                input=script.encode("utf-8"), env=env_now, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(proc3.returncode, 0, (proc3.stdout, proc3.stderr))
            self.assertIn(b"(pinned)", proc3.stdout)
            self.assertEqual(len(count_file.read_text(encoding="utf-8").splitlines()), 3)

    def test_github_action_caps_oversized_step_summary(self):
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        script = _extract_action_script()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-act-cap-") as tmp:
            work = Path(tmp)
            case_dir = work / "case"
            # >600 KiB of UTF-8 limitations so Markdown summary exceeds 512 KiB cap.
            huge_limits = [f"lim-{i:04d}-cafè-" + ("αβγ" * 600) for i in range(180)]
            _make_runner_case(case_dir, limitations=huge_limits)
            summary = work / "summary.md"
            output = work / "output.txt"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "GITHUB_ACTION_PATH": str(ACTION.parent),
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
                "CASE_DIR": str(case_dir),
                "AS_OF": "",
                "FORMAT": "brief",
                "ALLOW_RUNNER_ATTESTED": "true",
                "MODE": "shadow",
                "WRITE_SUMMARY": "true",
            }
            proc = subprocess.run(
                [bash, "--noprofile", "--norc", "-e", "-o", "pipefail"],
                input=script.encode("utf-8"), env=env, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            raw = summary.read_bytes()
            self.assertLessEqual(len(raw), 512 * 1024)
            text = raw.decode("utf-8")  # Valid UTF-8 after truncation.
            self.assertIn("Truncated to stay within GitHub Step Summary size limits", text)

    def test_makefile_check_no_keys_skips_pycache_but_catches_real_markers(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-keycheck-") as tmp:
            work = Path(tmp)
            (work / "Makefile").write_text((ROOT / "Makefile").read_text(encoding="utf-8"), encoding="utf-8")
            pycache = work / "pkg/__pycache__"
            pycache.mkdir(parents=True)
            marker = b"-----" + b"BEGIN " + b"OPENSSH " + b"PRIVATE" + b" KEY-----\n"
            (pycache / "cli.cpython-314.pyc").write_bytes(marker)
            ok = subprocess.run(["make", "-C", str(work), "check-no-keys"], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            (work / "leaked.txt").write_bytes(marker)
            bad = subprocess.run(["make", "-C", str(work), "check-no-keys"], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("leaked.txt", bad.stdout)

    def test_scripts_assertide_uses_out_of_tree_pycache_only(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="assertide-cache-") as tmp:
            work = Path(tmp)
            cache_root = work / "xdg-cache"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(work),
                "XDG_CACHE_HOME": str(cache_root),
            }
            res = subprocess.run([str(ROOT / "scripts/assertide"), "--help"], env=env, capture_output=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((ROOT / "assertide/__pycache__").exists(), "repo checkout must stay __pycache__-free")
            self.assertTrue((cache_root / "assertide-pycache").is_dir())


if __name__ == "__main__":
    unittest.main()
