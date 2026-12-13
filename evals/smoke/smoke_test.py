"""Stdlib smoke tests; local dossiers are built independently in temporary dirs."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import string
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts/check_claim.py"
SKILL = ROOT / "skills/assertide/SKILL.md" if (ROOT / "skills/assertide/SKILL.md").is_file() else ROOT / "SKILL.md"
EXAMPLE = Path("examples/synthetic-ci-handoff")
EXAMPLE_AS_OF = "2026-12-07T12:15:00Z"
OBSERVED = "2031-02-03T10:00:00Z"
AS_OF = "2031-02-03T10:15:00Z"
END = "2031-02-03T10:30:00Z"
AFTER_END = "2031-02-03T10:30:01Z"
OBLIGATION = "smoke.formatter-suite"
TEST_PROFILE = "ci.test_run@1"
CHANGE_PROFILE = "evidence.change@1"

# Load the script without running its CLI or creating a cache under scripts/.
checker = SimpleNamespace(**runpy.run_path(str(CHECKER)))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def json_bytes(value):
    # Synthetic bodies use only ASCII keys and small integers, where this
    # encoding is canonical. Fixture IDs don't depend on the checker under test.
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def receipt(body, **paths):
    return {
        "id": digest(b"evidence/1\x00" + json_bytes(body)),
        "body": body,
        "artifact_paths": paths,
    }


def cli(case, as_of, *, seed=None):
    env = None if seed is None else os.environ | {"PYTHONHASHSEED": str(seed)}
    return subprocess.run(
        [sys.executable, str(CHECKER.relative_to(ROOT)), "--case", str(case), "--as-of", as_of],
        cwd=ROOT, env=env, capture_output=True, timeout=10,
    )


class PackageTests(unittest.TestCase):
    def test_checker_loc_budget(self):
        source = CHECKER.read_text(encoding="utf-8")
        loc = sum(bool(line.strip()) and not line.lstrip().startswith("#")
                  for line in source.splitlines())
        self.assertLessEqual(loc, 150, f"checker has {loc} nonblank, noncomment lines")

    def test_checker_imports_only_stdlib(self):
        tree = ast.parse(CHECKER.read_text(encoding="utf-8"), filename=str(CHECKER))
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.append("." * node.level + (node.module or ""))
        nonstdlib = {name for name in imports if name.split(".")[0] not in sys.stdlib_module_names}
        self.assertFalse(nonstdlib, f"non-stdlib imports: {sorted(nonstdlib)}")

    def test_checker_has_no_ecosystem_references(self):
        self.assertNotRegex(
            CHECKER.read_text(encoding="utf-8"), r"(?i)\.drift|drift|countergreen"
        )

    def test_no_benchmark_markers_in_shipped_entrypoints(self):
        markers = r"(?i)case_(?:0[1-9]|1[0-5])(?!\d)|gold[_ -](?:matrix|answers?|decisions?|labels?)"
        for path in (SKILL, CHECKER):
            with self.subTest(path=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), markers)

    def test_skill_frontmatter_and_body_budget(self):
        doc = SKILL.read_text(encoding="utf-8")
        self.assertTrue(doc.startswith("---\n"), "missing YAML opening delimiter")
        header, delimiter, body = doc[4:].partition("\n---\n")
        self.assertTrue(delimiter, "missing YAML closing delimiter")

        # Deliberately validate a small YAML subset: this flat mapping with
        # plain scalars and two-space-indented folded or literal descriptions.
        self.assertNotRegex(header, r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ufffe\uffff]")
        fields = {}
        pattern = r"(?m)^(name|description): ([^\n]+)((?:\n  [^ \t\n][^\n]*)*)"
        matches = list(re.finditer(pattern, header))
        self.assertEqual("\n".join(match[0] for match in matches), header, "invalid frontmatter")
        for match in matches:
            key, scalar, continuation = match.groups()
            self.assertNotIn(key, fields, f"duplicate YAML key: {key}")
            scalar = scalar.strip()
            if key == "description" and scalar in (">", ">-", "|", "|-"):
                lines = [line[2:] for line in continuation.split("\n")[1:]]
                self.assertTrue(lines, "empty description block")
                value = (" " if scalar.startswith(">") else "\n").join(lines)
                fields[key] = value if scalar.endswith("-") else value + "\n"
            else:
                self.assertFalse(continuation, f"unexpected continuation for {key}")
                self.assertRegex(scalar, r"^[A-Za-z]", "expected a plain string scalar")
                self.assertNotRegex(scalar, r":(?:\s|$)|\s#|(?i:^(?:null|true|false)$)")
                fields[key] = scalar
        self.assertEqual(fields.keys(), {"name", "description"})
        self.assertEqual(fields["name"], "assertide")
        self.assertTrue(fields["description"].strip())
        self.assertLessEqual(len(fields["description"]), 1024)
        self.assertLess(len(body.splitlines()), 500)

    def test_skill_local_markdown_links_resolve_inside_package(self):
        # Inline destinations (including images) and reference definitions.
        doc = SKILL.read_text(encoding="utf-8")
        prefix = r"(?:\]\([ \t]*|^ {0,3}\[[^]\n]+\]:[ \t]*)"
        target = r"(?:<([^>\n]+)>|((?:\\[^\n]|[^\s()<>]|\([^()\n]*\))+))"
        local = []
        for match in re.finditer(prefix + target, doc, re.MULTILINE):
            destination = re.sub(r"\\([" + re.escape(string.punctuation) + r"])", r"\1",
                                 match[1] or match[2])
            url = urlsplit(destination)
            if url.scheme or url.netloc or url.path.startswith("/"):
                continue
            local.append(destination)
            with self.subTest(link=destination):
                resolved = (SKILL.parent / unquote(url.path)).resolve() if url.path else SKILL
                self.assertTrue(resolved.is_relative_to(ROOT), f"link escapes package: {resolved}")
                self.assertTrue(resolved.exists(), f"missing link target: {resolved}")
        self.assertTrue(local, "no local resource links were checked")

    def test_evidence_schema_is_json_and_declares_2020_12(self):
        def reject_non_json(token):
            raise ValueError(f"{token} is not JSON")

        source = (ROOT / "schemas/evidence-v1.schema.json").read_text(encoding="utf-8")
        schema = json.loads(source, parse_constant=reject_non_json)
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")


class CanonicalizationTests(unittest.TestCase):
    def test_jcs_orders_keys_by_utf16_code_units(self):
        body = {"\uE000": "bmp", "\U00010000": "supplementary"}
        self.assertEqual(checker.jcs(body), '{"\U00010000":"supplementary","\uE000":"bmp"}')

    def test_jcs_uses_ecmascript_number_spelling(self):
        self.assertEqual(
            checker.jcs([-0.0, 0, 42, 42.0, -2.0, 1.5, 1e-6, 1e-7, 1e20, 1e21]),
            "[0,0,42,42,-2,1.5,0.000001,1e-7,100000000000000000000,1e+21]",
        )

    def test_jcs_rejects_nonfinite_numbers(self):
        for token in ("nan", "inf", "-inf"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                checker.jcs({"number": float(token)})

    def test_strict_loader_rejects_duplicates_and_lone_surrogates(self):
        self.assertEqual(checker.load(br'{"ok":"\ud800\udc00"}'), {"ok": "\U00010000"})
        for payload in (
            b'{"a":1,"a":1}',
            b'{"outer":{"a":1,"a":2}}',
            br'{"\ud800":"lone high surrogate"}',
            br'{"value":"\udfff"}',
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                checker.load(payload)

    def test_receipt_id_hashes_domain_separated_canonical_utf8(self):
        body = {"z": -0.0, "a": "\u00e9"}
        canonical = '{"a":"\u00e9","z":0}'.encode("utf-8")
        self.assertEqual(checker.receipt_id(body), digest(b"evidence/1\x00" + canonical))


class ExampleTests(unittest.TestCase):
    def test_worked_example_via_cli(self):
        completed = cli(EXAMPLE, EXAMPLE_AS_OF)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
        result = json.loads(completed.stdout)
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["action_authority"], "none")
        self.assertEqual(result["verdict"]["profile"], "claim.verdict@1")
        self.assertEqual(result["verdict_id"], checker.receipt_id(result["verdict"]))

    def test_worked_example_replays_byte_identically(self):
        outputs = []
        for seed in (1, 42, 999):
            completed = cli(EXAMPLE, EXAMPLE_AS_OF, seed=seed)
            self.assertEqual(completed.returncode, 0, (seed, completed.stderr))
            self.assertEqual(json.loads(completed.stdout)["decision"], "allow")
            outputs.append(completed.stdout)
        self.assertEqual(outputs[0], outputs[1], "seed 1 vs 42")
        self.assertEqual(outputs[0], outputs[2], "seed 1 vs 999")


class SyntheticDossierTests(unittest.TestCase):
    def setUp(self):
        self.case = Path(self.enterContext(tempfile.TemporaryDirectory())) / "dossier"
        self.artifacts = self.case / "artifacts"
        self.artifacts.mkdir(parents=True)
        subject = {
            "id": "smoke-formatter",
            "snapshot": "git:sha1:" + "f0" * 20,
            "scope": {"domain": "formatter", "environment": "smoke-linux", "quantifier": "tested_cases"},
        }
        self.claim = {
            "case_id": "smoke-formatter-handoff", "claim_id": "smoke-formatter-ran",
            "predicate": "tests_passed", "subject": subject, "as_of": AS_OF,
        }
        policy = {
            "predicate": "tests_passed", "required_status": "established",
            "required_obligations": [OBLIGATION], "min_independent_origins": 1,
            "allow_scope_inclusion": False,
        }
        self.claim_bytes = self.write_json("claim.json", self.claim)
        self.policy_bytes = self.write_json("policy.json", policy)
        self.manifest = {
            "pinned_policy_digest": digest(self.policy_bytes),
            "trusted_issuers": {TEST_PROFILE: ["smoke-adapter"], CHANGE_PROFILE: ["smoke-reviewer"]},
            "trusted_origins": ["smoke-runner-a", "smoke-runner-b"],
            "authorized_change_actors": {"revoke": ["smoke-owner"]},
        }
        self.write_json("trust_manifest.json", self.manifest)
        result = {
            "obligation": OBLIGATION, "exit_code": 0, "collected": 3,
            "passed": 3, "failed": 0, "outcome": "pass",
        }
        self.report = self.write_json(
            "artifacts/suite.json", {"runner": "smoke-runner-a", "result": result}
        )
        self.body = {
            "schema": "evidence/1", "profile": TEST_PROFILE, "issuer": "smoke-adapter",
            "subject": subject, "observed_at": OBSERVED, "valid_until": END,
            "context": {"policy": digest(self.policy_bytes), "execution": digest(self.report)},
            "origins": ["smoke-runner-a", "smoke-runner-b"], "deps": [],
            "native": [{"role": "report", "media_type": "application/json", "digest": digest(self.report)}],
            "result": result, "assumptions": [], "limitations": [],
        }

    def write_json(self, name, value):
        data = json_bytes(value)
        (self.case / name).write_bytes(data)
        return data

    def support(self, artifact="suite.json", **changes):
        return receipt(self.body | changes, report=artifact)

    def evaluate(self, *receipts, as_of=AS_OF):
        self.write_json("receipts.json", list(receipts))
        return checker.evaluate_case(self.case, as_of)

    def assert_no_support(self, result):
        self.assertEqual(result["decision"], "defer")
        self.assertEqual(result["verdict"]["result"]["open"], [OBLIGATION])
        self.assertNotIn("supports", [dep["rel"] for dep in result["verdict"]["deps"]])

    def assert_quarantined(self, result, entry, reason):
        self.assertEqual(result["quarantined"], [entry["id"]])
        self.assertIn(reason, result["reasons"])

    def test_expired_evidence_at_and_after_exclusive_end(self):
        entry = self.support()
        self.assertEqual(self.evaluate(entry, as_of=AS_OF)["decision"], "allow")
        for as_of in (END, AFTER_END):
            with self.subTest(as_of=as_of):
                result = self.evaluate(entry, as_of=as_of)
                self.assert_no_support(result)
                self.assertEqual(result["verdict"]["result"]["validity"], "stale")
                self.assertIn("expired_evidence", result["reasons"])

    def test_future_evidence_is_ineligible_until_observed(self):
        entry = self.support(observed_at=AS_OF)
        result = self.evaluate(entry, as_of=OBSERVED)
        self.assert_no_support(result)
        self.assertIn("future_evidence", result["reasons"])
        self.assertEqual(self.evaluate(entry, as_of=AS_OF)["decision"], "allow")

    def test_unsorted_origins_and_invalid_time_order_are_quarantined(self):
        self.assertEqual(self.evaluate(self.support())["decision"], "allow")
        for field, value in (
            ("origins", list(reversed(self.body["origins"]))),
            ("valid_until", OBSERVED),
            ("valid_until", "2031-02-03T09:59:59Z"),
        ):
            with self.subTest(field=field, value=value):
                entry = self.support(**{field: value})
                result = self.evaluate(entry)
                self.assert_no_support(result)
                self.assert_quarantined(result, entry, "invalid_envelope")

    def test_unsorted_dependencies_are_quarantined(self):
        parent = self.support()
        deps = [{"rel": "qualifies", "ref": parent["id"]},
                {"rel": "supports", "ref": parent["id"]}]
        ordered = self.support(deps=deps)
        self.assertIn(ordered["id"], self.evaluate(parent, ordered)["references"])
        entry = self.support(deps=list(reversed(deps)))
        result = self.evaluate(parent, entry)
        self.assert_quarantined(result, entry, "invalid_envelope")
        self.assertEqual(result["references"], [parent["id"]])

    def test_artifact_path_cannot_escape_directory_even_with_matching_digest(self):
        self.assertEqual(self.evaluate(self.support())["decision"], "allow")
        (self.case / "outside.txt").write_bytes(self.report)
        entry = self.support(artifact="../outside.txt")
        result = self.evaluate(entry)
        self.assert_no_support(result)
        self.assert_quarantined(result, entry, "artifact_digest_mismatch")

    def test_policy_pin_covers_exact_file_bytes(self):
        entry = self.support()
        self.assertEqual(self.evaluate(entry)["decision"], "allow")
        # Same parsed policy, different bytes. Do not repin the manifest.
        (self.case / "policy.json").write_bytes(self.policy_bytes + b"\n")
        result = self.evaluate(entry)
        self.assertEqual(result["decision"], "defer")
        self.assertIn("policy_digest_mismatch", result["reasons"])
        self.assertEqual(result["quarantined"], [])

    def test_trusted_but_unauthorized_revoke_cannot_remove_support(self):
        support = self.support()
        notice = b"synthetic withdrawal request\n"
        (self.artifacts / "notice.txt").write_bytes(notice)
        change = receipt(self.body | {
            "profile": CHANGE_PROFILE, "issuer": "smoke-reviewer", "origins": [],
            "context": {"policy": digest(self.policy_bytes), "execution": None},
            "deps": [{"rel": "revokes", "ref": support["id"]}],
            "native": [{"role": "notice", "media_type": "text/plain", "digest": digest(notice)}],
            "result": {"event": "revoke"},
        }, notice="notice.txt")
        result = self.evaluate(support, change)
        self.assert_quarantined(result, change, "unauthorized_change_actor")
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["verdict"]["deps"], [{"rel": "supports", "ref": support["id"]}])
        self.assertEqual(result["re_review_required"], [])

        # Authorizing exactly the same event changes the outcome.
        self.manifest["authorized_change_actors"]["revoke"].append("smoke-reviewer")
        self.write_json("trust_manifest.json", self.manifest)
        authorized = self.evaluate(support, change)
        self.assert_no_support(authorized)
        self.assertIn("revoked_support", authorized["reasons"])
        self.assertEqual(authorized["quarantined"], [])

    def test_transitive_claim_loop_produces_no_positive_support(self):
        # A -> B -> claim. Both receipts have real content IDs; a mutual
        # receipt-ID cycle would need an artificial digest-verification seam.
        for circular in (False, True):
            with self.subTest(circular=circular):
                deps = [{"rel": "derived_from", "ref": digest(self.claim_bytes)}] if circular else []
                parent = self.support(deps=deps)
                child = self.support(deps=[{"rel": "derived_from", "ref": parent["id"]}])
                result = self.evaluate(child, parent)
                self.assertEqual(result["quarantined"], [])
                if circular:
                    self.assert_no_support(result)
                    self.assertIn("circular_support", result["reasons"])
                else:
                    self.assertEqual(result["decision"], "allow")
                    self.assertEqual(result["references"], sorted([child["id"], parent["id"]]))

    def test_cli_rejects_unsupported_predicate(self):
        self.assertEqual(self.evaluate(self.support())["decision"], "allow")
        self.write_json("claim.json", self.claim | {"predicate": "deployment_safe"})
        completed = cli(self.case, AS_OF)
        self.assertEqual(completed.returncode, 2, (completed.stdout, completed.stderr))
        self.assertEqual(completed.stdout, b"")
        self.assertIn(b"unsupported predicate", completed.stderr)
        self.assertNotIn(b"Traceback", completed.stderr)
