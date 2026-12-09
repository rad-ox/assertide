"""Local HALF-LIFE conformance at the authenticated CLI and ledger boundaries."""

import hashlib
import html
from importlib import import_module
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from urllib.parse import unquote, urlsplit

from assertide.graph import Ledger


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "evals/vectors/slice3_halflife"
POPULATION = "prod-eu-auth-v2"
DECISION = "dec-enable-rollout"
SUBJECT = "synthetic-auth-service"
SNAPSHOT = "git:sha1:" + "a" * 40
SUITE = "suite_tests"
SHIFT = "applicability.shift@1"
COVERAGE = "covered_share is population monitoring coverage, not probability of correctness"
WITHIN = "shift_within_owner_threshold"
EXCEEDED = "distribution_shift_exceeded"
EXPIRED = "expired_evidence"
MISSING = "missing_shift_audit"
W49 = "2026-11-30T12:00:00Z"
W50 = "2026-12-07T12:00:00Z"
W51 = "2026-12-14T12:00:00Z"
AS_OF = "2026-12-07T12:15:00Z"
CI_UNTIL = "2026-12-21T12:15:00Z"
AUDIT_UNTIL = "2026-12-28T12:15:00Z"
LOW, HIGH, RECOVERED = "below-threshold", "above-threshold", "recovered-epoch"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return path


class HalfLifeConformance(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh-keygen")
        self.assertIsNotNone(self.ssh, "OpenSSH ssh-keygen is required for conformance")
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir="/tmp", prefix="assertide-slice3-")))
        self.artifacts = self.work / "artifacts"
        shutil.copytree(VECTORS, self.artifacts)
        self.env = {
            "PATH": str(Path(self.ssh).parent), "HOME": str(self.work), "TMPDIR": str(self.work),
            "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C",
        }
        self.claim = write_json(self.work / "claim.json", {
            "claim_id": "slice3-auth", "predicate": "tests_passed", "as_of": AS_OF,
            "subject": {"id": SUBJECT, "snapshot": SNAPSHOT, "scope": {
                "domain": "auth", "environment": "ci", "quantifier": "tested_cases"}},
        })
        self.policy = self.work / "policy.json"
        self.trust = self.work / "trust.json"
        self.ledger = self.work / "ledger.jsonl"
        self.config = {
            "schema": "assertide.trust/1", "trust_root_id": "slice3-synthetic",
            "allowed_algorithms": ["ssh-ed25519"],
            "trusted_origins": ["origin-ci", "origin-monitor", "origin-owner"],
            "issuers": {},
        }
        self.set_policy()

    def set_policy(self, threshold=0.20, *, repin=True):
        write_json(self.policy, {
            "policy_id": "protected-auth", "predicate": "tests_passed",
            "required_obligations": [SUITE], "min_independent_origins": 1,
            "allow_scope_inclusion": False, "required_status": "established",
            "applicability": {"population": POPULATION, "metric": "psi",
                              "max_shift": threshold, "require_current_shift_audit": True},
        })
        if repin:
            self.config["pinned_policy_digest"] = digest(self.policy.read_bytes())
            write_json(self.trust, self.config)

    def run_process(self, *args, data=None, env=None):
        return subprocess.run(
            [str(arg) for arg in args], cwd=self.work, env=self.env | (env or {}),
            input=data, stdin=subprocess.DEVNULL if data is None else None,
            capture_output=True, timeout=15,
        )

    def cli(self, code, *args, env=None):
        run = self.run_process(sys.executable, ROOT / "scripts/assertide", *args, env=env)
        self.assertIn(run.returncode, code if isinstance(code, tuple) else (code,),
                      (run.args, run.stdout, run.stderr))
        self.assertEqual(run.stderr, b"", (run.args, run.stderr))
        return run.stdout

    def cli_json(self, code, *args, env=None):
        return json.loads(self.cli(code, *args, "--json", env=env))

    def sign(self, issuer, profile, receipt_id):
        key = self.work / ("key-" + issuer)
        if issuer not in self.config["issuers"]:
            run = self.run_process(self.ssh, "-q", "-t", "ed25519", "-N", "", "-f", key)
            self.assertEqual(run.returncode, 0, run.stderr)
            algorithm, encoded, *_ = key.with_suffix(".pub").read_text(encoding="ascii").split()
            self.assertEqual(algorithm, "ssh-ed25519")
            self.config["issuers"][issuer] = {
                "principals": [f"{issuer}@assertide.test"], "allowed_profiles": [profile],
                "allowed_subjects": [SUBJECT],
                "allowed_change_events": ["supersede"] if issuer == "owner" else [],
                "public_keys": [{"key_id": "ephemeral-" + issuer, "algorithm": algorithm,
                                 "key": f"{algorithm} {encoded}"}],
            }
            write_json(self.trust, self.config)
        run = self.run_process(self.ssh, "-Y", "sign", "-f", key, "-n", "evidence/1",
                               data=f"evidence/1:{receipt_id}".encode("ascii"))
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def ingest_args(self, adapter, path, issuer, observed, until, *, domain="auth"):
        return ["ingest", adapter, path, "--subject", SUBJECT, "--snapshot", SNAPSHOT,
                "--domain", domain, "--environment", "ci", "--quantifier", "tested_cases",
                "--issuer", issuer, "--origin", "origin-" + issuer, "--trust", self.trust,
                "--policy-digest", digest(f"synthetic {issuer} producer policy".encode("ascii")),
                "--observed-at", observed, "--valid-until", until]

    def audit_args(self, case, *, observed=W50, until=AUDIT_UNTIL, domain="auth"):
        return self.ingest_args("shift", self.artifacts / f"shift-{case}.json",
                                "monitor", observed, until, domain=domain)

    def advisory_ingest(self, args):
        report = self.cli_json(1, *args)
        self.assertEqual(report["classification"], "advisory")
        carrier, = report["receipts"]
        return carrier

    def signed_ingest(self, args, issuer, profile, *, append=False):
        draft = self.advisory_ingest(args)
        sig = self.work / "receipt.sig"
        sig.write_bytes(self.sign(issuer, profile, draft["id"]))
        append_args = ["--append-ledger", self.ledger] if append else []
        report = self.cli_json(0, *args, "--sig", sig, "--principal", f"{issuer}@assertide.test",
                               *append_args)
        self.assertEqual((report["classification"], report["mode"], report["action_authority"]),
                         ("admissible", "shadow_read_only", "none"))
        carrier, = report["receipts"]
        self.assertEqual(carrier["id"], draft["id"])
        self.assertEqual(carrier["body"]["profile"], profile)
        self.assertTrue(carrier["signature_b64"])
        return carrier

    def ci_receipt(self):
        path = write_json(self.artifacts / "ci.json", {
            "obligation": SUITE, "exit_code": 0, "collected": 3, "passed": 3, "failed": 0,
        })
        return self.signed_ingest(self.ingest_args("git-ci", path, "ci", W49, CI_UNTIL),
                                  "ci", "ci.test_run@1")

    def shift_receipt(self, case, *, append=False, **kwargs):
        args = self.audit_args(case, **kwargs)
        carrier = self.signed_ingest(args, "monitor", SHIFT, append=append)
        raw = args[2].read_bytes()
        expected = json.loads(raw)
        del expected["monitor"]
        self.assertEqual(carrier["body"]["result"], expected)
        self.assertEqual(carrier["body"]["native"], [
            {"role": "audit", "media_type": "application/json", "digest": digest(raw)}])
        return carrier

    def supersede(self, old, new):
        notice = write_json(self.artifacts / "supersession.json", {
            "old": old["id"], "new": new["id"], "reason": "Synthetic owner epoch supersession",
        })
        body = {
            "schema": "evidence/1", "profile": "evidence.change@1", "issuer": "owner",
            "subject": new["body"]["subject"], "observed_at": W51, "valid_until": None,
            "context": {"policy": digest(b"synthetic owner event policy"), "execution": None},
            "origins": ["origin-owner"], "result": {"event": "supersede"},
            "deps": [{"rel": "supersedes", "ref": old["id"]}, {"rel": "supports", "ref": new["id"]}],
            "native": [{"role": "notice", "media_type": "application/json",
                        "digest": digest(notice.read_bytes())}],
            "assumptions": [], "limitations": [],
        }
        # This ASCII, number-free body is canonical with sorted compact stdlib JSON.
        rid = digest(b"evidence/1\x00" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii"))
        signature = self.sign("owner", "evidence.change@1", rid)
        Ledger.append(self.ledger, {
            "kind": "receipt", "id": rid, "body": body, "principal": "owner@assertide.test",
            "signature": signature.decode("ascii"), "artifact_paths": {"notice": notice.name},
        })
        return rid

    def review_args(self, as_of):
        return ["--claim", self.claim, "--policy", self.policy, "--trust", self.trust,
                "--artifacts-dir", self.artifacts, "--as-of", as_of]

    def evaluate(self, code, receipts, *args, as_of=AS_OF):
        bundle = write_json(self.work / "receipts.json", receipts)
        return self.cli_json(code, "evaluate", *self.review_args(as_of), "--receipts", bundle, *args)

    def ledger_args(self, as_of=AS_OF):
        return [*self.review_args(as_of), "--ledger", self.ledger]

    def assert_verdict(self, report, decision, status, validity, *reasons):
        self.assertEqual((report["decision"], report["status"], report["validity"],
                          report["action_authority"]), (decision, status, validity, "none"))
        self.assertEqual((report["verdict"]["result"]["status"], report["verdict"]["result"]["validity"]),
                         (status, validity))
        self.assertLessEqual(set(reasons), set(report["reasons"]))

    def test_ttl_and_distribution_shift_independence_matrix(self):
        ci = self.ci_receipt()
        low = self.shift_receipt(LOW, observed=W49)
        high = self.shift_receipt(HIGH)
        for expired, instant in ((False, "2026-12-21T12:14:59Z"), (True, CI_UNTIL)):
            for exceeds, audit in ((False, low), (True, high)):
                with self.subTest(expired=expired, exceeds=exceeds):
                    allow = not (expired or exceeds)
                    out = self.evaluate(0 if allow else 1, [ci, audit], as_of=instant)
                    self.assert_verdict(out, "allow" if allow else "defer",
                                        "established" if allow else "unresolved", "current" if allow else "stale",
                                        EXCEEDED if exceeds else WITHIN)
                    self.assertEqual(EXPIRED in out["reasons"], expired)
                    self.assertEqual(EXCEEDED in out["reasons"], exceeds)
                    self.assertNotIn(MISSING, out["reasons"])
                    self.assertIn(COVERAGE, out["verdict"]["limitations"])

    def test_same_signed_receipts_follow_only_the_owner_pinned_threshold(self):
        ci, low = self.ci_receipt(), self.shift_receipt(LOW, observed=W49)
        bundle = write_json(self.work / "receipts.json", [ci, low])
        original = bundle.read_bytes()
        args = ["evaluate", *self.review_args(AS_OF), "--receipts", bundle]
        self.set_policy(0.12)
        equal = self.cli_json(0, *args)
        self.assert_verdict(equal, "allow", "established", "current", WITHIN)
        self.set_policy(0.10, repin=False)
        self.assertIn("policy_digest_mismatch", self.cli_json(1, *args)["reasons"])
        self.set_policy(0.10)
        lower = self.cli_json(1, *args)
        self.assert_verdict(lower, "defer", "unresolved", "stale", EXCEEDED)
        for report in (equal, lower):
            self.assertIn(low["id"], report["references"])
            self.assertEqual(report["supports"], [ci["id"]])
        self.assertEqual(bundle.read_bytes(), original)

    def test_require_current_audit_fails_closed_without_a_consumer_policy_pin(self):
        ci, low = self.ci_receipt(), self.shift_receipt(LOW, observed=W49)
        pinned = self.evaluate(0, [ci, low])
        self.assert_verdict(pinned, "allow", "established", "current", WITHIN)
        # Protocol § Slice 3: applicability is owner-pinned, not merely supplied.
        # The protocol does not specify whether a missing pin is defer or a CLI error.
        write_json(self.trust, {key: value for key, value in self.config.items()
                               if key != "pinned_policy_digest"})
        self.evaluate((1, 3), [ci, low])

    def test_required_audit_rejects_missing_advisory_expired_inconclusive_and_wrong_metric(self):
        ci = self.ci_receipt()
        unsigned = self.advisory_ingest(self.audit_args(LOW, observed=W49))
        expired = self.shift_receipt(LOW, observed=W49, until=AS_OF)
        inconclusive = self.shift_receipt("inconclusive")
        wrong_metric = self.shift_receipt("wrong-metric")
        for name, audit, diagnostic in (
            ("missing", None, None), ("unsigned", unsigned, None),
            ("expired at boundary", expired, "stale_shift_audit"),
            ("inconclusive", inconclusive, "inconclusive_shift_audit"),
            ("wrong metric", wrong_metric, "shift_metric_mismatch"),
        ):
            with self.subTest(audit=name):
                out = self.evaluate(1, [ci] if audit is None else [ci, audit])
                self.assertEqual((out["decision"], out["status"]), ("defer", "unresolved"))
                self.assertIn(MISSING, out["reasons"])
                self.assertEqual(out["supports"], [ci["id"]])
                self.assertNotIn(EXPIRED, out["reasons"])  # the CI receipt is still current
                self.assertNotIn(WITHIN, out["reasons"])
                if diagnostic:
                    self.assertIn(diagnostic, out["reasons"])
                if name == "unsigned":
                    self.assertIn(unsigned["id"], out["advisory"])

    def test_foreign_population_or_domain_cannot_invalidate_a_current_claim(self):
        ci, low = self.ci_receipt(), self.shift_receipt(LOW, observed=W49)
        foreign = self.shift_receipt("foreign-population")
        # Hold the high shift fixed; vary only the population or domain relative to the claim.
        path = self.artifacts / "shift-high-same-population.json"
        write_json(path, json.loads((self.artifacts / "shift-foreign-population.json").read_bytes())
                   | {"population": POPULATION})
        local = self.shift_receipt("high-same-population")
        other_domain = self.shift_receipt("high-same-population", domain="billing-legacy")
        self.assert_verdict(self.evaluate(1, [ci, low, local]), "defer", "unresolved", "stale", EXCEEDED)
        for audit in (foreign, other_domain):
            with self.subTest(scope=audit["body"]["subject"]["scope"], population=audit["body"]["result"]["population"]):
                out = self.evaluate(0, [ci, low, audit])
                self.assert_verdict(out, "allow", "established", "current", WITHIN,
                                    "out_of_scope_shift_audit_ignored")
                self.assertNotIn(EXCEEDED, out["reasons"])
                self.assertNotIn(audit["id"], out["references"])

    def test_signed_audit_does_not_authenticate_changed_native_bytes(self):
        ci, low = self.ci_receipt(), self.shift_receipt(LOW, observed=W49)
        self.assert_verdict(self.evaluate(0, [ci, low]), "allow", "established", "current", WITHIN)
        path = self.artifacts / f"shift-{LOW}.json"
        path.write_bytes(path.read_bytes() + b"\n")  # same JSON value, different bound bytes
        out = self.evaluate(1, [ci, low])
        self.assertEqual((out["decision"], out["status"]), ("defer", "unresolved"))
        self.assertIn(MISSING, out["reasons"])
        self.assertIn(low["id"], out["quarantined"])

    def start_dossier(self):
        ci, low = self.ci_receipt(), self.shift_receipt(LOW, observed=W49)
        initial = self.evaluate(0, [ci, low], "--ledger", self.ledger, "--append", as_of=W49)
        self.assert_verdict(initial, "allow", "established", "current", WITHIN)
        decision = {
            "kind": "decision_ref", "decision_id": DECISION, "verdict_ids": [initial["verdict_id"]],
            "decision_policy": "external-rollout-policy", "mandate_ref": None, "recorded_at": W49,
        }
        Ledger.append(self.ledger, decision)
        self.assertEqual(Ledger.load(self.ledger).entries[-1], decision)
        return low, initial, self.ledger.read_bytes()

    def shift_dossier(self, initial, prefix):
        high = self.shift_receipt(HIGH, append=True)
        self.assertEqual(self.ledger.read_bytes()[:len(prefix)], prefix)
        out = self.cli_json(1, "replay", *self.ledger_args(), "--append")
        self.assert_verdict(out, "defer", "unresolved", "stale", EXCEEDED)
        self.assertNotIn(EXPIRED, out["reasons"])
        self.assertEqual(out["prior_verdict_id"], initial["verdict_id"])
        self.assertNotEqual(out["verdict_id"], initial["verdict_id"])
        self.assertEqual(out["decisions_needing_review"], [DECISION])
        self.assertIn({"rel": "contradicts", "ref": high["id"]}, out["verdict"]["deps"])
        shifted_prefix = self.ledger.read_bytes()
        self.assertEqual(shifted_prefix[:len(prefix)], prefix)
        high_entry, verdict_entry = Ledger.load(self.ledger).entries[len(prefix.splitlines()):]
        self.assertEqual((high_entry["kind"], high_entry["id"]), ("receipt", high["id"]))
        self.assertEqual((verdict_entry["kind"], verdict_entry["id"], verdict_entry["decision"]),
                         ("verdict", out["verdict_id"], "defer"))
        return high, out, shifted_prefix

    def test_population_impact_replay_and_signed_epoch_supersession_preserve_history(self):
        low, initial, prefix = self.start_dossier()
        trigger = f"input:population:{POPULATION}"
        impact = self.cli_json(1, "impact", "--ledger", self.ledger, "--changed", trigger)
        self.assertEqual(impact["changed"], [trigger])
        self.assertEqual(impact["affected_receipts"], [low["id"]])
        self.assertEqual(impact["affected_verdicts"], [initial["verdict_id"]])
        self.assertEqual(impact["decisions_needing_review"], [DECISION])
        self.assertIn([trigger, "receipt:" + low["id"], "verdict:" + initial["verdict_id"],
                       "decision:" + DECISION], impact["paths"])
        self.assertEqual(self.ledger.read_bytes(), prefix)
        high, shifted, shifted_prefix = self.shift_dossier(initial, prefix)

        recovered = self.shift_receipt(RECOVERED, observed=W51, append=True)
        args = ["replay", *self.ledger_args(W51), "--json"]
        # A newer low value on its own does not retire the still-current high audit.
        self.assert_verdict(json.loads(self.cli(1, *args)), "defer", "unresolved", "stale", EXCEEDED)
        event = self.supersede(high, recovered)
        before_replay = self.ledger.read_bytes()
        self.assertEqual(before_replay[:len(shifted_prefix)], shifted_prefix)
        first = self.cli(0, *args)
        self.assertEqual(first, self.cli(0, *args))
        restored = json.loads(first)
        self.assert_verdict(restored, "allow", "established", "current", "superseded_by_current_evidence", WITHIN)
        self.assertEqual(restored["prior_verdict_id"], shifted["verdict_id"])
        self.assertNotIn(EXCEEDED, restored["reasons"])
        self.assertNotIn(high["id"], restored["references"])
        self.assertIn({"rel": "qualifies", "ref": recovered["id"]}, restored["verdict"]["deps"])
        self.assertIn({"rel": "supersedes", "ref": event}, restored["verdict"]["deps"])
        self.assertEqual(self.ledger.read_bytes(), before_replay)

    def test_disabled_shift_adapter_creates_no_outputs(self):
        args = self.audit_args(HIGH) + ["--out", self.work / "bundle.json", "--append-ledger", self.ledger]
        source = args[2].read_bytes()
        before = set(self.work.rglob("*"))
        for flags, env in ((["--disable-adapter", "shift"], {}),
                           ([], {"ASSERTIDE_DISABLE_ADAPTERS": "shift"})):
            with self.subTest(flags=flags, env=env):
                out = self.cli_json(3, *args, *flags, env=env)
                self.assertIn("adapter_disabled", out["error"])
                self.assertEqual(set(self.work.rglob("*")), before)
                self.assertEqual(args[2].read_bytes(), source)

    def test_handoff_formats_are_read_only_and_json_is_byte_deterministic(self):
        _, initial, prefix = self.start_dossier()
        _, shifted, shifted_prefix = self.shift_dossier(initial, prefix)
        args = ["handoff", *self.ledger_args()]
        for fmt in ("text", "md"):
            with self.subTest(format=fmt):
                text = html.unescape(self.cli(1, *args, "--format", fmt).decode("utf-8"))
                for phrase in (EXCEEDED, COVERAGE, DECISION, "action_authority: none"):
                    self.assertIn(phrase, text)
        formatted = self.cli(1, *args, "--format", "json")
        card = json.loads(formatted)
        self.assert_verdict(card, "defer", "unresolved", "stale", EXCEEDED)
        self.assertEqual(card["mode"], "shadow_read_only")
        self.assertEqual(card["verdict_id"], shifted["verdict_id"])
        self.assertEqual(card["re_review_required"], [DECISION])
        self.assertIn(COVERAGE, card["limitations"])
        for seed in ("1", "2", "3"):
            with self.subTest(seed=seed):
                self.assertEqual(self.cli(1, *args, "--json", env={"PYTHONHASHSEED": seed}), formatted)
        self.assertEqual(self.ledger.read_bytes(), shifted_prefix)


class LocalPackaging(unittest.TestCase):
    def test_synthetic_vector_inventory(self):
        expected = {
            LOW: (POPULATION, "2026-W49", "psi", 0.12, 0.94, "measured"),
            HIGH: (POPULATION, "2026-W50", "psi", 0.34, 0.96, "measured"),
            RECOVERED: (POPULATION, "2026-W51", "psi", 0.08, 0.95, "measured"),
            "inconclusive": (POPULATION, "2026-W50", "psi", 0.05, 0.40, "inconclusive"),
            "wrong-metric": (POPULATION, "2026-W50", "ks", 0.05, 0.95, "measured"),
            "foreign-population": ("prod-us-billing-v1", "2026-W50", "psi", 0.95, 0.99, "measured"),
        }
        fields = ("population", "epoch", "metric", "observed_shift", "covered_share", "status")
        self.assertEqual({path.name for path in VECTORS.iterdir()}, {f"shift-{case}.json" for case in expected})
        for case, values in expected.items():
            path = VECTORS / f"shift-{case}.json"
            with self.subTest(path=path.name):
                self.assertFalse(path.is_symlink())
                self.assertEqual(json.loads(path.read_bytes()),
                                 dict(zip(fields, values), monitor="external-shift-monitor/1"))

    def test_project_metadata_and_importable_entrypoint(self):
        with (ROOT / "pyproject.toml").open("rb") as stream:
            project = tomllib.load(stream)["project"]
        self.assertEqual(project["name"], "assertide")
        self.assertRegex(project["requires-python"], r"^>=\s*3\.11(?:\.0)?$")
        self.assertEqual(project["dependencies"], [])
        entry = project["scripts"]["assertide"]
        self.assertEqual(entry, "assertide.cli:main")
        module, name = entry.split(":")
        self.assertTrue(callable(getattr(import_module(module), name)))

    def test_readme_relative_markdown_links_resolve_inside_repository(self):
        readme = ROOT / "README.md"
        # README uses inline links; also check reference definitions, ignoring code fences.
        prose = re.sub(r"(?ms)^(`{3,}|~{3,}).*?\n.*?^\1[ \t]*$", "", readme.read_text(encoding="utf-8"))
        targets = re.findall(r"\]\(\s*(<[^>\n]+>|[^\s)]+)", prose)
        targets += re.findall(r"(?m)^\s{0,3}\[[^]\n]+\]:[ \t]*(<[^>\n]+>|[^\s]+)", prose)
        relative = []
        for raw in targets:
            url = urlsplit(raw.removeprefix("<").removesuffix(">"))
            if not (url.scheme or url.netloc or url.path.startswith("/")):
                relative.append(raw)
                with self.subTest(link=raw):
                    path = (readme.parent / unquote(url.path)).resolve() if url.path else readme
                    self.assertTrue(path.is_relative_to(ROOT), f"link escapes checkout: {raw}")
                    self.assertTrue(path.exists(), f"missing README link target: {raw}")
        self.assertTrue(relative, "no local relative Markdown links were checked")
